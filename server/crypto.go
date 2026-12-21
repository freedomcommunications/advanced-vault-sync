package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// All public keys travel as base64 of the raw uncompressed P-256 point (65 bytes),
// and all signatures as base64 of r||s (64 bytes) — the format WebCrypto uses.

var b64 = base64.StdEncoding

func parseP256Pub(s string) (*ecdsa.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != 65 || raw[0] != 4 {
		return nil, errors.New("public key must be a raw uncompressed P-256 point")
	}
	// validate the point is on the curve
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, err
	}
	x := new(big.Int).SetBytes(raw[1:33])
	y := new(big.Int).SetBytes(raw[33:65])
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

func pubRaw(pk *ecdsa.PublicKey) []byte {
	out := make([]byte, 65)
	out[0] = 4
	pk.X.FillBytes(out[1:33])
	pk.Y.FillBytes(out[33:65])
	return out
}

func verifySig(pubB64 string, msg []byte, sigB64 string) bool {
	pk, err := parseP256Pub(pubB64)
	if err != nil {
		return false
	}
	sig, err := b64.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pk, h[:], r, s)
}

func signRaw(priv *ecdsa.PrivateKey, msg []byte) string {
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		panic(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return b64.EncodeToString(out)
}

// Fingerprint: first 16 bytes of SHA-256 of the raw public key, as 8 groups of 4 hex digits.
func fingerprint(pubB64 string) string {
	raw, _ := b64.DecodeString(pubB64)
	h := sha256.Sum256(raw)
	x := strings.ToUpper(hex.EncodeToString(h[:16]))
	parts := []string{}
	for i := 0; i < len(x); i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, " ")
}

// ---- master key ----

type ChainLink struct {
	Pub     string    `json:"pub"`
	PrevSig string    `json:"prev_sig,omitempty"` // previous key's signature over "avs-roll\n"+Pub
	Created time.Time `json:"created"`
}

type MasterKey struct {
	mu    sync.RWMutex
	dir   string
	priv  *ecdsa.PrivateKey
	chain []ChainLink
}

func (m *MasterKey) keyPath() string   { return filepath.Join(m.dir, "master.key") }
func (m *MasterKey) chainPath() string { return filepath.Join(m.dir, "master-chain.json") }

func LoadMasterKey(dir string) (*MasterKey, error) {
	m := &MasterKey{dir: dir}
	b, err := os.ReadFile(m.keyPath())
	if errors.Is(err, os.ErrNotExist) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		m.priv = priv
		m.chain = []ChainLink{{Pub: b64.EncodeToString(pubRaw(&priv.PublicKey)), Created: time.Now().UTC()}}
		if err := m.save(); err != nil {
			return nil, err
		}
		return m, nil
	} else if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("master.key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("master.key is not an ECDSA key")
	}
	m.priv = priv
	cb, err := os.ReadFile(m.chainPath())
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(cb, &m.chain); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *MasterKey) save() error {
	der, err := x509.MarshalPKCS8PrivateKey(m.priv)
	if err != nil {
		return err
	}
	tmp := m.keyPath() + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	cb, _ := json.MarshalIndent(m.chain, "", " ")
	if err := os.WriteFile(m.chainPath()+".tmp", cb, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.keyPath()); err != nil {
		return err
	}
	return os.Rename(m.chainPath()+".tmp", m.chainPath())
}

func (m *MasterKey) Pub() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.chain[len(m.chain)-1].Pub
}

func (m *MasterKey) Chain() []ChainLink {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]ChainLink(nil), m.chain...)
}

func (m *MasterKey) Sign(msg string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return signRaw(m.priv, []byte(msg))
}

// Roll makes a new master key signed by the old one.
func (m *MasterKey) Roll() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pub := b64.EncodeToString(pubRaw(&priv.PublicKey))
	link := ChainLink{Pub: pub, PrevSig: signRaw(m.priv, []byte("avs-roll\n"+pub)), Created: time.Now().UTC()}
	old := m.priv
	m.priv = priv
	m.chain = append(m.chain, link)
	if err := m.save(); err != nil {
		m.priv = old
		m.chain = m.chain[:len(m.chain)-1]
		return err
	}
	return nil
}

func approvalMessage(d *Device) string {
	return "avs-approve\n" + d.ID + "\n" + d.UserID + "\n" + d.SignPub + "\n" + d.ECDHPub
}

// ---- passwords (PBKDF2-SHA256, standard library only) ----

const pwIter = 600000

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk, _ := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pwIter, b64.EncodeToString(salt), b64.EncodeToString(dk))
}

func checkPassword(stored, pw string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(p[1])
	if err != nil {
		return false
	}
	salt, err1 := b64.DecodeString(p[2])
	want, err2 := b64.DecodeString(p[3])
	if err1 != nil || err2 != nil {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, want) == 1
}

// dummy hash so failed logins for unknown users take the same time
var dummyHash = hashPassword("not-a-real-password")
