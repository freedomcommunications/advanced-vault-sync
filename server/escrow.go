package main

// Key escrow: the server keeps a copy of every vault key, wrapped to an "escrow"
// key pair. The escrow private key is stored only sealed with each admin's
// password, so it's usable only after an admin signs in to the web page (it then
// stays in memory until the server restarts). While unlocked, the server hands
// vault keys to newly approved devices and rolls keys after a revoke by itself,
// with no other device online. A stolen disk or backup holds no usable key.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

type Seal struct {
	Salt string `json:"salt"`
	IV   string `json:"iv"`
	CT   string `json:"ct"`
}

type Escrow struct {
	Pub     string          `json:"pub"`
	Sig     string          `json:"sig"` // master key over "avs-escrow\n"+Pub
	Created time.Time       `json:"created"`
	Seals   map[string]Seal `json:"seals"` // admin user ID -> escrow private key sealed with their password
}

type escrowMem struct {
	mu       sync.Mutex
	priv     *ecdh.PrivateKey
	by       string
	unlocked time.Time
}

func escrowMessage(pub string) string { return "avs-escrow\n" + pub }

func sealKey(password string, salt []byte) []byte {
	k, _ := pbkdf2.Key(sha256.New, "avs-escrow:"+password, salt, pwIter, 32)
	return k
}

func gcm(key []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

func sealPriv(priv *ecdh.PrivateKey, password string) Seal {
	salt := make([]byte, 16)
	iv := make([]byte, 12)
	rand.Read(salt)
	rand.Read(iv)
	ct := gcm(sealKey(password, salt)).Seal(nil, iv, priv.Bytes(), []byte("avs-escrow-seal"))
	return Seal{b64.EncodeToString(salt), b64.EncodeToString(iv), b64.EncodeToString(ct)}
}

func unsealPriv(s Seal, password string) (*ecdh.PrivateKey, error) {
	salt, _ := b64.DecodeString(s.Salt)
	iv, _ := b64.DecodeString(s.IV)
	ct, _ := b64.DecodeString(s.CT)
	pt, err := gcm(sealKey(password, salt)).Open(nil, iv, ct, []byte("avs-escrow-seal"))
	if err != nil {
		return nil, errors.New("wrong password for the key escrow")
	}
	return ecdh.P256().NewPrivateKey(pt)
}

// EscrowLocked reports whether the escrow exists but isn't unlocked in memory.
func (s *Server) escrowState() (exists, unlocked bool, by string, since time.Time) {
	s.st.View(func(st *State) { exists = st.Escrow != nil })
	s.esc.mu.Lock()
	defer s.esc.mu.Unlock()
	return exists, s.esc.priv != nil, s.esc.by, s.esc.unlocked
}

// unlockEscrow runs after an admin's password is checked. It creates the escrow
// the first time, unlocks it, and seals it for this admin if they have no seal yet.
func (s *Server) unlockEscrow(u *User, password string) error {
	if u.Role != "admin" {
		return nil
	}
	var esc *Escrow
	s.st.View(func(st *State) {
		if st.Escrow != nil {
			c := *st.Escrow
			esc = &c
		}
	})
	s.esc.mu.Lock()
	have := s.esc.priv
	s.esc.mu.Unlock()

	if esc != nil && len(esc.Seals) == 0 && have == nil {
		esc = nil // every seal is gone (passwords reset on the command line): start a new escrow
	}
	if esc == nil {
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		pub := b64.EncodeToString(priv.PublicKey().Bytes())
		seal := sealPriv(priv, password)
		err = s.st.Update(func(st *State) error {
			if st.Escrow != nil && len(st.Escrow.Seals) > 0 {
				return errors.New("escrow appeared meanwhile")
			}
			st.Escrow = &Escrow{Pub: pub, Sig: s.mk.Sign(escrowMessage(pub)), Created: time.Now().UTC(), Seals: map[string]Seal{u.ID: seal}}
			for _, v := range st.Vaults { // a new escrow can't open old escrow wraps
				v.Wraps = dropRecipient(v.Wraps, "escrow")
			}
			s.st.auditLocked(u.Username, "escrow.create", "server key escrow created")
			return nil
		})
		if err != nil {
			return err
		}
		s.setEscrow(priv, u.Username)
		return nil
	}
	if seal, ok := esc.Seals[u.ID]; ok {
		priv, err := unsealPriv(seal, password)
		if err != nil {
			return err
		}
		if have == nil {
			s.setEscrow(priv, u.Username)
		}
		return nil
	}
	// this admin has no seal yet: seal it for them if another admin unlocked it
	if have != nil {
		seal := sealPriv(have, password)
		s.st.Update(func(st *State) error {
			if st.Escrow != nil {
				st.Escrow.Seals[u.ID] = seal
			}
			return nil
		})
	}
	return nil
}

func (s *Server) setEscrow(priv *ecdh.PrivateKey, by string) {
	s.esc.mu.Lock()
	s.esc.priv = priv
	s.esc.by = by
	s.esc.unlocked = time.Now()
	s.esc.mu.Unlock()
	log.Printf("vault key escrow unlocked by %s", by)
	go s.escrowSweep()
}

// sealForLocked gives an admin a seal using the in-memory escrow key (after the
// admin is created or their password changes on the web page).
func (s *Server) sealForLocked(st *State, userID, password string) {
	if st.Escrow == nil {
		return
	}
	s.esc.mu.Lock()
	priv := s.esc.priv
	s.esc.mu.Unlock()
	if priv == nil {
		delete(st.Escrow.Seals, userID) // the old seal would open with the old password only
		return
	}
	st.Escrow.Seals[userID] = sealPriv(priv, password)
}

func dropRecipient(ws []Wrap, r string) []Wrap {
	out := ws[:0]
	for _, w := range ws {
		if w.Recipient != r {
			out = append(out, w)
		}
	}
	return out
}

// ---- wrap format shared with the plugin (see plugin/src/crypto.ts) ----

type wrapBlob struct {
	EPK        string `json:"epk"`
	IV         string `json:"iv"`
	CT         string `json:"ct"`
	By         string `json:"by"`
	ByUser     string `json:"by_user"`
	BySignPub  string `json:"by_sign_pub"`
	ByECDHPub  string `json:"by_ecdh_pub"`
	ByApproval string `json:"by_approval"`
	Sig        string `json:"sig"`
}

func wrapInfo(vaultID string, version int, recipient string) string {
	return fmt.Sprintf("avs-wrap\n%s\n%d\n%s", vaultID, version, recipient)
}

func wrapSigMsg(vaultID string, version int, recipient string, w *wrapBlob) string {
	return fmt.Sprintf("avs-wrap-sig\n%s\n%d\n%s\n%s\n%s\n%s", vaultID, version, recipient, w.EPK, w.IV, w.CT)
}

// serverWrap encrypts a vault key to a recipient's ECDH key, signed by the master key.
func (s *Server) serverWrap(vk []byte, vaultID string, version int, recipient, recipientPub string) (string, error) {
	raw, err := b64.DecodeString(recipientPub)
	if err != nil {
		return "", err
	}
	rpub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return "", err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := eph.ECDH(rpub)
	if err != nil {
		return "", err
	}
	epk := eph.PublicKey().Bytes()
	kek, err := hkdf.Key(sha256.New, shared, epk, wrapInfo(vaultID, version, recipient), 32)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	rand.Read(iv)
	w := &wrapBlob{EPK: b64.EncodeToString(epk), IV: b64.EncodeToString(iv), CT: b64.EncodeToString(gcm(kek).Seal(nil, iv, vk, nil)),
		By: "server", BySignPub: s.mk.Pub()}
	w.Sig = s.mk.Sign(wrapSigMsg(vaultID, version, recipient, w))
	b, _ := json.Marshal(w)
	return string(b), nil
}

// escrowOpen decrypts a vault key that a device wrapped to the escrow key.
func escrowOpen(priv *ecdh.PrivateKey, wrapJSON, vaultID string, version int) ([]byte, error) {
	var w wrapBlob
	if err := json.Unmarshal([]byte(wrapJSON), &w); err != nil {
		return nil, err
	}
	epkRaw, err := b64.DecodeString(w.EPK)
	if err != nil {
		return nil, err
	}
	epk, err := ecdh.P256().NewPublicKey(epkRaw)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(epk)
	if err != nil {
		return nil, err
	}
	kek, err := hkdf.Key(sha256.New, shared, epkRaw, wrapInfo(vaultID, version, "escrow"), 32)
	if err != nil {
		return nil, err
	}
	iv, _ := b64.DecodeString(w.IV)
	ct, _ := b64.DecodeString(w.CT)
	vk, err := gcm(kek).Open(nil, iv, ct, nil)
	if err != nil || len(vk) != 32 {
		return nil, errors.New("escrow wrap doesn't open")
	}
	return vk, nil
}

// escrowSweep, while unlocked, gives every approved member device the key
// versions it's missing and rolls a vault's key when a device was removed.
func (s *Server) escrowSweep() {
	s.esc.mu.Lock()
	priv := s.esc.priv
	s.esc.mu.Unlock()
	if priv == nil {
		return
	}
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()
	s.st.Update(func(st *State) error {
		if st.Escrow == nil {
			return nil
		}
		for _, v := range st.Vaults {
			if !v.Initialized {
				continue
			}
			keys := map[int][]byte{}
			for _, w := range v.Wraps {
				if w.Recipient != "escrow" {
					continue
				}
				if vk, err := escrowOpen(priv, w.Wrap, v.ID, w.Version); err == nil {
					keys[w.Version] = vk
				} else {
					log.Printf("vault %s: escrow wrap v%d: %v", v.Name, w.Version, err)
				}
			}
			members := membersLocked(st, v)
			now := time.Now().UTC()
			shared := 0
			for _, m := range members {
				has := map[int]bool{}
				for _, x := range m.Has {
					has[x] = true
				}
				for ver, vk := range keys {
					if has[ver] || ver > v.KeyVersion {
						continue
					}
					wr, err := s.serverWrap(vk, v.ID, ver, m.DeviceID, m.ECDHPub)
					if err != nil {
						continue
					}
					v.Wraps = append(v.Wraps, Wrap{Version: ver, Recipient: m.DeviceID, Wrap: wr, By: "server", Created: now})
					shared++
				}
			}
			if shared > 0 {
				s.st.auditLocked("server", "vault.key_share", fmt.Sprintf("%s: %d key wraps from escrow", v.Name, shared))
			}
			if v.RotationNeeded && v.RecoveryPub != "" {
				if err := s.rollLocked(st, v); err != nil {
					log.Printf("vault %s: key roll: %v", v.Name, err)
				}
			}
		}
		return nil
	})
}

// rollLocked makes a new vault key version and wraps it for every member, the
// recovery key and the escrow. The server forgets the key right after.
func (s *Server) rollLocked(st *State, v *Vault) error {
	vk := make([]byte, 32)
	rand.Read(vk)
	nv := v.KeyVersion + 1
	now := time.Now().UTC()
	add := []Wrap{}
	targets := map[string]string{"recovery": v.RecoveryPub, "escrow": st.Escrow.Pub}
	for _, m := range membersLocked(st, v) {
		targets[m.DeviceID] = m.ECDHPub
	}
	for r, pub := range targets {
		wr, err := s.serverWrap(vk, v.ID, nv, r, pub)
		if err != nil {
			return err
		}
		add = append(add, Wrap{Version: nv, Recipient: r, Wrap: wr, By: "server", Created: now})
	}
	v.Wraps = append(v.Wraps, add...)
	v.KeyVersion = nv
	v.RotationNeeded = false
	s.st.auditLocked("server", "vault.key_roll", fmt.Sprintf("%s → key version %d", v.Name, nv))
	return nil
}

func (s *Server) escrowPub() (pub, sig string) {
	s.st.View(func(st *State) {
		if st.Escrow != nil {
			pub, sig = st.Escrow.Pub, st.Escrow.Sig
		}
	})
	return
}
