package main

// HTTPS for phones. Obsidian on iPhone won't connect to plain http://, and has
// no way to accept a self-signed certificate. So the server makes its own small
// certificate authority (CA) once, and from it a certificate for its own
// addresses. You install the CA certificate on the iPhone once (Phone setup
// page) and turn on trust for it; after that the iPhone accepts the server's
// HTTPS like any normal site. Everything stays on your network / VPN.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type tlsManager struct {
	dir   string
	extra []string
	mu    sync.RWMutex
	cert  *tls.Certificate
	leaf  *x509.Certificate
	caDER []byte
}

func (m *tlsManager) caCertPath() string  { return filepath.Join(m.dir, "tls-ca.crt") }
func (m *tlsManager) caKeyPath() string   { return filepath.Join(m.dir, "tls-ca.key") }
func (m *tlsManager) srvCertPath() string { return filepath.Join(m.dir, "tls-server.crt") }
func (m *tlsManager) srvKeyPath() string  { return filepath.Join(m.dir, "tls-server.key") }

// serverNames returns every name and address the certificate should cover.
func (m *tlsManager) serverNames() (dns []string, ips []net.IP) {
	seen := map[string]bool{}
	addDNS := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			dns = append(dns, n)
		}
	}
	addIP := func(ip net.IP) {
		if ip == nil || seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		ips = append(ips, ip)
	}
	if h, err := os.Hostname(); err == nil {
		addDNS(h)
		if !strings.Contains(h, ".") {
			addDNS(h + ".local")
		}
	}
	addDNS("localhost")
	addIP(net.ParseIP("127.0.0.1"))
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				addIP(ipn.IP)
			}
		}
	}
	for _, e := range m.extra {
		if ip := net.ParseIP(e); ip != nil {
			addIP(ip)
		} else {
			addDNS(e)
		}
	}
	sort.Strings(dns)
	sort.Slice(ips, func(i, j int) bool { return ips[i].String() < ips[j].String() })
	return
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readPEM(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New(path + " isn't PEM")
	}
	return blk.Bytes, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n
}

// ensure makes the CA if needed, and a fresh server certificate when there is
// none, it expires within 60 days, or the server's addresses changed.
func (m *tlsManager) ensure() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var caKey *ecdsa.PrivateKey
	var ca *x509.Certificate
	caDER, err1 := readPEM(m.caCertPath())
	keyDER, err2 := readPEM(m.caKeyPath())
	if err1 == nil && err2 == nil {
		ca, err1 = x509.ParseCertificate(caDER)
		k, err := x509.ParseECPrivateKey(keyDER)
		if err1 != nil || err != nil {
			return fmt.Errorf("HTTPS certificate authority files are damaged: %v %v", err1, err)
		}
		caKey = k
	} else {
		caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		host, _ := os.Hostname()
		tpl := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: "Advanced Vault Sync CA (" + host + ")", Organization: []string{"Advanced Vault Sync"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(10, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			MaxPathLenZero:        true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &caKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		kb, _ := x509.MarshalECPrivateKey(caKey)
		if err := writePEM(m.caKeyPath(), "EC PRIVATE KEY", kb, 0o600); err != nil {
			return err
		}
		if err := writePEM(m.caCertPath(), "CERTIFICATE", caDER, 0o644); err != nil {
			return err
		}
		ca, _ = x509.ParseCertificate(caDER)
		log.Printf("made the HTTPS certificate authority for phones")
	}
	m.caDER = ca.Raw

	dns, ips := m.serverNames()
	if c, err := tls.LoadX509KeyPair(m.srvCertPath(), m.srvKeyPath()); err == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err == nil && time.Until(leaf.NotAfter) > 60*24*time.Hour && covers(leaf, dns, ips) && leaf.CheckSignatureFrom(ca) == nil {
			m.cert, m.leaf = &c, leaf
			return nil
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: hostOr("advanced-vault-sync")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(800 * 24 * time.Hour), // Apple accepts at most 825 days
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	if err := writePEM(m.srvKeyPath(), "EC PRIVATE KEY", kb, 0o600); err != nil {
		return err
	}
	if err := writePEM(m.srvCertPath(), "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(m.srvCertPath(), m.srvKeyPath())
	if err != nil {
		return err
	}
	m.cert = &c
	m.leaf, _ = x509.ParseCertificate(der)
	log.Printf("made a new HTTPS certificate for: %s", strings.Join(append(dns, ipStrings(ips)...), ", "))
	return nil
}

func covers(c *x509.Certificate, dns []string, ips []net.IP) bool {
	for _, d := range dns {
		if c.VerifyHostname(d) != nil {
			return false
		}
	}
	for _, ip := range ips {
		if c.VerifyHostname(ip.String()) != nil {
			return false
		}
	}
	return true
}

func hostOr(d string) string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return d
}

func ipStrings(ips []net.IP) []string {
	out := []string{}
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func (m *tlsManager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cert, nil
}

// CAFingerprint is the SHA-256 of the CA certificate, as iPhone settings show it.
func (m *tlsManager) CAFingerprint() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := sha256.Sum256(m.caDER)
	parts := []string{}
	for _, b := range h {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, " ")
}

func (m *tlsManager) CAPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caDER})
}

func (m *tlsManager) Names() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.leaf == nil {
		return nil
	}
	return append(append([]string{}, m.leaf.DNSNames...), ipStrings(m.leaf.IPAddresses)...)
}
