// Package certs generates and persists the TLS material the agent needs to
// serve wss:// to a browser.
//
// Why this exists at all: a browser refuses to let an https:// page open a
// plain ws:// socket (mixed content), so an ERP served over HTTPS cannot
// reach a ws://-only agent. Serving wss:// from loopback in turn needs a
// certificate the browser will accept, and no public CA will issue one for
// 127.0.0.1. The answer is a locally-generated root, trusted on this machine
// only.
//
// A root is generated rather than a bare self-signed leaf because browsers
// want a chain to something in the trust store, and because it lets the leaf
// be reissued (on expiry, or to add a hostname) without re-prompting the user
// to trust anything new.
package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// DefaultHostnames are the names the serving certificate covers.
//
// "localhost.qz.io" is a public DNS name that resolves to 127.0.0.1. It is
// included for compatibility: existing browser clients use it because a
// certificate cannot be issued for the bare name "localhost" in a way every
// browser accepts, and a dotted name is needed for the TLS SNI path. Keeping
// it means a page already written against that convention works unchanged.
//
// It is a third-party DNS dependency, so "localhost" and the loopback IPs are
// covered too; a client that prefers those is unaffected if that zone ever
// disappears.
var DefaultHostnames = []string{
	"localhost",
	"localhost.qz.io",
	"127.0.0.1",
	"::1",
}

// Material is the generated key pair and chain.
type Material struct {
	RootPEM   []byte // the root certificate, for the OS trust store
	CertPEM   []byte // leaf + root, for the TLS listener
	KeyPEM    []byte // the leaf's private key
	RootPath  string
	CertPath  string
	KeyPath   string
	Generated bool // true when this call created new material
}

const (
	rootValidity = 10 * 365 * 24 * time.Hour
	leafValidity = 5 * 365 * 24 * time.Hour

	// Reissue the leaf before it actually expires. A certificate that lapses
	// at a packing bench presents as "printing stopped working today" with
	// nothing in any application log to explain it.
	renewBefore = 30 * 24 * time.Hour
)

// Ensure loads existing material from dir, or generates it when absent,
// expired or close to expiry.
func Ensure(dir string, hostnames []string) (*Material, error) {
	if len(hostnames) == 0 {
		hostnames = DefaultHostnames
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("certs: cannot create %s: %w", dir, err)
	}

	m := &Material{
		RootPath: filepath.Join(dir, "printbridge-root.crt"),
		CertPath: filepath.Join(dir, "printbridge-tls.crt"),
		KeyPath:  filepath.Join(dir, "printbridge-tls.key"),
	}

	if ok, _ := m.loadExisting(hostnames); ok {
		return m, nil
	}

	if err := m.generate(hostnames); err != nil {
		return nil, err
	}
	m.Generated = true
	return m, nil
}

// loadExisting reports whether usable material is already on disk.
//
// Any doubt - unreadable, expired, nearly expired, or missing a hostname the
// caller now wants - resolves to "regenerate". Regenerating is cheap;
// serving a certificate a browser rejects is a support call.
func (m *Material) loadExisting(hostnames []string) (bool, error) {
	rootPEM, err := os.ReadFile(m.RootPath)
	if err != nil {
		return false, err
	}
	certPEM, err := os.ReadFile(m.CertPath)
	if err != nil {
		return false, err
	}
	keyPEM, err := os.ReadFile(m.KeyPath)
	if err != nil {
		return false, err
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false, fmt.Errorf("certs: %s is not PEM", m.CertPath)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, err
	}

	if time.Now().Add(renewBefore).After(leaf.NotAfter) {
		return false, fmt.Errorf("certs: leaf expires %s", leaf.NotAfter)
	}

	for _, h := range hostnames {
		if !covers(leaf, h) {
			return false, fmt.Errorf("certs: leaf does not cover %q", h)
		}
	}

	m.RootPEM, m.CertPEM, m.KeyPEM = rootPEM, certPEM, keyPEM
	return true, nil
}

func covers(c *x509.Certificate, host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		for _, got := range c.IPAddresses {
			if got.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, got := range c.DNSNames {
		if got == host {
			return true
		}
	}
	return false
}

func (m *Material) generate(hostnames []string) error {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	rootTmpl, err := baseTemplate("PrintBridge Local Root", rootValidity)
	if err != nil {
		return err
	}
	rootTmpl.IsCA = true
	rootTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	rootTmpl.BasicConstraintsValid = true
	rootTmpl.MaxPathLen = 0
	rootTmpl.MaxPathLenZero = true

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	leafTmpl, err := baseTemplate("PrintBridge Local Service", leafValidity)
	if err != nil {
		return err
	}
	leafTmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	leafTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	for _, h := range hostnames {
		if ip := net.ParseIP(h); ip != nil {
			leafTmpl.IPAddresses = append(leafTmpl.IPAddresses, ip)
		} else {
			leafTmpl.DNSNames = append(leafTmpl.DNSNames, h)
		}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		return err
	}

	m.RootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	// Leaf first, then root: TLS peers expect the chain in that order.
	m.CertPEM = append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		m.RootPEM...,
	)
	m.KeyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(leafKey),
	})

	// The root's PRIVATE key is deliberately not persisted. Nothing needs it
	// after this point, and a local root key sitting on a shop-floor PC is a
	// machine-wide certificate forgery risk for no benefit - reissuing simply
	// generates a fresh root.
	if err := os.WriteFile(m.RootPath, m.RootPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(m.CertPath, m.CertPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(m.KeyPath, m.KeyPEM, 0o600)
}

func baseTemplate(cn string, validity time.Duration) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"PrintBridge"},
		},
		// Backdated an hour so a PC whose clock runs slightly fast does not
		// reject a certificate generated moments ago.
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(validity),
	}, nil
}
