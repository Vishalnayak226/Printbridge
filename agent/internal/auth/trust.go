package auth

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Store holds the certificates this agent trusts for silent printing.
//
// Trust model, deliberately simpler than QZ Tray's:
//
//   - A provisioned root (or self-signed leaf) in the trust directory means
//     any page presenting it, or a certificate chaining to it, prints with no
//     prompt. This is the normal path and the one the installer sets up.
//   - Everything else is untrusted. There is NO interactive "Allow this site
//     to print?" dialog and no persisted allow-list.
//
// Dropping the prompt is a security decision, not just a simplification. The
// prompt is the weakest link in QZ's model: it trains operators to click
// Allow, and one wrong click grants a hostile page durable access to local
// printers. An install-time provisioned root cannot be socially engineered at
// the packing bench. The cost is that ad-hoc "just let this one page print"
// stops working - which is the intended trade.
type Store struct {
	mu    sync.RWMutex
	dir   string
	roots *x509.CertPool
	// leaves holds exact-match trusted certs, for the common case of a
	// self-signed server certificate that is its own root. x509 chain
	// verification rejects a self-signed leaf unless it is in the pool AND
	// marked CA, and servers in the wild are inconsistent about setting
	// IsCA, so an exact fingerprint match is checked first.
	leaves map[string]*x509.Certificate
}

// NewStore loads every *.crt and *.pem in dir.
//
// A missing or empty directory is NOT an error: the agent starts, serves
// unsigned calls like getVersion so a setup page can still detect it, and
// refuses every privileged call. That is far more diagnosable than failing to
// start, which looks identical to "the agent isn't installed".
func NewStore(dir string) (*Store, error) {
	s := &Store{
		dir:    dir,
		roots:  x509.NewCertPool(),
		leaves: make(map[string]*x509.Certificate),
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload re-reads the trust directory, so a newly provisioned certificate
// takes effect without restarting the agent.
func (s *Store) Reload() error {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("auth: cannot read trust directory %s: %w", s.dir, err)
	}

	roots := x509.NewCertPool()
	leaves := make(map[string]*x509.Certificate)

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".crt", ".pem", ".cer":
		default:
			continue
		}

		path := filepath.Join(s.dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			// One unreadable file must not blind the agent to the others.
			continue
		}
		certs, err := parsePEMChain(string(data))
		if err != nil {
			continue
		}
		for _, c := range certs {
			roots.AddCert(c)
			leaves[fingerprint(c)] = c
		}
	}

	s.mu.Lock()
	s.roots, s.leaves = roots, leaves
	s.mu.Unlock()
	return nil
}

// IsTrusted reports whether cert is trusted for privileged calls.
func (s *Store) IsTrusted(cert *x509.Certificate) error {
	if cert == nil {
		return ErrNoCertificate
	}

	s.mu.RLock()
	roots, leaves := s.roots, s.leaves
	s.mu.RUnlock()

	if len(leaves) == 0 {
		return fmt.Errorf("%w: no certificates provisioned in %s", ErrUntrusted, s.dir)
	}

	// Expiry is checked explicitly so the error says so. A silently expired
	// provisioned certificate otherwise presents as "signature rejected",
	// sending whoever debugs it after the signing code instead of the clock.
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("%w: certificate is not valid until %s", ErrUntrusted, cert.NotBefore.Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("%w: certificate expired on %s", ErrUntrusted, cert.NotAfter.Format(time.RFC3339))
	}

	// Exact match first - covers the self-signed server certificate that is
	// both leaf and root, which is what cmd/qzcert produces.
	if _, ok := leaves[fingerprint(cert)]; ok {
		return nil
	}

	// Otherwise require a chain to a provisioned root. KeyUsageAny because
	// these are print-signing certificates, not TLS server certificates, and
	// insisting on ExtKeyUsageServerAuth would reject perfectly good ones.
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: now,
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrUntrusted, err)
	}
	return nil
}

// Count reports how many certificates are provisioned, for the status page.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.leaves)
}

// Dir reports the trust directory, for diagnostics.
func (s *Store) Dir() string { return s.dir }

func parsePEMChain(text string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("auth: malformed certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("auth: no CERTIFICATE block in PEM data")
	}
	return out, nil
}

// fingerprint keys a certificate by its full DER bytes rather than a hash of
// them - these sets are tiny, and it removes any question of collisions.
func fingerprint(c *x509.Certificate) string { return string(c.Raw) }
