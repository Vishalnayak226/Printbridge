// Command sign-reference is a complete, runnable PrintBridge signing server.
//
// It is the server half of the contract in docs/PROTOCOL.md: the two endpoints
// client/printbridge.js calls, plus the key/cert management around them. Copy
// it into your app and replace the bare http.HandleFunc wiring with whatever
// router and session auth you already have.
//
//	go run ./examples/sign-reference.go -dir ./printbridge-keys -addr :8099
//
// On first run it generates an RSA-2048 key and a 10-year self-signed
// certificate in -dir. Feed that certificate to scripts/build.ps1 as
// -CertFile and the resulting installer trusts this server.
//
// SECURITY: the signing endpoint is a signing oracle. It will sign any digest
// presented to it, so it must sit behind your normal session auth and be
// rate-limited. The worst case is "someone prints something on a printer in
// your building", which is why this is a caveat and not a reason to avoid the
// design - but it must not be exposed unauthenticated.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The client sends a SHA-256 digest as lowercase hex: exactly 64 hex chars.
// Anything else is a bug or an probe, so reject it rather than signing it.
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type signer struct {
	once sync.Once
	key  *rsa.PrivateKey
	pem  string
	err  error
	dir  string
}

func (s *signer) load() (*rsa.PrivateKey, string, error) {
	s.once.Do(func() {
		keyPath := filepath.Join(s.dir, "printbridge.key")
		crtPath := filepath.Join(s.dir, "printbridge.crt")

		if kb, err := os.ReadFile(keyPath); err == nil {
			cb, err2 := os.ReadFile(crtPath)
			if err2 != nil {
				s.err = err2
				return
			}
			block, _ := pem.Decode(kb)
			if block == nil {
				s.err = os.ErrInvalid
				return
			}
			// Accept either PKCS#1 or PKCS#8; openssl's default changed
			// between versions and both turn up in the wild.
			if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				s.key, s.pem = k, string(cb)
				return
			}
			k8, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				s.err = err
				return
			}
			rk, ok := k8.(*rsa.PrivateKey)
			if !ok {
				s.err = os.ErrInvalid
				return
			}
			s.key, s.pem = rk, string(cb)
			return
		}

		s.key, s.pem, s.err = generate(s.dir, keyPath, crtPath)
	})
	return s.key, s.pem, s.err
}

func generate(dir, keyPath, crtPath string) (*rsa.PrivateKey, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, "", err
	}

	// Ten years: this certificate is only ever a trust anchor baked into an
	// installer, so rotating it means revisiting every provisioned PC. Long
	// validity is the right trade here.
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "PrintBridge Signing",
			Organization: []string{"PrintBridge"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(crtPath, certPEM, 0o644); err != nil {
		return nil, "", err
	}

	log.Printf("generated new key pair in %s", dir)
	log.Printf("build an installer with:  build.ps1 -CertFile %s -AppOrigin \"[*.]your.app\"", crtPath)
	return key, string(certPEM), nil
}

// sign implements the one subtle part of the whole protocol.
//
// The agent verifies with (qz/auth/Certificate.java):
//
//	verifier.update(StringUtils.getBytesUtf8(DigestUtils.sha256Hex(data)));
//	verifier.verify(Base64.decodeBase64(signature));   // SHA512withRSA
//
// so what gets signed is the UTF-8 bytes of the *hex string*, NOT the 32 raw
// digest bytes that string represents. Signing the raw bytes produces a
// signature the agent rejects without a useful error - printing silently
// degrades to prompting on every job. Do not "simplify" this.
func (s *signer) sign(hashHex string) (string, error) {
	key, _, err := s.load()
	if err != nil {
		return "", err
	}
	digest := sha512.Sum512([]byte(hashHex))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, digest[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func main() {
	dir := flag.String("dir", "./printbridge-keys", "directory holding the signing key and certificate")
	addr := flag.String("addr", ":8099", "listen address")
	flag.Parse()

	s := &signer{dir: *dir}
	if _, _, err := s.load(); err != nil {
		log.Fatalf("could not load key material: %v", err)
	}

	// GET /api/v1/print/certificate
	http.HandleFunc("/api/v1/print/certificate", func(w http.ResponseWriter, r *http.Request) {
		// REPLACE THIS with your app's session check.
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_, certPEM, err := s.load()
		if err != nil {
			http.Error(w, "certificate unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"certificate": certPEM})
	})

	// POST /api/v1/print/sign
	http.HandleFunc("/api/v1/print/sign", func(w http.ResponseWriter, r *http.Request) {
		// REPLACE THIS with your app's session check, and rate-limit it.
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Request string `json:"request"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		hashHex := strings.ToLower(strings.TrimSpace(body.Request))
		if !hashPattern.MatchString(hashHex) {
			http.Error(w, "request must be a single lowercase SHA-256 hex digest", http.StatusBadRequest)
			return
		}

		sig, err := s.sign(hashHex)
		if err != nil {
			http.Error(w, "could not sign", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"signature": sig,
			// The client echoes this back as signAlgorithm. It must match the
			// SHA512withRSA verification above.
			"algorithm": "SHA512",
		})
	})

	log.Printf("listening on %s", *addr)
	srv := &http.Server{
		Addr:              *addr,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
