package agent

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/print"
	"printbridge/agent/internal/ws"
)

// fakeBackend lets the trust tests run without touching real printers.
type fakeBackend struct{}

func (fakeBackend) List() ([]print.Printer, error) {
	return []print.Printer{{Name: "Test Printer", Default: true}}, nil
}
func (fakeBackend) Default() (string, error)                               { return "Test Printer", nil }
func (fakeBackend) PrintRaw(string, string, []byte) error                  { return nil }
func (fakeBackend) PrintPDF(string, string, []byte, print.Options) error   { return nil }
func (fakeBackend) PrintHTML(string, string, string, print.Options) error  { return nil }
func (fakeBackend) PrintImage(string, string, []byte, print.Options) error { return nil }

// signer is a throwaway "ERP server": its own key and certificate, signing
// exactly the way engines/qz_print.go does.
type signer struct {
	key     *rsa.PrivateKey
	certPEM string
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test ERP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{
		key:     key,
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
}

func (s *signer) sign(t *testing.T, call string, params json.RawMessage, ts int64) string {
	t.Helper()
	signed, err := auth.SignedString(call, params, ts)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(signed)
	digest := sha512.Sum512([]byte(hex.EncodeToString(h[:])))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA512, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// client speaks just enough WebSocket to send a chosen Origin header, which a
// browser does automatically and which the standard Node/browser APIs will
// not let a test set by hand.
type client struct {
	conn net.Conn
	br   *bufio.Reader
	seq  int
}

func dial(t *testing.T, addr, origin string) *client {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	req := "GET / HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n"
	if origin != "" {
		req += "Origin: " + origin + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("handshake status %d", resp.StatusCode)
	}
	return &client{conn: conn, br: br}
}

// send writes one masked text frame and reads back the reply.
func (c *client) send(t *testing.T, msg map[string]interface{}) (json.RawMessage, string) {
	t.Helper()
	c.seq++
	msg["uid"] = fmt.Sprintf("u%d", c.seq)
	payload, _ := json.Marshal(msg)

	frame := []byte{0x81}
	n := len(payload)
	switch {
	case n < 126:
		frame = append(frame, 0x80|byte(n))
	case n <= 0xFFFF:
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	default:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, uint64(n))
		frame = append(append(frame, 0x80|127), b...)
	}
	mask := []byte{1, 2, 3, 4}
	frame = append(frame, mask...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := c.conn.Write(frame); err != nil {
		t.Fatal(err)
	}

	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		t.Fatal(err)
	}
	ln := int(hdr[1] & 0x7F)
	switch ln {
	case 126:
		ext := make([]byte, 2)
		io.ReadFull(c.br, ext)
		ln = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		io.ReadFull(c.br, ext)
		ln = int(binary.BigEndian.Uint64(ext))
	}
	body := make([]byte, ln)
	if _, err := io.ReadFull(c.br, body); err != nil {
		t.Fatal(err)
	}

	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("bad reply %q: %v", body, err)
	}
	return resp.Result, resp.Error
}

// signedCall presents the certificate, then makes one signed privileged call.
func signedCall(t *testing.T, c *client, s *signer) (bool, string) {
	t.Helper()
	ack, errMsg := c.send(t, map[string]interface{}{
		"certificate": s.certPEM, "timestamp": time.Now().UnixMilli(),
	})
	if errMsg != "" {
		t.Fatalf("certificate handshake failed: %s", errMsg)
	}
	var trust struct{ Trusted bool }
	_ = json.Unmarshal(ack, &trust)

	ts := time.Now().UnixMilli()
	params := json.RawMessage(`null`)
	_, callErr := c.send(t, map[string]interface{}{
		"call": "printers.find", "params": params, "timestamp": ts,
		"signature": s.sign(t, "printers.find", params, ts), "signAlgorithm": "SHA512",
	})
	return trust.Trusted, callErr
}

func startAgent(t *testing.T, allowed ...string) string {
	t.Helper()
	origins, err := auth.NewOrigins(allowed...)
	if err != nil {
		t.Fatal(err)
	}
	// An EMPTY trust store, deliberately: these tests prove origin trust works
	// on its own, with no certificate copied anywhere.
	store, err := auth.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{Trust: store, Origins: origins, Printer: fakeBackend{}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	srv := &ws.Server{Handler: a.Handle}
	if _, err := srv.ListenInsecure([]int{port}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// TestOriginTrust is the whole "just give the URL" promise: a page from the
// configured ERP prints with NO certificate provisioned anywhere.
func TestOriginTrust(t *testing.T) {
	addr := startAgent(t, "https://erp.acme.com")
	s := newSigner(t)

	trusted, callErr := signedCall(t, dial(t, addr, "https://erp.acme.com"), s)
	if !trusted {
		t.Fatal("page from the configured ERP origin was not trusted")
	}
	if callErr != "" {
		t.Fatalf("signed call from the configured origin was refused: %s", callErr)
	}
}

// TestOriginTrustRefusesOthers proves a hostile site cannot ride along. Each
// presents a perfectly valid certificate and correct signature - the only
// thing wrong is where the page came from, and that alone must stop it.
func TestOriginTrustRefusesOthers(t *testing.T) {
	addr := startAgent(t, "https://erp.acme.com")
	s := newSigner(t)

	for _, origin := range []string{
		"https://evil.example",
		"https://erp.acme.com.evil.io",
		"http://erp.acme.com",
		"null",
		"", // non-browser client with no provisioned certificate
	} {
		trusted, callErr := signedCall(t, dial(t, addr, origin), s)
		if trusted {
			t.Errorf("origin %q was trusted - it must not be", origin)
		}
		if callErr == "" {
			t.Errorf("origin %q completed a privileged call - it must be refused", origin)
		}
	}
}

// TestOriginTrustStillChecksSignature: trusting the origin must not mean
// trusting unsigned or forged requests from it.
func TestOriginTrustStillChecksSignature(t *testing.T) {
	addr := startAgent(t, "https://erp.acme.com")
	s := newSigner(t)
	c := dial(t, addr, "https://erp.acme.com")

	if _, e := c.send(t, map[string]interface{}{
		"certificate": s.certPEM, "timestamp": time.Now().UnixMilli(),
	}); e != "" {
		t.Fatal(e)
	}

	ts := time.Now().UnixMilli()
	_, callErr := c.send(t, map[string]interface{}{
		"call": "printers.find", "params": json.RawMessage(`null`), "timestamp": ts,
		"signature":     base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 256))),
		"signAlgorithm": "SHA512",
	})
	if callErr == "" {
		t.Fatal("a forged signature from a trusted origin was accepted")
	}
}
