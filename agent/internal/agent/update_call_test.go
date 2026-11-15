package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/update"
	"printbridge/agent/internal/ws"
)

// callAs presents the signer's certificate on a session from origin, then
// makes one signed call, the way the ERP does.
func callAs(t *testing.T, a *Agent, origin string, s *signer, call string, params string) (interface{}, error) {
	t.Helper()
	sess := &ws.Session{Origin: origin}
	if _, err := a.Handle(sess, &ws.Request{Certificate: s.certPEM, Timestamp: time.Now().UnixMilli()}); err != nil {
		t.Fatalf("certificate handshake: %v", err)
	}
	ts := time.Now().UnixMilli()
	raw := json.RawMessage(params)
	return a.Handle(sess, &ws.Request{Call: call, Params: raw, Timestamp: ts,
		Signature: s.sign(t, call, raw, ts), SignAlgo: "SHA512"})
}

// TestUpdateOnlyFromAnAllowedAddress: the update file is fetched from the
// asking page's site, so a caller trusted only by a pinned certificate - from
// any site at all - must not be able to point the agent somewhere.
func TestUpdateOnlyFromAnAllowedAddress(t *testing.T) {
	s := newSigner(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "erp.crt"), []byte(s.certPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := auth.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	origins, _ := auth.NewOrigins("https://erp.acme.com")
	a := &Agent{Trust: store, Origins: origins, Printer: fakeBackend{},
		Updater: &update.Updater{Current: BuildVersion, Dir: t.TempDir()}}

	res, err := callAs(t, a, "https://erp.acme.com", s, "printbridge.update", `{"path":"/downloads/printbridge-update.json"}`)
	if err != nil {
		t.Fatalf("allowed page: %v", err)
	}
	if r, ok := res.(update.Result); !ok || r.Status != "off" || r.Current != BuildVersion {
		t.Fatalf("allowed page got %#v, want status off (no release key in a test build)", res)
	}

	_, err = callAs(t, a, "https://evil.example", s, "printbridge.update", `null`)
	if err == nil || !strings.Contains(err.Error(), "allowed address") {
		t.Fatalf("page from another site with a pinned certificate: err = %v, want refused", err)
	}

	// Unsigned, the call never reaches the updater at all.
	sess := &ws.Session{Origin: "https://erp.acme.com"}
	if _, err := a.Handle(sess, &ws.Request{Call: "printbridge.update"}); err == nil {
		t.Fatal("printbridge.update was accepted without a certificate and signature")
	}
}

func TestNetworkingHostname(t *testing.T) {
	s := newSigner(t)
	store, _ := auth.NewStore(t.TempDir())
	origins, _ := auth.NewOrigins("https://erp.acme.com")
	a := &Agent{Trust: store, Origins: origins, Printer: fakeBackend{}}
	res, err := callAs(t, a, "https://erp.acme.com", s, "networking.hostname", `null`)
	want, _ := os.Hostname()
	if err != nil || res != want {
		t.Fatalf("networking.hostname = %v, %v; want %q", res, err, want)
	}
}

func TestIdleTracksPrints(t *testing.T) {
	a := &Agent{}
	if !a.Idle() {
		t.Fatal("a new agent is not idle")
	}
	a.printing.Add(1)
	if a.Idle() {
		t.Fatal("idle while a print is running")
	}
	a.printing.Add(-1)
	if !a.Idle() {
		t.Fatal("not idle after the print finished")
	}
}
