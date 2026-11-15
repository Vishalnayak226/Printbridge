package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/ws"
)

// startAskingAgent is startAgent with a person at the PC: ask answers the
// "allow printing?" box, and every question and remembered address is
// reported on the returned channels.
func startAskingAgent(t *testing.T, ask func(string) bool) (string, chan string, chan string) {
	t.Helper()
	origins, err := auth.NewOrigins("https://*.wholeops.in")
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	asked, remembered := make(chan string, 8), make(chan string, 8)
	a := &Agent{Trust: store, Origins: origins, Printer: fakeBackend{},
		Ask:      func(o string) bool { asked <- o; return ask(o) },
		Remember: func(o string) error { remembered <- o; return nil }}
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
	return fmt.Sprintf("127.0.0.1:%d", port), asked, remembered
}

func handshake(t *testing.T, c *client, s *signer) bool {
	t.Helper()
	ack, errMsg := c.send(t, map[string]interface{}{"certificate": s.certPEM, "timestamp": time.Now().UnixMilli()})
	if errMsg != "" {
		t.Fatalf("certificate handshake failed: %s", errMsg)
	}
	var trust struct{ Trusted bool }
	_ = json.Unmarshal(ack, &trust)
	return trust.Trusted
}

func privilegedCall(t *testing.T, c *client, s *signer) string {
	t.Helper()
	ts := time.Now().UnixMilli()
	params := json.RawMessage(`null`)
	_, callErr := c.send(t, map[string]interface{}{
		"call": "printers.find", "params": params, "timestamp": ts,
		"signature": s.sign(t, "printers.find", params, ts), "signAlgorithm": "SHA512",
	})
	return callErr
}

func waitFor(t *testing.T, ch chan string, what string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}
}

// TestAskOnceYes: a client on its own domain is asked about once; Yes trusts
// the waiting page at once, is remembered, and the next page needs no box.
func TestAskOnceYes(t *testing.T) {
	release := make(chan bool)
	addr, asked, remembered := startAskingAgent(t, func(string) bool { return <-release })
	s := newSigner(t)

	if got := handshake(t, dial(t, addr, "https://app.wholeops.in"), s); !got {
		t.Fatal("a built-in wholeops subdomain is trusted without asking")
	}
	c := dial(t, addr, "https://ERP.Client.com")
	if handshake(t, c, s) {
		t.Fatal("an unknown address is not trusted before the person answers")
	}
	if o := waitFor(t, asked, "the question"); o != "https://erp.client.com" {
		t.Fatalf("asked about %q", o)
	}
	if callErr := privilegedCall(t, c, s); callErr == "" {
		t.Fatal("no print while the box is still open")
	}
	release <- true
	if o := waitFor(t, remembered, "the remembered address"); o != "https://erp.client.com" {
		t.Fatalf("remembered %q", o)
	}
	deadline := time.Now().Add(3 * time.Second)
	for privilegedCall(t, c, s) != "" {
		if time.Now().After(deadline) {
			t.Fatal("after Yes the waiting page can print on the same connection")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !handshake(t, dial(t, addr, "https://erp.client.com"), s) {
		t.Fatal("after Yes a new page from that address is trusted at once")
	}
	select {
	case o := <-asked:
		t.Fatalf("asked a second time about %q", o)
	default:
	}
}

// TestAskOnceNo: No refuses, and a page that keeps reconnecting is not asked
// again; a page with no real origin is never asked at all.
func TestAskOnceNo(t *testing.T) {
	addr, asked, _ := startAskingAgent(t, func(string) bool { return false })
	s := newSigner(t)

	c := dial(t, addr, "https://evil.example")
	handshake(t, c, s)
	waitFor(t, asked, "the question")
	time.Sleep(50 * time.Millisecond)
	if callErr := privilegedCall(t, c, s); callErr == "" {
		t.Fatal("after No the page cannot print")
	}
	for i := 0; i < 3; i++ {
		if handshake(t, dial(t, addr, "https://evil.example"), s) {
			t.Fatal("after No a reconnect is still not trusted")
		}
	}
	handshake(t, dial(t, addr, "null"), s)
	time.Sleep(100 * time.Millisecond)
	select {
	case o := <-asked:
		t.Fatalf("asked again, about %q", o)
	default:
	}
}
