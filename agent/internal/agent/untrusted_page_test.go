package agent

import (
	"bufio"
	"net"
	"net/http"
	"testing"
	"time"

	"printbridge/agent/internal/ws"
)

// TestConnectionCap: a page that opens socket after socket is refused past
// ws.MaxConnections, and a closed socket frees its place.
func TestConnectionCap(t *testing.T) {
	addr := startAgent(t, "https://*.wholeops.in")
	open := make([]*client, 0, ws.MaxConnections)
	for i := 0; i < ws.MaxConnections; i++ {
		open = append(open, dial(t, addr, "https://evil.example"))
	}
	status := func() int {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if got := status(); got != http.StatusServiceUnavailable {
		t.Fatalf("socket %d got status %d, want 503", ws.MaxConnections+1, got)
	}
	open[0].conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for status() != http.StatusSwitchingProtocols {
		if time.Now().After(deadline) {
			t.Fatal("a closed socket frees its place")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestUnsignedCallsNeedTrustedPage: any web page can open the socket, but
// beyond the getVersion handshake it learns nothing (the PC's name, its
// printers) unless this computer trusts it.
func TestUnsignedCallsNeedTrustedPage(t *testing.T) {
	addr := startAgent(t, "https://*.wholeops.in")
	for _, tc := range []struct {
		origin string
		trust  bool
	}{
		{"https://evil.example", false},
		{"null", false},
		{"https://wholeops.in.evil.example", false},
		{"https://app.wholeops.in", true},
	} {
		c := dial(t, addr, tc.origin)
		if _, errMsg := c.send(t, map[string]interface{}{"call": "getVersion"}); errMsg != "" {
			t.Fatalf("%s: getVersion answers every page, got %q", tc.origin, errMsg)
		}
		for _, call := range []string{"websocket.getNetworkInfo", "printers.getStatus"} {
			_, errMsg := c.send(t, map[string]interface{}{"call": call})
			if tc.trust && errMsg != "" {
				t.Fatalf("%s: %s answers a trusted page, got %q", tc.origin, call, errMsg)
			}
			if !tc.trust && errMsg == "" {
				t.Fatalf("%s: %s must not answer a page this computer does not trust", tc.origin, call)
			}
		}
	}
}

// TestAskNoFlood: a site cannot bury the screen in "allow printing?" boxes by
// connecting from many addresses - one box at a time, and none after
// MaxRefusals answers of No.
func TestAskNoFlood(t *testing.T) {
	release := make(chan bool)
	addr, asked, _ := startAskingAgent(t, func(string) bool { return <-release })
	s := newSigner(t)
	quiet := func(why string) {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		select {
		case o := <-asked:
			t.Fatalf("%s, but asked about %q", why, o)
		default:
		}
	}

	handshake(t, dial(t, addr, "https://a.example"), s)
	waitFor(t, asked, "the first question")
	handshake(t, dial(t, addr, "https://b.example"), s)
	quiet("one box at a time")
	release <- false
	time.Sleep(50 * time.Millisecond)

	for i, o := range []string{"https://b.example", "https://c.example"} {
		handshake(t, dial(t, addr, o), s)
		if got := waitFor(t, asked, "question "+o); got != o {
			t.Fatalf("question %d was about %q, want %q", i+2, got, o)
		}
		release <- false
		time.Sleep(50 * time.Millisecond)
	}
	handshake(t, dial(t, addr, "https://d.example"), s)
	quiet("no more boxes after three answers of No")
}
