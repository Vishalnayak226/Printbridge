package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func portOf(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	_, p, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fmt.Sscan(p, &n)
	return n
}

func TestAgentAlreadyRunning(t *testing.T) {
	ours := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "PrintBridge agent is running.\n")
	}))
	defer ours.Close()
	if !agentAlreadyRunning(portOf(t, ours)) {
		t.Error("should recognise a running PrintBridge")
	}

	// Some other program on the port (an old QZ Tray, say) is NOT a running
	// PrintBridge: start normally and take the next port.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "QZ Tray\n")
	}))
	defer other.Close()
	if agentAlreadyRunning(portOf(t, other)) {
		t.Error("another program on the port must not count as PrintBridge")
	}

	// Nothing listening at all.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	free := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if agentAlreadyRunning(free) {
		t.Error("an empty port must not count as running")
	}
}
