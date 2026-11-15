package ws

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultInsecurePorts and DefaultSecurePorts mirror the ports the reference
// client probes, in order. Keeping them identical is what lets an existing
// page find this agent with no change at all.
var (
	DefaultInsecurePorts = []int{8182, 8283, 8384, 8485}
	DefaultSecurePorts   = []int{8181, 8282, 8383, 8484}
)

// Handler processes one decoded call and returns the value to send back.
type Handler func(session *Session, req *Request) (interface{}, error)

// Session is per-connection state.
//
// The presented certificate lives here rather than globally because two pages
// may be connected at once - the ERP in one tab and a marketplace panel in
// another - and each must be judged on its own certificate.
type Session struct {
	Conn *Conn

	// Origin is the page's origin as the BROWSER reported it on the
	// WebSocket handshake. Page JavaScript cannot set or alter this header,
	// which is what makes it usable as a trust signal: a hostile site can
	// claim any certificate it likes, but it cannot claim to be the ERP.
	Origin string

	mu          sync.RWMutex
	certPEM     string
	certTrusted bool
	// Data a feature handler wants to keep for the life of the connection,
	// such as open device handles, so they can be closed when it drops.
	values map[string]interface{}
}

func (s *Session) SetCertificate(pem string, trusted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certPEM, s.certTrusted = pem, trusted
}

func (s *Session) Certificate() (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.certPEM, s.certTrusted
}

// Put and Get hold per-connection feature state.
func (s *Session) Put(key string, v interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = make(map[string]interface{})
	}
	s.values[key] = v
}

func (s *Session) Get(key string) (interface{}, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.values[key]
	return v, ok
}

// Push sends an unsolicited event, used by the status listeners.
func (s *Session) Push(ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.Conn.WriteText(b)
}

// Server accepts WebSocket connections on the loopback interface only.
type Server struct {
	Handler Handler
	OnClose func(*Session)
	Logger  *log.Logger

	mu         sync.Mutex
	listeners  []net.Listener
	boundPort  int
	securePort int
	open       atomic.Int32 // connections open now, on every port
}

// MaxConnections is how many sockets may be open at once. One ERP tab uses
// one, so this is far above what a real till or office PC needs.
const MaxConnections = 32

// ListenInsecure binds the first free port from the list.
//
// Walking the list rather than insisting on 8182 is what lets the agent
// coexist with another instance, but it is better avoided: a client then has
// to probe every port to find us, which costs a visible delay before the
// first print. The installer removes conflicting agents for this reason.
func (s *Server) ListenInsecure(ports []int) (int, error) {
	var lastErr error
	for _, p := range ports {
		// Loopback only. Binding 0.0.0.0 would expose local printers and
		// local devices to the whole network, which is a far bigger promise
		// than this agent is meant to make.
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			lastErr = err
			continue
		}
		s.mu.Lock()
		s.listeners = append(s.listeners, ln)
		s.boundPort = p
		s.mu.Unlock()

		go s.serve(ln)
		return p, nil
	}
	return 0, fmt.Errorf("ws: no free port in %v (last error: %v)", ports, lastErr)
}

func (s *Server) serve(ln net.Listener) {
	srv := &http.Server{
		Handler: http.HandlerFunc(s.handleHTTP),
		// A client that opens a socket and says nothing must not hold a
		// goroutine forever.
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.logf("listener stopped: %v", err)
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// A plain GET is how a human checks the agent is alive, so answer it
	// rather than leaving them staring at a failed connection.
	if r.Header.Get("Upgrade") == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "PrintBridge agent is running.\n")
		return
	}

	// Any web page can open sockets here; a cap keeps one from tying up
	// the agent's memory with hundreds of them.
	if s.open.Add(1) > MaxConnections {
		s.open.Add(-1)
		s.logf("refused a connection from %q: %d already open", r.Header.Get("Origin"), MaxConnections)
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	defer s.open.Add(-1)

	conn, err := Accept(w, r)
	if err != nil {
		s.logf("handshake failed from %s: %v", r.RemoteAddr, err)
		return
	}

	session := &Session{Conn: conn, Origin: r.Header.Get("Origin")}
	defer func() {
		if s.OnClose != nil {
			s.OnClose(session)
		}
		conn.Close()
	}()

	s.logf("connected: %s", conn.RemoteAddr())

	for {
		msg, err := conn.ReadMessage()
		if err != nil {
			if !ErrClosed(err) {
				s.logf("read error from %s: %v", conn.RemoteAddr(), err)
			}
			return
		}

		var req Request
		if err := json.Unmarshal(msg, &req); err != nil {
			s.logf("malformed message from %s: %v", conn.RemoteAddr(), err)
			continue
		}

		s.dispatch(session, &req)
	}
}

func (s *Server) dispatch(session *Session, req *Request) {
	result, err := s.Handler(session, req)

	// A call with no uid wants no reply (the certificate handshake is one),
	// but an error still deserves to be logged rather than swallowed.
	if req.UID == "" {
		if err != nil {
			s.logf("call %q failed: %v", req.Call, err)
		}
		return
	}

	resp := Response{UID: req.UID}
	if err != nil {
		resp.Error = err.Error()
	} else {
		resp.Result = result
	}

	b, mErr := json.Marshal(resp)
	if mErr != nil {
		// The result did not survive encoding; report that rather than
		// leaving the caller's promise pending forever.
		b, _ = json.Marshal(Response{UID: req.UID, Error: "result could not be encoded"})
	}
	if wErr := session.Conn.WriteText(b); wErr != nil {
		s.logf("reply to %q failed: %v", req.Call, wErr)
	}
}

// Close stops every listener.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	for _, ln := range s.listeners {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.listeners = nil
	return firstErr
}

// Port reports the bound insecure port, for the tray UI and diagnostics.
func (s *Server) Port() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundPort
}

func (s *Server) logf(format string, args ...interface{}) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

// ListenSecure binds the first free port from the list with TLS, serving
// wss:// for pages loaded over https://.
//
// This is not optional in practice. A browser refuses to open a ws:// socket
// from an https:// page (mixed content), so an ERP served over HTTPS can only
// reach the agent this way - a ws://-only agent is invisible to it.
func (s *Server) ListenSecure(ports []int, cfg *tls.Config) (int, error) {
	if cfg == nil {
		return 0, errors.New("ws: ListenSecure needs a TLS config")
	}

	var lastErr error
	for _, p := range ports {
		// Loopback only, exactly as the insecure listener: TLS protects the
		// transport, it does not make exposing local printers to the network
		// a reasonable thing to do.
		ln, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p), cfg)
		if err != nil {
			lastErr = err
			continue
		}

		s.mu.Lock()
		s.listeners = append(s.listeners, ln)
		s.securePort = p
		s.mu.Unlock()

		go s.serve(ln)
		return p, nil
	}
	return 0, fmt.Errorf("ws: no free secure port in %v (last error: %v)", ports, lastErr)
}

// SecurePort reports the bound wss:// port, for diagnostics.
func (s *Server) SecurePort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.securePort
}
