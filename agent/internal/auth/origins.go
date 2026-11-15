package auth

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
)

// Origins is the set of web origins allowed to print through this agent.
//
// This is what lets deployment take a single input - the ERP's URL - instead
// of a certificate file copied onto every PC. When a page connects, the
// browser stamps the WebSocket handshake with an Origin header that the
// page's own JavaScript cannot set or change. If that origin is on this list,
// the certificate the page presents is trusted for that connection.
//
// Why that is safe:
//
//   - A hostile website cannot impersonate the ERP: it can send any
//     certificate it likes, but the browser reports ITS origin, not the ERP's.
//   - Every privileged call is still signature-checked against the presented
//     certificate, whose private key never leaves the ERP server.
//   - A local program could forge the header, but a local program can already
//     drive the printer directly; it gains nothing from this agent.
//
// Matching is EXACT (scheme, host and port), never a substring or suffix. A
// lax match is how "erp.acme.com" ends up also trusting "erp.acme.com.evil.io".
// The one exception is written out on purpose: "https://*.acme.com" allows
// every subdomain of acme.com - on a whole-label boundary, same scheme, same
// port - for a vendor that gives each client its own subdomain.
type Origins struct {
	mu      sync.RWMutex
	allowed map[string]bool
	// wild holds "scheme://*.domain[:port]" entries.
	wild map[string]bool
}

// NewOrigins builds an allow-list from URLs as a person would type them:
// "https://erp.acme.com", "erp.acme.com/login", "http://192.168.1.5:8080".
// Anything after the host is ignored.
func NewOrigins(urls ...string) (*Origins, error) {
	o := &Origins{allowed: make(map[string]bool), wild: make(map[string]bool)}
	for _, u := range urls {
		if strings.TrimSpace(u) == "" {
			continue
		}
		if err := o.Add(u); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// Add allows one more origin, or with "*." before the domain every subdomain
// of it ("https://*.acme.com").
func (o *Origins) Add(raw string) error {
	if wildKey, isWild, err := normalizeWildcard(raw); isWild {
		if err != nil {
			return err
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		o.wild[wildKey] = true
		return nil
	}
	key, err := NormalizeOrigin(raw)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.allowed[key] = true
	// A page on the same machine may be opened as either localhost or
	// 127.0.0.1 depending on how someone typed it. Both are loopback, so
	// allowing one allows the other rather than failing on a technicality.
	if alt := loopbackTwin(key); alt != "" {
		o.allowed[alt] = true
	}
	return nil
}

// Allows reports whether a browser-reported Origin header is on the list.
// An empty origin - a non-browser client - is never allowed by this path.
func (o *Origins) Allows(origin string) bool {
	if strings.TrimSpace(origin) == "" || origin == "null" {
		return false
	}
	key, err := NormalizeOrigin(origin)
	if err != nil {
		return false
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.allowed[key] {
		return true
	}
	if len(o.wild) == 0 {
		return false
	}
	u, err := url.Parse(key)
	if err != nil {
		return false
	}
	host, port := u.Hostname(), u.Port()
	if net.ParseIP(host) != nil {
		return false
	}
	if port != "" {
		port = ":" + port
	}
	// Each parent domain of the host, on a dot: a.b.acme.com tries
	// *.b.acme.com, then *.acme.com, then *.com. "evilacme.com" never
	// produces "acme.com", so it cannot match *.acme.com.
	for i := strings.IndexByte(host, '.'); i >= 0; {
		if o.wild[u.Scheme+"://*."+host[i+1:]+port] {
			return true
		}
		next := strings.IndexByte(host[i+1:], '.')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return false
}

// normalizeWildcard reads "https://*.acme.com[:port]" (or "*.acme.com") as
// the key "https://*.acme.com[:port]". isWild is false for a plain address.
// A wildcard over a bare top-level name ("*.com") or an IP is refused.
func normalizeWildcard(raw string) (key string, isWild bool, err error) {
	s := strings.TrimSpace(raw)
	rest := s
	if i := strings.Index(s, "://"); i >= 0 {
		rest = s[i+3:]
	}
	if !strings.HasPrefix(rest, "*.") {
		return "", false, nil
	}
	// Normalise with a placeholder label, then put the * back.
	plain, err := NormalizeOrigin(strings.Replace(s, "*.", "wildcard.", 1))
	if err != nil {
		return "", true, err
	}
	u, err := url.Parse(plain)
	if err != nil {
		return "", true, err
	}
	domain := strings.TrimPrefix(u.Hostname(), "wildcard.")
	if !strings.Contains(domain, ".") || net.ParseIP(domain) != nil || strings.Contains(domain, "*") {
		return "", true, fmt.Errorf("auth: %q is too wide - name a domain such as *.example.com", raw)
	}
	key = u.Scheme + "://*." + domain
	if p := u.Port(); p != "" {
		key += ":" + p
	}
	return key, true, nil
}

// List returns the allowed origins, for the log and the tray menu.
func (o *Origins) List() []string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make([]string, 0, len(o.allowed)+len(o.wild))
	for k := range o.allowed {
		out = append(out, k)
	}
	for k := range o.wild {
		out = append(out, k)
	}
	return out
}

// Count reports how many origins are allowed.
func (o *Origins) Count() int {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return len(o.allowed) + len(o.wild)
}

// NormalizeOrigin reduces a URL to the scheme://host[:port] form browsers
// send in the Origin header, so that the forms people actually type compare
// equal to what arrives on the wire.
//
//	"https://ERP.Acme.com/"         -> "https://erp.acme.com"
//	"https://erp.acme.com:443/app"  -> "https://erp.acme.com"
//	"erp.acme.com"                  -> "https://erp.acme.com"
//	"http://localhost:8080/#/home"  -> "http://localhost:8080"
func NormalizeOrigin(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("auth: empty URL")
	}
	// Someone typing a bare host most likely means the secure site.
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("auth: %q is not a valid URL: %w", raw, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("auth: %q must start with http:// or https://", raw)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("auth: %q has no host name", raw)
	}

	port := u.Port()
	// Browsers omit the default port from Origin, so a configured ":443"
	// must be dropped too or it never matches.
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}

	// IPv6 literals need their brackets back once a port is attached.
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

// loopbackTwin returns the localhost/127.0.0.1 counterpart of an origin, or
// "" when the origin is not a loopback one.
func loopbackTwin(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	var twin string
	switch {
	case host == "localhost":
		twin = "127.0.0.1"
	case host == "127.0.0.1":
		twin = "localhost"
	default:
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return ""
		}
		return ""
	}
	if p := u.Port(); p != "" {
		return u.Scheme + "://" + twin + ":" + p
	}
	return u.Scheme + "://" + twin
}
