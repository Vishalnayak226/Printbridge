package auth

import "testing"

func TestNormalizeOrigin(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://erp.acme.com", "https://erp.acme.com"},
		{"https://ERP.Acme.com/", "https://erp.acme.com"},
		{"https://erp.acme.com:443/app/login", "https://erp.acme.com"},
		{"erp.acme.com", "https://erp.acme.com"},
		{"http://localhost:8080/#/home", "http://localhost:8080"},
		{"http://192.168.1.50:8080", "http://192.168.1.50:8080"},
		{"http://erp.acme.com:80", "http://erp.acme.com"},
		{"  https://erp.acme.com  ", "https://erp.acme.com"},
	}
	for _, c := range cases {
		got, err := NormalizeOrigin(c.in)
		if err != nil {
			t.Errorf("NormalizeOrigin(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("NormalizeOrigin(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeOriginRejects(t *testing.T) {
	for _, bad := range []string{"", "   ", "ftp://erp.acme.com", "https://"} {
		if _, err := NormalizeOrigin(bad); err == nil {
			t.Errorf("NormalizeOrigin(%q) should fail", bad)
		}
	}
}

// TestOriginsSecurity is the test that matters. Every "should NOT allow" row
// is a way a hostile page could otherwise get trusted.
func TestOriginsSecurity(t *testing.T) {
	o, err := NewOrigins("https://erp.acme.com")
	if err != nil {
		t.Fatal(err)
	}

	allow := []string{
		"https://erp.acme.com",
		"https://ERP.ACME.COM",
		"https://erp.acme.com:443",
	}
	for _, origin := range allow {
		if !o.Allows(origin) {
			t.Errorf("should allow %q", origin)
		}
	}

	deny := []string{
		"https://erp.acme.com.evil.io", // suffix trick
		"https://evil-erp.acme.com",    // lookalike subdomain
		"https://evilerp.acme.com",     // prefix trick
		"https://acme.com",             // parent domain
		"https://sub.erp.acme.com",     // unconfigured subdomain
		"http://erp.acme.com",          // same host, insecure scheme
		"https://erp.acme.com:8443",    // same host, other port
		"https://erp.acme.co",          // typosquat
		"",                             // non-browser client
		"null",                         // sandboxed iframe / file://
	}
	for _, origin := range deny {
		if o.Allows(origin) {
			t.Errorf("MUST NOT allow %q", origin)
		}
	}
}

func TestOriginsLoopbackTwin(t *testing.T) {
	o, err := NewOrigins("http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	if !o.Allows("http://127.0.0.1:8080") {
		t.Error("localhost should also allow 127.0.0.1 on the same port")
	}
	// The twin must keep the port: allowing :8080 must not open every port.
	if o.Allows("http://127.0.0.1:9999") || o.Allows("http://localhost:9999") {
		t.Error("loopback allowance must not extend to other ports")
	}
	if o.Allows("https://localhost:8080") {
		t.Error("loopback allowance must not change the scheme")
	}
}

// TestWildcardOrigins: "https://*.wholeops.in" is every client subdomain of
// the ERP's own domain - and nothing a lookalike can register.
func TestWildcardOrigins(t *testing.T) {
	o, err := NewOrigins("https://*.wholeops.in", "https://wholeops.in")
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{
		"https://app.wholeops.in",
		"https://shop.wholeops.in",
		"https://APP.Wholeops.in",
		"https://staging.app.wholeops.in",
		"https://app.wholeops.in:443",
		"https://wholeops.in",
	}
	refuse := []string{
		"https://wholeops.in.evil.com",
		"https://app.wholeops.in.evil.com",
		"https://evilwholeops.in",
		"https://app-wholeops.in",
		"http://app.wholeops.in",
		"https://app.wholeops.in:8443",
		"https://wholeops.io",
		"https://in",
		"null",
		"",
	}
	for _, origin := range allow {
		if !o.Allows(origin) {
			t.Errorf("should allow %q", origin)
		}
	}
	for _, origin := range refuse {
		if o.Allows(origin) {
			t.Errorf("must NOT allow %q", origin)
		}
	}
	for _, tooWide := range []string{"https://*.in", "*.com", "https://*.127.0.0.1", "https://*.*.acme.com"} {
		if err := o.Add(tooWide); err == nil {
			t.Errorf("Add(%q) should be refused as too wide", tooWide)
		}
	}
	if err := o.Add("*.acme.com"); err != nil || !o.Allows("https://erp.acme.com") || o.Allows("http://erp.acme.com") {
		t.Errorf("a bare *.acme.com means https only: %v", err)
	}
	if err := o.Add("http://*.shop.lan:8080"); err != nil || !o.Allows("http://till1.shop.lan:8080") || o.Allows("http://till1.shop.lan") {
		t.Errorf("a wildcard keeps its scheme and port: %v", err)
	}
}
