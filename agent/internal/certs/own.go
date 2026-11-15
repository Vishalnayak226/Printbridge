package certs

import "crypto/x509"

// ownRootCN is the common name every PrintBridge-generated root carries.
const ownRootCN = "PrintBridge Local Root"

// isOwnRoot reports whether a certificate is one this agent generated.
//
// The full subject is compared rather than searched for a substring, so a
// user's own certificate that merely mentions the name is never touched by
// the uninstall clean-up on any platform.
func isOwnRoot(c *x509.Certificate) bool {
	if c.Subject.CommonName != ownRootCN {
		return false
	}
	return len(c.Subject.Organization) == 1 && c.Subject.Organization[0] == "PrintBridge"
}
