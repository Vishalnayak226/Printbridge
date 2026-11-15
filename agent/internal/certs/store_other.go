//go:build !windows && !darwin

package certs

import "errors"

// Linux has no single system-wide trust store a user can add to without
// root, and each browser keeps its own. Rather than half-support it, wss://
// trust on Linux is left to the administrator (import the generated root
// printed in the log). Plain ws:// - every http:// ERP - needs none of this.

var errUnsupported = errors.New("certs: automatic trust-store install is not supported on this platform; " +
	"import the generated root certificate into the browser by hand")

func InstalledInTrustStore(rootPEM []byte) (bool, error) { return false, errUnsupported }
func InstallInTrustStore(rootPEM []byte) error           { return errUnsupported }
func RemoveOwnRoots() (int, error)                       { return 0, nil }
