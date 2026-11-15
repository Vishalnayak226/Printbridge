//go:build !windows && !darwin

package startup

import "errors"

// On Linux, start-at-login varies by desktop and init system; it is left to
// the administrator (a systemd --user unit or an XDG autostart entry).

var errUnsupported = errors.New("startup: automatic start-at-login is not set up on this platform")

func Enable(extraArgs ...string) error { return errUnsupported }
func Enabled() (bool, string, error)   { return false, "", nil }
func Disable() error                   { return nil }
