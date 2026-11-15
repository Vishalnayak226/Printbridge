//go:build !windows

package startup

// RegisterWakeLink is Windows-only for now: macOS registers a URL scheme in
// the app bundle's Info.plist, which the Mac build does not carry yet.
func RegisterWakeLink(extraArgs ...string) error { return nil }
