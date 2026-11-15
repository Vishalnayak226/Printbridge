//go:build windows

package main

import (
	"os"
	"path/filepath"
)

// defaultDataDir is where generated certificates, the log and other agent
// state live: %LOCALAPPDATA%\PrintBridge, the same folder the installer uses.
//
// NOT os.UserConfigDir, which is %APPDATA% (Roaming). Two reasons that is
// wrong here, both found by testing an install/uninstall cycle:
//
//   - Roaming is synchronised to every PC a domain user logs into, so the
//     agent's TLS PRIVATE KEY would follow the user from bench to bench. A
//     machine-local service key has no business roaming.
//   - The installer lives in LOCALAPPDATA, so state in Roaming sat outside
//     its reach and survived uninstall - private key included.
//
// os.UserCacheDir is %LOCALAPPDATA% on Windows. It is named for caches, but
// on Windows it is simply the non-roaming per-user location, which is exactly
// what this is.
func defaultDataDir() string {
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "PrintBridge")
	}
	return "."
}
