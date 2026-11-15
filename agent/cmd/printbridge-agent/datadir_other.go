//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

// defaultDataDir is where the installed agent, its log, the ERP address and
// any generated TLS material live.
//
// macOS: ~/Library/Application Support/PrintBridge. That is Apple's place
// for an app's own persistent data. NOT os.UserCacheDir there, which is
// ~/Library/Caches - macOS may empty it to free space, which would silently
// delete the installed agent and the ERP address with it. (Windows uses the
// cache dir deliberately; the reasoning is in datadir_windows.go.)
//
// Linux: ~/.config/PrintBridge.
func defaultDataDir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "PrintBridge")
	}
	return "."
}
