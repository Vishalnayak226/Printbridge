//go:build darwin || linux

package print

import (
	"os"
	"path/filepath"
	"runtime"
)

// Where to find a headless renderer on macOS and Linux.
//
// macOS has no Chromium engine of its own (Safari cannot render headlessly
// from the command line), so HTML printing on a Mac needs Chrome, Edge or
// Chromium installed. Without one, HTML jobs fail with a message saying so -
// PDF and raw printer languages are unaffected.
func browserCandidates() []string {
	if runtime.GOOS != "darwin" {
		return nil // Linux: found by name on PATH below
	}
	var out []string
	apps := []string{
		"Google Chrome.app/Contents/MacOS/Google Chrome",
		"Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"Chromium.app/Contents/MacOS/Chromium",
		"Brave Browser.app/Contents/MacOS/Brave Browser",
	}
	roots := []string{"/Applications"}
	// Browsers installed without admin rights land in ~/Applications.
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	for _, root := range roots {
		for _, app := range apps {
			out = append(out, filepath.Join(root, app))
		}
	}
	return out
}

var browserPathNames = []string{
	"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge",
}
