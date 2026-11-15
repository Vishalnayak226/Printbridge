//go:build !windows

package update

// osInstall is nil where no silent installer is built yet (macOS, Linux):
// printbridge.update answers "unsupported" and the page offers the download.
var osInstall func(path string) error
