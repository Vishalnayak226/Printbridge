//go:build darwin

package startup

// macOS start-at-login, through a per-user LaunchAgent.
//
// The per-user form (~/Library/LaunchAgents) needs no administrator rights
// and runs in the user's session, where their printers are - the same
// reasoning as the per-user Run entry on Windows.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// PlistPath is where the LaunchAgent lives.
func PlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchAgentLabel+".plist"), nil
}

// Enable writes the LaunchAgent for this executable. It does not start it -
// see Load - because an agent that is already running under launchd calls
// this on every start, and must not ask launchd to start a second copy.
func Enable(extraArgs ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	return EnableFor(exe, extraArgs...)
}

// EnableFor writes the LaunchAgent for a given installed program. The
// installer (the .app's launcher) uses this to register the copy it has just
// put in place, rather than itself.
func EnableFor(exe string, extraArgs ...string) error {
	// Refuse to register a copy that is still inside an .app bundle: when
	// opened from Downloads, macOS runs it from a temporary randomised path
	// (App Translocation), and a LaunchAgent pointing there breaks the moment
	// the Mac restarts. Only the installed copy is ever registered.
	if strings.Contains(exe, ".app/Contents/MacOS/") {
		return fmt.Errorf("startup: not registering %s - it is inside an app bundle, not installed", exe)
	}

	p, err := PlistPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	logPath := filepath.Join(filepath.Dir(exe), "launchd.log")
	return os.WriteFile(p, launchAgentPlist(exe, extraArgs, logPath), 0o644)
}

// Enabled reports whether a LaunchAgent is registered.
func Enabled() (bool, string, error) {
	p, err := PlistPath()
	if err != nil {
		return false, "", err
	}
	if _, err := os.Stat(p); err != nil {
		return false, "", nil
	}
	return true, p, nil
}

// Load (re)starts the agent under launchd from the registered plist.
//
// bootout-then-bootstrap rather than a plain bootstrap: bootstrap fails if a
// previous version is still loaded, which is exactly the upgrade case.
func Load() error {
	p, err := PlistPath()
	if err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("/bin/launchctl", "bootout", domain+"/"+LaunchAgentLabel).Run()

	out, err := exec.Command("/bin/launchctl", "bootstrap", domain, p).CombinedOutput()
	if err != nil {
		return fmt.Errorf("startup: launchctl bootstrap failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Disable stops the agent and removes the LaunchAgent. Removing one that is
// not there succeeds.
func Disable() error {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("/bin/launchctl", "bootout", domain+"/"+LaunchAgentLabel).Run()

	p, err := PlistPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
