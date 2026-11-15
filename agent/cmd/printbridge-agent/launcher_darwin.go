//go:build darwin

package main

// What happens when someone double-clicks PrintBridge.app on a Mac.
//
// The Windows build has an installer (.exe) and a tray icon. A Mac build can
// have neither without Apple's own toolchain, so the .app plays both roles:
//
//   - Not installed (or an older version installed): it installs itself and
//     starts running, then says so in a dialog. Done.
//   - Installed and running: it shows a status dialog - which ERP it prints
//     for - with an Uninstall button.
//
// The long-running agent is NOT this process. The .app copies its program to
// ~/Library/Application Support/PrintBridge and registers it with launchd,
// which runs it at every login and restarts it if it stops. That copy is
// what the ERP talks to; the .app is only ever the installer and the
// status window, so the user can even delete it from Downloads afterwards.
//
// Dialogs use AppleScript through /usr/bin/osascript, built into every Mac:
// real, native dialog boxes with no extra frameworks and no cgo.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/certs"
	"printbridge/agent/internal/startup"
	"printbridge/agent/internal/ws"
)

// runLauncherIfApp handles a launch from inside PrintBridge.app and reports
// whether it did. It runs before flag parsing on purpose: Finder can pass
// arguments the agent's flags do not know (older macOS adds -psn_...), and
// a flag error would kill the launch before any dialog could explain it.
func runLauncherIfApp() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	const marker = ".app/Contents/MacOS/"
	i := strings.Index(exe, marker)
	if i < 0 {
		return false // the installed copy, started by launchd: run the agent
	}
	resources := filepath.Join(exe[:i+len(".app")], "Contents", "Resources")

	installDir := defaultDataDir()
	_ = os.MkdirAll(installDir, 0o755)
	logger := log.New(newLogSink(filepath.Join(installDir, "printbridge.log")), "launcher: ", log.LstdFlags)

	installed := filepath.Join(installDir, "printbridge-agent")
	bundledURLs := filepath.Join(resources, "erp-url.txt")
	installedURLs := filepath.Join(installDir, "erp-url.txt")

	upToDate := sameContent(exe, installed) && sameContent(bundledURLs, installedURLs)
	if upToDate && agentAlreadyRunning(ws.DefaultInsecurePorts[0]) {
		showStatus(logger, installDir, installedURLs)
		return true
	}

	if err := install(logger, exe, resources, installDir); err != nil {
		logger.Printf("install failed: %v", err)
		dialog("PrintBridge could not be set up on this Mac.\n\n"+err.Error()+
			"\n\nThe details are in:\n"+filepath.Join(installDir, "printbridge.log"),
			[]string{"OK"}, "OK")
		return true
	}

	urls := readURLs(installedURLs)
	msg := "PrintBridge is installed and running.\n\n"
	if len(urls) > 0 {
		msg += "Printing is enabled for:\n" + strings.Join(urls, "\n") + "\n\n"
	} else {
		msg += "WARNING: no ERP address was included, so printing will be refused. " +
			"Ask for an installer made with your ERP's address.\n\n"
	}
	msg += "It starts by itself whenever you log in. You can move PrintBridge to the " +
		"Trash now, or keep it: open it again any time to check on it or to uninstall."
	dialog(msg, []string{"OK"}, "OK")
	return true
}

// install copies the program and the ERP address into place, sets up TLS
// trust when the ERP is https, registers with launchd and waits for the agent
// to answer.
func install(logger *log.Logger, exe, resources, installDir string) error {
	installed := filepath.Join(installDir, "printbridge-agent")

	// Copy to a temporary name and rename over the old one, so an upgrade
	// never leaves a half-written program for launchd to start.
	tmp := installed + ".new"
	if err := copyFile(exe, tmp, 0o755); err != nil {
		return fmt.Errorf("could not copy the program: %w", err)
	}
	if err := os.Rename(tmp, installed); err != nil {
		return fmt.Errorf("could not put the program in place: %w", err)
	}

	// The user has just approved this app (Gatekeeper's "Open Anyway"); the
	// copy is the same code. Clearing the download flag stops launchd's
	// start at the next login being blocked and re-questioned with no window
	// to answer it in. Failure is harmless: the attribute may not be there.
	_ = exec.Command("/usr/bin/xattr", "-d", "com.apple.quarantine", installed).Run()

	if src := filepath.Join(resources, "erp-url.txt"); fileExists(src) {
		if err := copyFile(src, filepath.Join(installDir, "erp-url.txt"), 0o644); err != nil {
			return fmt.Errorf("could not save the ERP address: %w", err)
		}
	}
	if src := filepath.Join(resources, "trusted"); dirExists(src) {
		// A pinned certificate, if the installer was built with one.
		_ = copyDir(src, filepath.Join(installDir, "trusted"))
	}

	// An https:// ERP needs the browser to trust the agent's local wss://
	// certificate. Set that up NOW, while the user expects questions: macOS
	// asks for their password once. An http:// ERP skips this entirely.
	origins, _ := auth.NewOrigins(readURLs(filepath.Join(installDir, "erp-url.txt"))...)
	if origins != nil && origins.Count() > 0 && needsTLS(origins) {
		material, err := certs.Ensure(filepath.Join(installDir, "tls"), certs.DefaultHostnames)
		if err != nil {
			return fmt.Errorf("could not create the secure connection certificate: %w", err)
		}
		if ok, _ := certs.InstalledInTrustStore(material.RootPEM); !ok {
			if err := certs.InstallInTrustStore(material.RootPEM); err != nil {
				// Not fatal: the agent still runs, and http:// pages work. Say
				// so in the log; the final dialog stays about the outcome.
				logger.Printf("WARNING: secure-connection certificate not trusted: %v", err)
			}
		}
	}

	if err := startup.EnableFor(installed); err != nil {
		return fmt.Errorf("could not register PrintBridge to start at login: %w", err)
	}
	if err := startup.Load(); err != nil {
		return fmt.Errorf("could not start PrintBridge: %w", err)
	}

	// Wait for the agent to answer, so the dialog that follows tells the truth.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if agentAlreadyRunning(ws.DefaultInsecurePorts[0]) {
			logger.Printf("installed and running from %s", installed)
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("PrintBridge was installed but did not start")
}

// showStatus is what a second double-click shows: what it prints for, and a
// way to remove it.
func showStatus(logger *log.Logger, installDir, urlFile string) {
	urls := readURLs(urlFile)
	msg := "PrintBridge is running.\n\n"
	if len(urls) > 0 {
		msg += "Printing is enabled for:\n" + strings.Join(urls, "\n")
	} else {
		msg += "No ERP address is set, so printing will be refused."
	}
	if dialog(msg, []string{"Uninstall", "OK"}, "OK") != "Uninstall" {
		return
	}

	if dialog("Remove PrintBridge from this Mac?\n\nPrinting from the ERP will stop on this Mac until it is installed again.",
		[]string{"Cancel", "Remove"}, "Cancel") != "Remove" {
		return
	}

	if err := startup.Disable(); err != nil {
		logger.Printf("uninstall: %v", err)
	}
	if n, err := certs.RemoveOwnRoots(); err != nil {
		logger.Printf("uninstall: removing certificates: %v", err)
	} else if n > 0 {
		logger.Printf("uninstall: removed %d certificate(s)", n)
	}
	// Our own folder only: the program, the ERP address, the log and any
	// generated certificates. Nothing of the user's lives here.
	if err := os.RemoveAll(installDir); err != nil {
		dialog("PrintBridge was stopped, but its folder could not be removed:\n"+installDir,
			[]string{"OK"}, "OK")
		return
	}
	dialog("PrintBridge has been removed from this Mac.\n\nYou can move PrintBridge to the Trash.",
		[]string{"OK"}, "OK")
}

// dialog shows a native macOS dialog and returns the button pressed, or ""
// if it was cancelled or could not be shown.
func dialog(text string, buttons []string, defaultButton string) string {
	out, err := exec.Command("/usr/bin/osascript", "-e", dialogScript(text, buttons, defaultButton)).Output()
	if err != nil {
		return "" // "Cancel" makes osascript exit with an error (-128)
	}
	return parseButtonReturned(string(out))
}

func readURLs(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var urls []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, byteOrderMark))
		if line != "" && !strings.HasPrefix(line, "#") {
			urls = append(urls, line)
		}
	}
	return urls
}

func sameContent(a, b string) bool {
	ha, errA := fileHash(a)
	hb, errB := fileHash(b)
	if errA != nil || errB != nil {
		// Both missing counts as the same (no ERP address either side);
		// anything else is different and triggers a (re)install.
		return os.IsNotExist(errA) && os.IsNotExist(errB)
	}
	return bytes.Equal(ha, hb)
}

func fileHash(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := copyFile(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// byteOrderMark is U+FEFF, which TextEdit and Notepad can put at the start of
// a saved text file. Written as a rune value, not an escape, so no editor or
// tool can turn it into an invisible literal character in this source file.
var byteOrderMark = string(rune(0xFEFF))
