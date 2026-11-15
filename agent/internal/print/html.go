package print

// HTML printing, by way of a Chromium-based browser already on the machine.
//
// The alternatives were worse. Embedding a browser (Electron, CEF) costs
// 100MB+ and defeats the point of this agent. Driving WebView2 (Windows) or
// WKWebView (macOS) means callback interfaces into foreign code - cgo or a
// large amount of unsafe code - for one feature.
//
// Edge ships with Windows, and Chrome or Edge is on most Macs. Either converts
// HTML to PDF headlessly in one command, and the PDF path is already written
// for every platform, so HTML costs one subprocess and no binary size at all.
// Only the list of places to look for the browser differs per platform
// (html_windows.go, html_unix.go).
//
// SECURITY: the HTML arrives from a web page, and the renderer will fetch
// whatever that HTML references. The trust model bounds this - only the
// configured ERP origin can send a print job at all - but it is why the
// renderer runs with scripting and extensions disabled, in a throwaway
// profile, with no access to the operator's browser session.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// htmlRenderTimeout caps a single conversion. A page that never finishes
// loading must not wedge a print queue; an operator waiting at the bench
// needs an error far sooner than they need perfection.
const htmlRenderTimeout = 30 * time.Second

// findBrowser locates a usable headless renderer: the platform's usual
// install locations first, then anything with a known name on PATH.
func findBrowser() (string, error) {
	for _, p := range browserCandidates() {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	for _, name := range browserPathNames {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", errors.New("print: no headless browser found for HTML rendering " +
		"(looked for Microsoft Edge, Google Chrome and Chromium) - " +
		"install one of them, or send the document as PDF instead")
}

// htmlToPDF converts HTML to PDF bytes.
func htmlToPDF(html string) ([]byte, error) {
	browser, err := findBrowser()
	if err != nil {
		return nil, err
	}

	work, err := os.MkdirTemp("", "printbridge-html-")
	if err != nil {
		return nil, fmt.Errorf("print: cannot create a work directory: %w", err)
	}
	defer os.RemoveAll(work)

	// A charset declaration is added when the document lacks one. Without it
	// the renderer guesses, and a rupee sign or an accented customer name in
	// an invoice comes out as mojibake.
	if !strings.Contains(strings.ToLower(html), "charset") {
		html = `<meta charset="utf-8">` + html
	}

	inPath := filepath.Join(work, "page.html")
	outPath := filepath.Join(work, "page.pdf")
	if err := os.WriteFile(inPath, []byte(html), 0o600); err != nil {
		return nil, fmt.Errorf("print: cannot stage the HTML: %w", err)
	}

	cmd := exec.Command(browser,
		"--headless=new",
		"--disable-gpu",
		// Throwaway profile: never touch the operator's real browser data.
		"--user-data-dir="+filepath.Join(work, "profile"),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--disable-sync",
		// The payload is a document to render, not an application to run.
		"--disable-javascript",
		"--no-pdf-header-footer",
		"--print-to-pdf="+outPath,
		inPath,
	)

	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("print: cannot start the HTML renderer: %w", err)
	}
	go func() { done <- cmd.Wait() }()

	deadline := time.Now().Add(htmlRenderTimeout)
	select {
	case <-done:
		// Exit status is deliberately not treated as authoritative: headless
		// Edge returns non-zero in situations where it still wrote a perfectly
		// good PDF. Whether the file exists is the real answer.
	case <-time.After(htmlRenderTimeout):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("print: HTML rendering did not finish within %s", htmlRenderTimeout)
	}

	// The launched process exiting does NOT mean the PDF is written. The
	// browser hands the work to child processes and the parent can return
	// first, so reading here races the renderer and usually loses - the
	// symptom is "produced no PDF" for a document that renders perfectly by
	// hand. Found on Windows; polling costs nothing elsewhere.
	pdf, err := waitForStableFile(outPath, deadline)
	if err != nil {
		return nil, fmt.Errorf("print: the HTML renderer produced no usable PDF "+
			"(the document may reference something unreachable): %w", err)
	}
	return pdf, nil
}

// waitForStableFile waits for path to exist and stop growing, then reads it.
//
// Both conditions are needed: the file appears before it is complete, so a
// read on first sight can return a truncated PDF that fails to parse later
// with a far less obvious error.
func waitForStableFile(path string, deadline time.Time) ([]byte, error) {
	const settle = 150 * time.Millisecond

	var lastSize int64 = -1
	var stableSince time.Time

	for time.Now().Before(deadline) {
		st, err := os.Stat(path)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}

		if st.Size() != lastSize {
			lastSize = st.Size()
			stableSince = time.Now()
		} else if st.Size() > 0 && time.Since(stableSince) >= settle {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			if len(b) == 0 {
				return nil, errors.New("the rendered PDF was empty")
			}
			return b, nil
		}

		time.Sleep(50 * time.Millisecond)
	}
	return nil, errors.New("the rendered PDF never appeared or never finished writing")
}
