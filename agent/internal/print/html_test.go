package print

import (
	"bytes"
	"testing"
)

// TestHTMLToPDF renders real HTML through whatever browser this machine has.
// Skipped where there is none, so it never fails for a missing browser - but
// on a developer machine it proves the shared HTML code still works after
// being split out of the Windows-only file.
func TestHTMLToPDF(t *testing.T) {
	if _, err := findBrowser(); err != nil {
		t.Skip("no headless browser on this machine:", err)
	}
	pdf, err := htmlToPDF(`<html><body><h1>PrintBridge</h1><p>Total: ₹1,250 — Ravi Kumar</p></body></html>`)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF")) {
		t.Fatalf("output is not a PDF: %q", preview(pdf))
	}
	t.Logf("rendered %d bytes of PDF", len(pdf))
}
