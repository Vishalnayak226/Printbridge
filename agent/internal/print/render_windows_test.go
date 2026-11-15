//go:build windows

package print

import (
	"os"
	"testing"
)

// TestRenderPDF exercises the WinRT path end to end against a real PDF.
//
// This is the test that matters for the agent's size claim: if the Windows
// PDF engine can be driven from Go, no rasteriser needs bundling.
func TestRenderPDF(t *testing.T) {
	pdf, err := os.ReadFile("testdata/sample.pdf")
	if err != nil {
		t.Skipf("no sample.pdf: %v", err)
	}

	pages, err := renderPDF(pdf, 203, 0, 0)
	if err != nil {
		t.Fatalf("renderPDF: %v", err)
	}
	if len(pages) == 0 {
		t.Fatal("renderPDF returned no pages")
	}

	for i, p := range pages {
		b := p.Bounds()
		if b.Dx() <= 0 || b.Dy() <= 0 {
			t.Errorf("page %d has empty bounds %v", i+1, b)
		}
		t.Logf("page %d: %dx%d", i+1, b.Dx(), b.Dy())
	}
}

// TestRenderPDFRejectsGarbage proves a non-PDF fails loudly rather than
// producing a blank page.
func TestRenderPDFRejectsGarbage(t *testing.T) {
	if _, err := renderPDF([]byte("this is definitely not a pdf"), 203, 0, 0); err == nil {
		t.Fatal("expected an error for non-PDF input, got nil")
	}
}
