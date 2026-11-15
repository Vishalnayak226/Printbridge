package print

import (
	"bytes"
	"fmt"
	"strconv"
	"testing"
)

// The reference page must be a well-formed PDF: every xref offset points at
// its object, and startxref points at the xref table.
func TestOnePagePDFStructure(t *testing.T) {
	pdf := onePagePDF(72, 72)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatalf("bad header or trailer:\n%s", pdf)
	}
	if !bytes.Contains(pdf, []byte("/MediaBox [0 0 72 72]")) {
		t.Fatalf("MediaBox missing:\n%s", pdf)
	}
	sx := bytes.LastIndex(pdf, []byte("startxref\n"))
	end := bytes.IndexByte(pdf[sx+10:], '\n')
	xref, err := strconv.Atoi(string(pdf[sx+10 : sx+10+end]))
	if err != nil || !bytes.HasPrefix(pdf[xref:], []byte("xref\n")) {
		t.Fatalf("startxref %q does not point at the xref table", pdf[sx+10:sx+10+end])
	}
	for i := 1; i <= 3; i++ {
		line := pdf[xref+len("xref\n0 4\n")+20*i:][:20]
		off, err := strconv.Atoi(string(line[:10]))
		if err != nil {
			t.Fatalf("xref entry %d: %q", i, line)
		}
		if want := fmt.Sprintf("%d 0 obj\n", i); !bytes.HasPrefix(pdf[off:], []byte(want)) {
			t.Fatalf("xref entry %d points at %q, want %q", i, pdf[off:off+8], want)
		}
	}
}

func TestUnitsPerInch(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{
		{96, 96},   // 100% scaling, the documented unit
		{144, 144}, // 150% scaling, the laptop that found this
		{120, 120},
		{0, 96},    // engine gave nothing
		{1000, 96}, // nonsense
		{-5, 96},
	} {
		if got := unitsPerInch(c.in); got != c.want {
			t.Errorf("unitsPerInch(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestOutputScale(t *testing.T) {
	for _, c := range []struct {
		req, got int
		want     float64
	}{
		{96, 96, 1},
		{96, 144, 1.5}, // 150% scaling, the laptop that found this
		{96, 120, 1.25},
		{96, 0, 1},   // engine gave nothing
		{0, 144, 1},  // nothing asked for
		{96, 960, 1}, // nonsense
		{96, 10, 1},
	} {
		if got := outputScale(c.req, c.got); got != c.want {
			t.Errorf("outputScale(%d, %d) = %v, want %v", c.req, c.got, got, c.want)
		}
	}
}
