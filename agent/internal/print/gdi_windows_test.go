//go:build windows

package print

import (
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"testing"
)

// ERP 452.1: a driver that refuses a page now and then must not lose the job.
// These print through a real driver into a file (Microsoft Print to PDF, or
// PB_TEST_PRINTER, e.g. a DP27 label driver), with stretchDIBits standing in
// for a driver that refuses.

type stretchCall struct{ dy, dh, srcH int }

// refusingDriver wraps the real StretchDIBits. refuse decides, per call
// (numbered from 1), whether the "driver" refuses it.
func refusingDriver(t *testing.T, refuse func(n int, c stretchCall, pageH int) bool) *[]stretchCall {
	t.Helper()
	printer := os.Getenv("PB_TEST_PRINTER")
	if printer == "" {
		printer = "Microsoft Print to PDF"
	}
	dc, err := openPrinterDC(printer)
	if err != nil {
		t.Skipf("no %q on this computer: %v", printer, err)
	}
	dc.close()
	testPrinter = printer

	real := stretchDIBits
	docOutput = filepath.Join(t.TempDir(), "out.prn")
	calls := &[]stretchCall{}
	stretchDIBits = func(hdc uintptr, dx, dy, dw, dh, w, h int, bits []byte, bi *bitmapInfoHeader) bool {
		c := stretchCall{dy: dy, dh: dh, srcH: h}
		*calls = append(*calls, c)
		if refuse(len(*calls), c, testPageH) {
			return false
		}
		return real(hdc, dx, dy, dw, dh, w, h, bits, bi)
	}
	t.Cleanup(func() { stretchDIBits = real; docOutput = "" })
	return calls
}

var testPrinter string

const testPageH = 200 // taller than stripRows, so the strip try has several strips

func labelPages(n int) []image.Image {
	pages := make([]image.Image, n)
	for i := range pages {
		img := image.NewRGBA(image.Rect(0, 0, 400, testPageH))
		for y := 0; y < testPageH; y++ {
			for x := 0; x < 400; x++ {
				c := color.RGBA{255, 255, 255, 255}
				if (x/4+i)%3 == 0 {
					c = color.RGBA{0, 0, 0, 255}
				}
				img.SetRGBA(x, y, c)
			}
		}
		pages[i] = img
	}
	return pages
}

func printed(t *testing.T) {
	t.Helper()
	st, err := os.Stat(docOutput)
	if err != nil || st.Size() == 0 {
		t.Fatalf("nothing reached the output file: %v", err)
	}
}

// The DP27 case: the first try at every page is refused, the second taken.
func TestRefusedPageIsDrawnAgain(t *testing.T) {
	calls := refusingDriver(t, func(n int, _ stretchCall, _ int) bool { return n%2 == 1 })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(5), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	if len(*calls) != 10 {
		t.Errorf("calls = %d, want 10 (two per page)", len(*calls))
	}
	printed(t)
}

// A driver that takes strips but not the whole page gets the page in strips
// that meet with no gap and no overlap.
func TestStripsWhenTheWholePageIsRefused(t *testing.T) {
	calls := refusingDriver(t, func(_ int, c stretchCall, pageH int) bool { return c.srcH == pageH })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(1), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	whole := (*calls)[0]
	strips := (*calls)[pageTries-1:]
	if len(strips) != (testPageH+stripRows-1)/stripRows {
		t.Fatalf("strips = %d, want %d", len(strips), (testPageH+stripRows-1)/stripRows)
	}
	next, rows := whole.dy, 0
	for i, s := range strips {
		if s.dy != next {
			t.Errorf("strip %d starts at %d, want %d (gap or overlap)", i, s.dy, next)
		}
		next = s.dy + s.dh
		rows += s.srcH
	}
	if next != whole.dy+whole.dh || rows != testPageH {
		t.Errorf("strips end at %d with %d source rows, want %d and %d", next, rows, whole.dy+whole.dh, testPageH)
	}
	printed(t)
}

// A page lost on every try starts the job again; the second run prints.
func TestJobStartsAgainAfterALostPage(t *testing.T) {
	// First job: three whole tries and the first strip of page 1 refused.
	calls := refusingDriver(t, func(n int, _ stretchCall, _ int) bool { return n <= pageTries })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(3), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	if len(*calls) != pageTries+3 {
		t.Errorf("calls = %d, want %d (a lost first run, then one per page)", len(*calls), pageTries+3)
	}
	printed(t)
}

// A driver that never takes a page fails with a plain reason, after every try.
func TestDriverThatNeverTakesAPage(t *testing.T) {
	calls := refusingDriver(t, func(int, stretchCall, int) bool { return true })
	err := printImagesOn(testPrinter, "pb-test", labelPages(2), Options{}, nil)
	if !errors.Is(err, errPageRefused) {
		t.Fatalf("err = %v, want errPageRefused", err)
	}
	if want := jobTries * pageTries; len(*calls) != want {
		t.Errorf("calls = %d, want %d (page 1 only, every try of every run)", len(*calls), want)
	}
	t.Logf("operator sees: %v", err)
}
