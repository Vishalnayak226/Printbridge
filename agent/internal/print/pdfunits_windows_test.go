//go:build windows

package print

import (
	"runtime"
	"testing"
)

// Whatever the screen scaling, a page renders at its true size: a 49.3 x 100 mm
// label page at 203 dpi is 394 x 799 pixels, and fits page-sized paper on a
// 48 mm head. Before the engine was measured it rendered 591 x 1199 on a
// laptop at 150% and fell back to the driver's 300 mm paper.
func TestRenderPDFTrueSize(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := procRoInitialize.Call(1); int32(hr) >= 0 {
		defer procRoUninitialize.Call()
	}
	t.Logf("engine: %+v", measureEngine())

	pages, err := renderPDF(onePagePDF(139.75, 283.46), 203, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := pages[0].Bounds()
	if d := b.Dx() - 394; d < -2 || d > 2 {
		t.Errorf("width %d px, want 394", b.Dx())
	}
	if d := b.Dy() - 799; d < -2 || d > 2 {
		t.Errorf("height %d px, want 799", b.Dy())
	}
	if _, ok := pagePaper(b.Dx(), b.Dy(), 203, 384, 203); !ok {
		t.Errorf("a %d x %d page should fit page-sized paper on a 384-dot head", b.Dx(), b.Dy())
	}
}
