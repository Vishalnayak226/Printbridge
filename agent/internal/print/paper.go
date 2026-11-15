package print

import "math"

// Page-sized paper for label and receipt printers.
//
// A label PDF is drawn at the label's own size. Printed on the driver's
// default paper (often a long 300 mm form) it was scaled to fit that paper's
// width and centred down its length: a 46.9 mm label on a 48 mm head came out
// 2.4% too wide, every bar edge resampled soft, and the tag sat a third of
// the way down a 300 mm page. Asking the driver for paper the size of the
// page fixes both: the page then fills the paper exactly and prints pixel for
// pixel. Desk printers keep their own paper - a custom size there can make a
// laser stop and ask for a manual feed.

// paperSize is a job's paper in tenths of a millimetre, the unit DEVMODE
// uses. The zero value means the printer's own default paper.
type paperSize struct{ w, h int }

// narrowPrinterMM is the widest printable area still treated as a label or
// receipt printer. A4 and Letter printers are far above it; a 4-inch label
// printer (104 mm) is below.
const narrowPrinterMM = 120

// isNarrowPrinter reports whether a printer with this printable width (in
// device dots at deviceDPI) is a label or receipt printer.
func isNarrowPrinter(printableW, deviceDPI int) bool {
	if printableW <= 0 || deviceDPI <= 0 {
		return false
	}
	return float64(printableW)*25.4/float64(deviceDPI) <= narrowPrinterMM
}

// pagePaper returns the paper a rendered page should print on: its own size,
// when the printer is a label or receipt printer and the page is no more
// than 10% wider than what the printer prints across. A wider page (an A4
// sent to a label printer) keeps the default paper and is scaled to fit.
// pageW and pageH are the page in pixels at renderDPI.
func pagePaper(pageW, pageH, renderDPI, printableW, deviceDPI int) (paperSize, bool) {
	if pageW <= 0 || pageH <= 0 || renderDPI <= 0 || !isNarrowPrinter(printableW, deviceDPI) {
		return paperSize{}, false
	}
	headMM := float64(printableW) * 25.4 / float64(deviceDPI)
	wMM := float64(pageW) * 25.4 / float64(renderDPI)
	hMM := float64(pageH) * 25.4 / float64(renderDPI)
	if wMM > headMM*1.1 {
		return paperSize{}, false
	}
	p := paperSize{w: int(math.Round(wMM * 10)), h: int(math.Round(hMM * 10))}
	// DEVMODE holds each edge in a signed 16-bit field.
	if p.w <= 0 || p.h <= 0 || p.w > math.MaxInt16 || p.h > math.MaxInt16 {
		return paperSize{}, false
	}
	return p, true
}

// fitScale is the scale that fits a w x h image inside destW x destH,
// keeping its shape. A scale within 1% of 1 is 1: the page already fills the
// paper and only rounding differs, so it is copied pixel for pixel rather
// than resampled.
func fitScale(w, h, destW, destH int) float64 {
	scale := float64(destW) / float64(w)
	if s := float64(destH) / float64(h); s < scale {
		scale = s
	}
	if math.Abs(scale-1) < 0.01 {
		return 1
	}
	return scale
}
