package print

import (
	"bytes"
	"fmt"
)

// What the Windows PDF engine does on this machine, measured per job.
//
// PdfPage.Size reports a page in device-independent pixels, 96 per inch, as
// documented. But when asked to render at a set size, the engine multiplies
// that size by the screen's scaling: on a laptop at 150%, a 49.3 x 100 mm
// label page asked for at 394 x 799 pixels (203 dpi) came back 591 x 1199.
// The page then looked 74 mm wide, too wide for page-sized paper (paper.go),
// so it fell back to the driver's 300 mm default paper. That paper starts
// with a 100 mm blank feed, a whole blank row of labels, and shrinks the page
// to fit, which makes each label sit a little further off than the last.
//
// Rather than guess either number, the agent sizes and renders a page known
// to be one inch square: the size gives the units per inch, and the rendered
// width over the requested width gives the output scale.

const defaultUnitsPerInch = 96.0

// inchPDF is a valid one-page PDF whose page is exactly one inch square.
var inchPDF = onePagePDF(72, 72)

// onePagePDF builds a minimal blank one-page PDF of w x h points.
func onePagePDF(w, h float64) []byte {
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %g %g] >>", w, h),
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// unitsPerInch turns the width the engine reported for inchPDF into units
// per inch. An answer outside any real screen scaling (50% to 500%) is not
// trusted, and the documented 96 is used.
func unitsPerInch(reported float64) float64 {
	if reported < 48 || reported > 480 {
		return defaultUnitsPerInch
	}
	return reported
}

// outputScale is how many pixels the engine rendered per pixel asked for.
// An answer outside any real screen scaling (50% to 500%) is not trusted,
// and the page is asked for at its true size.
func outputScale(requested, got int) float64 {
	if requested <= 0 || got <= 0 {
		return 1
	}
	s := float64(got) / float64(requested)
	if s < 0.5 || s > 5 {
		return 1
	}
	return s
}
