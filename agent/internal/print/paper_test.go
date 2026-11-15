package print

import "testing"

func TestPagePaper(t *testing.T) {
	cases := []struct {
		name                  string
		pageW, pageH, dpi     int
		printableW, deviceDPI int
		want                  paperSize
		ok                    bool
	}{
		// LD0801: 384-dot head at 203 dpi. Three jewellery tags, 46.9 x 100 mm.
		{"label narrower than head", 375, 799, 203, 384, 203, paperSize{469, 1000}, true},
		// The same roll at its real 3.2 mm column gap: 49.3 mm, 2.6% wider than the head.
		{"label a little wider than head", 394, 799, 203, 384, 203, paperSize{493, 1000}, true},
		{"A4 to a label printer", 1680, 2376, 203, 384, 203, paperSize{}, false},
		// A4 laser: 4800 dots at 600 dpi is 203 mm, not a label printer.
		{"desk printer keeps its paper", 2480, 3508, 300, 4800, 600, paperSize{}, false},
		{"receipt printer", 576, 1600, 203, 576, 203, paperSize{721, 2002}, true},
		{"printer that will not say", 375, 799, 203, 0, 203, paperSize{}, false},
		{"empty page", 0, 799, 203, 384, 203, paperSize{}, false},
	}
	for _, c := range cases {
		got, ok := pagePaper(c.pageW, c.pageH, c.dpi, c.printableW, c.deviceDPI)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestFitScale(t *testing.T) {
	// The old default paper: a 375-dot page stretched onto a 384-dot head.
	if s := fitScale(375, 799, 384, 2400); s < 1.02 || s > 1.03 {
		t.Errorf("stretch onto default paper: got %v, want ~1.024", s)
	}
	// Page-sized paper, off by a rounding dot: copied, not resampled.
	if s := fitScale(394, 799, 394, 798); s != 1 {
		t.Errorf("rounding dot: got %v, want 1", s)
	}
	// A big page still shrinks.
	if s := fitScale(1680, 2376, 384, 2400); s > 0.23 {
		t.Errorf("A4 onto a label: got %v, want ~0.229", s)
	}
}
