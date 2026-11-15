//go:build windows

package print

import "testing"

func TestReportPrinterDPI(t *testing.T) {
	for _, name := range []string{"PrintBridge PDF Test", "Microsoft Print to PDF"} {
		dc, err := openPrinterDC(name)
		if err != nil {
			t.Logf("%-28s unavailable: %v", name, err)
			continue
		}
		t.Logf("%-28s dpi=%dx%d printable=%dx%d px",
			name, dc.caps(capLogPixelsX), dc.caps(capLogPixelsY),
			dc.caps(capHorzRes), dc.caps(capVertRes))
		dc.close()
	}
}
