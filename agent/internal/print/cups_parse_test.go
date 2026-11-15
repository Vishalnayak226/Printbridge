package print

import "testing"

// These run on every platform, so the macOS backend's handling of real CUPS
// output is checked on the Windows machine where it cannot run.

func TestParseLpstatPrinters(t *testing.T) {
	out := "printer Zebra_ZD220 is idle.  enabled since Sat 17 Oct 10:00:00 2026\n" +
		"printer HP_LaserJet_M404 now printing HP_LaserJet_M404-42.  enabled since Sat 17 Oct 10:01:00 2026\n" +
		"printer Old_Printer disabled since Mon 12 Oct 09:00:00 2026 -\r\n" +
		"\treason unknown\n" +
		"\n"
	got := parseLpstatPrinters(out)

	want := []Printer{
		{Name: "Zebra_ZD220", Status: "ready"},
		{Name: "HP_LaserJet_M404", Status: "printing"},
		{Name: "Old_Printer", Status: "paused"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d printers, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Status != want[i].Status {
			t.Errorf("printer %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseLpstatDefault(t *testing.T) {
	if name, ok := parseLpstatDefault("system default destination: Zebra_ZD220\n"); !ok || name != "Zebra_ZD220" {
		t.Errorf("got (%q,%v)", name, ok)
	}
	if _, ok := parseLpstatDefault("no system default destination\n"); ok {
		t.Error("'no system default destination' must not yield a printer")
	}
}

func TestParseLpRequestID(t *testing.T) {
	if id := parseLpRequestID("request id is Zebra_ZD220-123 (1 file(s))\n"); id != "Zebra_ZD220-123" {
		t.Errorf("got %q", id)
	}
	if id := parseLpRequestID("lp: Error - scheduler not responding\n"); id != "" {
		t.Errorf("an error must not parse as a job id, got %q", id)
	}
}

func TestCUPSErrorRecognition(t *testing.T) {
	if !isNoPrinters("lpstat: No destinations added.") {
		t.Error("should recognise lpstat's 'no destinations' message")
	}
	if !isUnknownPrinter("lp: The printer or class does not exist.") {
		t.Error("should recognise lp's unknown-printer message")
	}
}

func TestSafeQueueName(t *testing.T) {
	for _, ok := range []string{"Zebra_ZD220", "HP LaserJet", "Label-Printer"} {
		if !safeQueueName(ok) {
			t.Errorf("%q should be allowed", ok)
		}
	}
	// A leading dash would be read by lp as another option.
	for _, bad := range []string{"", "-oraw", "-h evil", "Zebra\n-o raw", "a\x00b"} {
		if safeQueueName(bad) {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestCleanJobName(t *testing.T) {
	if got := cleanJobName("--evil\nname"); got != "evilname" {
		t.Errorf("got %q", got)
	}
	if got := cleanJobName("   "); got != "PrintBridge" {
		t.Errorf("empty name should fall back, got %q", got)
	}
}
