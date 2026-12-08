//go:build windows

package print

import (
	"strings"
	"syscall"
	"testing"
)

func TestNotReady(t *testing.T) {
	const off = printerAttrWorkOffline
	cases := []struct {
		name          string
		status, attrs uint32
		usb, attached bool
		want          string // "" is ready
	}{
		{"usb ready", 0, 0, true, true, ""},
		{"network ready", 0, 0, false, true, ""},
		{"usb unplugged", 0, 0, true, false, "is off or unplugged"},
		// What Windows does to an unplugged USB printer (LD0801, 2026-11-24).
		{"usb unplugged, marked offline", 0, off | 0x240, true, false, "is off or unplugged"},
		{"usb plugged in, Use Printer Offline ticked", 0, off, true, true, "Use Printer Offline"},
		{"network marked offline", 0, off, false, true, "is off or unplugged"},
		{"offline", statusOffline, 0, false, true, "is off or unplugged"},
		{"not available", statusNotAvailable, 0, false, true, "is off or unplugged"},
		{"paused", statusPaused, 0, true, true, "is paused"},
		// Windows clears these only when a job goes through: never refuse on them.
		{"paper out", statusPaperOut, 0, true, true, ""},
		{"error", statusError, 0, true, true, ""},
	}
	for _, c := range cases {
		err := notReady("P", c.status, c.attrs, c.usb, c.attached)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused (%v), want printed", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestUSBPortsOf(t *testing.T) {
	cases := map[string]int{
		"USB002":         1,
		"usb001, USB002": 2,
		"USB1000":        1,
		"USB001,LPT1:":   0, // a pool with another kind of port is not judged
		"PORTPROMPT:":    0,
		"nul:":           0,
		"USB":            0,
		"USB00A":         0,
		"WSD-1234-abcd":  0,
		"":               0,
	}
	for in, want := range cases {
		if got := len(usbPortsOf(in)); got != want {
			t.Errorf("usbPortsOf(%q) = %d ports, want %d", in, got, want)
		}
	}
}

// The SetupDi walk itself, on a class every Windows PC has present: the
// root USB hubs' interfaces. Absent devices must not be listed.
func TestPresentInterfaces(t *testing.T) {
	guidUSBHub := syscall.GUID{Data1: 0xf18a0e88, Data2: 0xc30c, Data3: 0x11d0,
		Data4: [8]byte{0x88, 0x15, 0x00, 0xa0, 0xc9, 0x06, 0xbe, 0xd8}}
	n := 0
	if !presentInterfaces(&guidUSBHub, func(syscall.Handle) { n++ }) {
		t.Fatal("Windows could not be asked for USB hubs")
	}
	if n == 0 {
		t.Skip("no USB hub on this PC")
	}
	t.Logf("%d USB hub interfaces present", n)
}

// Each printer on this PC and what the check says; a probe, not a rule.
func TestReadyReport(t *testing.T) {
	printers, err := NewBackend().List()
	if err != nil {
		t.Skip(err)
	}
	w := &WinBackend{}
	for _, p := range printers {
		status, attrs, port, _ := printerState(p.Name)
		t.Logf("%-30s port=%-12s status=%#x attrs=%#x ready=%v", p.Name, port, status, attrs, w.Ready(p.Name))
	}
}
