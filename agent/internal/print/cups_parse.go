package print

// Parsing for the CUPS command-line tools that macOS and Linux print through.
//
// Kept free of any build tag so it is unit-tested on every platform,
// including the Windows machine this agent is developed on - the macOS code
// that calls these tools cannot run there, but what it does with their output
// can be checked.
//
// The tools are always run with LANG=C (see cups_unix.go). Their output is
// translated otherwise - "printer X is idle" becomes "Drucker X ist im
// Leerlauf" on a German Mac - and every pattern below would silently stop
// matching.

import (
	"strings"
)

// parseLpstatPrinters reads `lpstat -p` output:
//
//	printer Zebra_ZD220 is idle.  enabled since Sat 17 Oct 10:00:00 2026
//	printer HP_LaserJet now printing HP_LaserJet-42.  enabled since ...
//	printer Old_Printer disabled since Mon 12 Oct 09:00:00 2026 -
//		reason unknown
//
// Lines that do not start with "printer " (continuations, reasons) are
// ignored.
func parseLpstatPrinters(out string) []Printer {
	var printers []Printer
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "printer ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		p := Printer{Name: fields[1], Status: "ready"}
		rest := strings.ToLower(strings.Join(fields[2:], " "))
		switch {
		case strings.HasPrefix(rest, "disabled"):
			// CUPS "disabled" means the queue is stopped: jobs are accepted
			// but nothing comes out, which is exactly what an operator needs
			// to be told.
			p.Status = "paused"
		case strings.HasPrefix(rest, "now printing"):
			p.Status = "printing"
		}
		printers = append(printers, p)
	}
	return printers
}

// parseLpstatDefault reads `lpstat -d` output:
//
//	system default destination: Zebra_ZD220
//	no system default destination
func parseLpstatDefault(out string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		const prefix = "system default destination:"
		if strings.HasPrefix(line, prefix) {
			name := strings.TrimSpace(strings.TrimPrefix(line, prefix))
			return name, name != ""
		}
	}
	return "", false
}

// parseLpRequestID reads `lp` output and returns the job id:
//
//	request id is Zebra_ZD220-123 (1 file(s))
func parseLpRequestID(out string) string {
	const prefix = "request id is "
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			if f := strings.Fields(strings.TrimPrefix(line, prefix)); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

// isNoPrinters reports whether lpstat's output means there are simply no
// printers configured, which lpstat signals with a non-zero exit and this
// message rather than with empty output.
func isNoPrinters(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "no destinations added") ||
		strings.Contains(s, "no printers")
}

// isUnknownPrinter reports whether lp rejected the job because the named
// queue does not exist - worth distinguishing, because it means the ERP's
// "OS printer name" does not match the Mac's queue name.
func isUnknownPrinter(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "does not exist") ||
		strings.Contains(s, "unknown destination") ||
		strings.Contains(s, "not found")
}

// safeQueueName rejects printer names that could be read as command-line
// options or that contain control characters. The tools are run without a
// shell, so this is not about shell injection; it is about a name beginning
// with "-" being parsed by lp as another option.
func safeQueueName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// cleanJobName strips control characters from a job title, which is shown in
// the Mac's print queue window.
func cleanJobName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	s := strings.TrimLeft(strings.TrimSpace(b.String()), "-")
	if s == "" {
		return "PrintBridge"
	}
	return s
}

// preview returns a short, printable prefix of some bytes for error messages.
func preview(b []byte) string {
	const n = 16
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, 0, n)
	for _, c := range b {
		if c >= 0x20 && c < 0x7F {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return string(out)
}
