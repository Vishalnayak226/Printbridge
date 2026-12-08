package main

import (
	"os"
	"path/filepath"
)

// QZ Tray, the print program marketplace seller panels (Myntra Mdirect and
// others) use, listens on the same ports as PrintBridge. Whichever starts
// first takes 8182/8181 and the other the next port. A panel's QZ client
// stays on the first socket that answers, so when PrintBridge won the race
// the panel landed on PrintBridge instead of QZ Tray and could not print.
//
// So on a computer with QZ Tray installed, PrintBridge always starts on the
// second port and leaves the first to QZ Tray, whichever starts first. The
// ERP walks every port and tells the two apart (public/print-agent.js), so it
// still finds PrintBridge. With no QZ Tray installed nothing changes.
// ERP item 258.5.

// portsLeavingFirst drops the first port of a default list when QZ Tray is
// installed. A port given on the command line is used as given.
func portsLeavingFirst(ports []int, qzInstalled bool) []int {
	if !qzInstalled || len(ports) < 2 {
		return ports
	}
	return ports[1:]
}

// qzTrayInstalledIn reports whether any of dirs holds a QZ Tray install
// folder. Blank entries (an unset environment variable) are skipped.
func qzTrayInstalledIn(dirs []string) bool {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if fi, err := os.Stat(filepath.Join(d, "QZ Tray")); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}
