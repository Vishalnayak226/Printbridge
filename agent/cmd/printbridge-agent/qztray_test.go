package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"printbridge/agent/internal/ws"
)

func TestPortsLeavingFirst(t *testing.T) {
	// No QZ Tray: the default lists are used whole, as before.
	if got := portsLeavingFirst(ws.DefaultInsecurePorts, false); !reflect.DeepEqual(got, ws.DefaultInsecurePorts) {
		t.Errorf("no QZ Tray: got %v", got)
	}
	// QZ Tray installed: 8182 and 8181 are left to it.
	if got := portsLeavingFirst(ws.DefaultInsecurePorts, true); !reflect.DeepEqual(got, []int{8283, 8384, 8485}) {
		t.Errorf("QZ Tray, ws: got %v", got)
	}
	if got := portsLeavingFirst(ws.DefaultSecurePorts, true); !reflect.DeepEqual(got, []int{8282, 8383, 8484}) {
		t.Errorf("QZ Tray, wss: got %v", got)
	}
	// A port from the command line is used as given.
	if got := portsLeavingFirst([]int{9000}, true); !reflect.DeepEqual(got, []int{9000}) {
		t.Errorf("-port: got %v", got)
	}
	// The defaults themselves are not changed.
	if ws.DefaultInsecurePorts[0] != 8182 || ws.DefaultSecurePorts[0] != 8181 {
		t.Error("the default port lists were modified")
	}
}

func TestQZTrayInstalledIn(t *testing.T) {
	with, without := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(with, "QZ Tray"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A file named "QZ Tray" is not an install.
	if err := os.WriteFile(filepath.Join(without, "QZ Tray"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !qzTrayInstalledIn([]string{"", without, with}) {
		t.Error("should find the QZ Tray folder")
	}
	if qzTrayInstalledIn([]string{"", without}) {
		t.Error("no QZ Tray folder: should be false")
	}
	if qzTrayInstalledIn(nil) {
		t.Error("no folders: should be false")
	}
}
