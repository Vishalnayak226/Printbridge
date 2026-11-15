//go:build windows

// Package startup registers the agent to start with Windows.
//
// A per-user Run entry is used rather than a Windows service, deliberately:
//
//   - A service runs in session 0 and cannot reliably reach a user's print
//     queues or show them anything. Printing is a per-user activity.
//   - A Run entry needs no administrator rights, so the agent can set itself
//     up on a locked-down bench PC.
//   - The operator can see it in Task Manager > Startup and understands what
//     it is, which a hidden service does not give them.
//
// The cost is that it starts at logon rather than at boot, which is correct
// for something that prints on behalf of a logged-in operator anyway.
package startup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	valueName  = "PrintBridge"

	hkeyCurrentUser = 0x80000001

	keyQueryValue = 0x0001
	keySetValue   = 0x0002
	keyWrite      = 0x20006
	keyRead       = 0x20019

	regSZ = 1

	errFileNotFound = 2
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procRegOpenKeyExW    = advapi32.NewProc("RegOpenKeyExW")
	procRegCloseKey      = advapi32.NewProc("RegCloseKey")
	procRegSetValueExW   = advapi32.NewProc("RegSetValueExW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegDeleteValueW  = advapi32.NewProc("RegDeleteValueW")
)

// Command returns the command line that will be registered: this executable,
// plus any arguments needed to run it the same way at logon.
func Command(extraArgs ...string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return "", err
	}

	// Quote the path: Program Files contains a space, and an unquoted value
	// makes Windows try to run "C:\Program" at every logon.
	parts := []string{`"` + exe + `"`}
	for _, a := range extraArgs {
		if strings.ContainsAny(a, ` "`) {
			a = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " "), nil
}

// Enabled reports whether the agent is registered to start at logon, and the
// command line currently registered.
func Enabled() (bool, string, error) {
	key, err := openRunKey(keyRead)
	if err != nil {
		return false, "", err
	}
	defer procRegCloseKey.Call(key)

	name, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return false, "", err
	}

	var valueType, size uint32
	r, _, _ := procRegQueryValueExW.Call(
		key, uintptr(unsafe.Pointer(name)), 0,
		uintptr(unsafe.Pointer(&valueType)), 0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r == errFileNotFound {
		return false, "", nil
	}
	if r != 0 {
		return false, "", fmt.Errorf("startup: cannot read the Run entry (code %d)", r)
	}

	buf := make([]uint16, size/2+1)
	r, _, _ = procRegQueryValueExW.Call(
		key, uintptr(unsafe.Pointer(name)), 0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return false, "", fmt.Errorf("startup: cannot read the Run entry (code %d)", r)
	}
	return true, syscall.UTF16ToString(buf), nil
}

// Enable registers the agent to start at logon, replacing any existing entry.
//
// Rewriting rather than skipping when one exists matters: after an upgrade
// that moves the executable, a stale entry silently starts nothing.
func Enable(extraArgs ...string) error {
	cmd, err := Command(extraArgs...)
	if err != nil {
		return err
	}

	key, err := openRunKey(keyWrite)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(key)

	name, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return err
	}
	value, err := syscall.UTF16FromString(cmd)
	if err != nil {
		return err
	}

	r, _, _ := procRegSetValueExW.Call(
		key, uintptr(unsafe.Pointer(name)), 0, regSZ,
		uintptr(unsafe.Pointer(&value[0])),
		uintptr(len(value)*2), // bytes, including the trailing NUL
	)
	if r != 0 {
		return fmt.Errorf("startup: cannot write the Run entry (code %d)", r)
	}
	return nil
}

// Disable removes the logon entry. Removing one that is not there succeeds.
func Disable() error {
	key, err := openRunKey(keyWrite)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(key)

	name, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return err
	}
	r, _, _ := procRegDeleteValueW.Call(key, uintptr(unsafe.Pointer(name)))
	if r != 0 && r != errFileNotFound {
		return fmt.Errorf("startup: cannot remove the Run entry (code %d)", r)
	}
	return nil
}

func openRunKey(access uint32) (uintptr, error) {
	path, err := syscall.UTF16PtrFromString(runKeyPath)
	if err != nil {
		return 0, err
	}
	var key uintptr
	r, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(path)),
		0,
		uintptr(access),
		uintptr(unsafe.Pointer(&key)),
	)
	if r != 0 {
		return 0, fmt.Errorf("startup: cannot open the Run key (code %d)", r)
	}
	return key, nil
}
