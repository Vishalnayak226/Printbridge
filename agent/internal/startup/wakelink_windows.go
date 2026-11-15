//go:build windows

package startup

import (
	"fmt"
	"syscall"
	"unsafe"
)

// The printbridge: link lets a web page start the agent when it is not
// running - after Quit from the tray, or a crash - instead of the operator
// finding the program by hand. Opening printbridge://wake runs this
// executable with -wake, which exits at once when an agent already answers.
//
// The command has no %1, so the link's own text never reaches the agent: a
// page can start PrintBridge and nothing more. Per-user (HKCU), like the Run
// entry, so it needs no administrator rights.
const wakeLinkKey = `Software\Classes\printbridge`

var procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")

// RegisterWakeLink writes the printbridge: link for this user, replacing any
// older one, so an upgrade that moves the executable cannot leave it stale.
func RegisterWakeLink(extraArgs ...string) error {
	cmd, err := Command(append([]string{"-wake"}, extraArgs...)...)
	if err != nil {
		return err
	}
	for _, v := range []struct{ path, name, value string }{
		{wakeLinkKey, "", "URL:PrintBridge"},
		{wakeLinkKey, "URL Protocol", ""},
		{wakeLinkKey + `\shell\open\command`, "", cmd},
	} {
		if err := setUserString(v.path, v.name, v.value); err != nil {
			return err
		}
	}
	return nil
}

func setUserString(path, name, value string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var key uintptr
	r, _, _ := procRegCreateKeyExW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(p)), 0, 0, 0,
		keyWrite, 0, uintptr(unsafe.Pointer(&key)), 0)
	if r != 0 {
		return fmt.Errorf("startup: cannot create %s (code %d)", path, r)
	}
	defer procRegCloseKey.Call(key)
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	v, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	r, _, _ = procRegSetValueExW.Call(key, uintptr(unsafe.Pointer(n)), 0, regSZ,
		uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
	if r != 0 {
		return fmt.Errorf("startup: cannot write %s (code %d)", path, r)
	}
	return nil
}
