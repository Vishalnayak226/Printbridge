//go:build windows

package print

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// The pre-job check. Windows takes a job for a USB printer that is unplugged
// or switched off, holds it, and prints it the next time the printer is
// plugged in: a strip sent on Saturday came out on Monday. So before a job
// the agent asks Windows whether it would hold it, and refuses it if so.
//
// Paper-out, jam and plain error bits do not refuse a job. For a USB printer
// Windows clears them only when a job goes through, so refusing on them could
// shut the printer out for good; they still show in the printer list.

var (
	setupapi = syscall.NewLazyDLL("setupapi.dll")

	procSetupDiGetClassDevsW             = setupapi.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInterfaces      = setupapi.NewProc("SetupDiEnumDeviceInterfaces")
	procSetupDiOpenDeviceInterfaceRegKey = setupapi.NewProc("SetupDiOpenDeviceInterfaceRegKey")
	procSetupDiDestroyDeviceInfoList     = setupapi.NewProc("SetupDiDestroyDeviceInfoList")

	procGetPrinterW = winspool.NewProc("GetPrinterW")
)

// guidUSBPrint is GUID_DEVINTERFACE_USBPRINT: each plugged-in USB printer
// has one such interface, and its "Port Number" names its port (2 is USB002).
var guidUSBPrint = syscall.GUID{
	Data1: 0x28d78fad, Data2: 0x5a12, Data3: 0x11d1,
	Data4: [8]byte{0xae, 0x5b, 0x00, 0x00, 0xf8, 0x03, 0xa8, 0xc2},
}

const (
	digcfPresent         = 0x00000002
	digcfDeviceInterface = 0x00000010
	keyQueryValue        = 0x0001
	errNoMoreItems       = 259

	printerAttrWorkOffline = 0x00000400

	invalidHandle = ^uintptr(0)
)

// spDeviceInterfaceData mirrors SP_DEVICE_INTERFACE_DATA.
type spDeviceInterfaceData struct {
	CbSize             uint32
	InterfaceClassGuid syscall.GUID
	Flags              uint32
	Reserved           uintptr
}

// Ready says whether the printer would print a job now. It errs on the side
// of printing: anything Windows cannot answer lets the job through, as before.
func (w *WinBackend) Ready(printer string) error {
	status, attrs, port, ok := printerState(printer)
	if !ok {
		return nil // PrintRaw and the rest report a missing printer themselves
	}
	usbPorts := usbPortsOf(port)
	attached := len(usbPorts) == 0 || anyPresent(usbPorts)
	return notReady(printer, status, attrs, len(usbPorts) > 0, attached)
}

// notReady is the decision, apart from Windows so it can be tested. usb is a
// queue on USB ports; attached is false only for one with nothing plugged in.
//
// Windows itself ticks Use Printer Offline on a USB printer that is unplugged
// and clears it when the printer is plugged back in, so only a USB printer
// that is plugged in is told to untick it; any other is off or unplugged.
func notReady(printer string, status, attrs uint32, usb, attached bool) error {
	workOffline := attrs&printerAttrWorkOffline != 0
	switch {
	case usb && !attached:
		return fmt.Errorf("The printer %q is off or unplugged.", printer)
	case workOffline && usb:
		return fmt.Errorf("The printer %q is set to Use Printer Offline in Windows.", printer)
	case workOffline, status&(statusOffline|statusNotAvailable) != 0:
		return fmt.Errorf("The printer %q is off or unplugged.", printer)
	case status&statusPaused != 0:
		return fmt.Errorf("The printer %q is paused in Windows.", printer)
	}
	return nil
}

// printerState reads the queue's status bits, attributes and port.
func printerState(printer string) (status, attrs uint32, port string, ok bool) {
	pName, err := syscall.UTF16PtrFromString(printer)
	if err != nil {
		return 0, 0, "", false
	}
	var h syscall.Handle
	if r, _, _ := procOpenPrinterW.Call(uintptr(unsafe.Pointer(pName)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
		return 0, 0, "", false
	}
	defer procClosePrinter.Call(uintptr(h))

	var need uint32
	procGetPrinterW.Call(uintptr(h), printerInfoLevel, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need == 0 {
		return 0, 0, "", false
	}
	buf := make([]byte, need)
	if r, _, _ := procGetPrinterW.Call(uintptr(h), printerInfoLevel,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(need), uintptr(unsafe.Pointer(&need))); r == 0 {
		return 0, 0, "", false
	}
	pi := (*printerInfo2)(unsafe.Pointer(&buf[0]))
	return pi.Status, pi.Attributes, utf16PtrToString(pi.PortName), true
}

// usbPortsOf returns the queue's USB printer ports (USB001 ...), upper case.
// A queue that also prints to any other kind of port returns none: only a
// queue whose every port is a USB port can be judged unplugged.
func usbPortsOf(ports string) []string {
	var out []string
	for _, p := range strings.Split(ports, ",") {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !isUSBPort(p) {
			return nil
		}
		out = append(out, p)
	}
	return out
}

// isUSBPort is Windows' own USB printer port name: USB and three or more digits.
func isUSBPort(p string) bool {
	if len(p) < 6 || p[:3] != "USB" {
		return false
	}
	for _, c := range p[3:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// anyPresent says whether a printer is plugged into any of the ports. When
// Windows cannot be asked it answers true, so the job prints as before.
func anyPresent(ports []string) bool {
	present := map[string]bool{}
	ok := presentInterfaces(&guidUSBPrint, func(key syscall.Handle) {
		if key == 0 {
			return
		}
		n, ok := regDWORD(key, "Port Number")
		if !ok {
			return
		}
		base := regString(key, "Base Name")
		if base == "" {
			base = "USB"
		}
		present[strings.ToUpper(fmt.Sprintf("%s%03d", base, n))] = true
	})
	if !ok {
		return true
	}
	for _, p := range ports {
		if present[p] {
			return true
		}
	}
	return false
}

// presentInterfaces calls fn once for each interface of the class whose
// device is plugged in now, with the interface's registry key (0 when it has
// none). It reports false when Windows could not be asked.
func presentInterfaces(guid *syscall.GUID, fn func(key syscall.Handle)) bool {
	h, _, _ := procSetupDiGetClassDevsW.Call(uintptr(unsafe.Pointer(guid)), 0, 0, digcfPresent|digcfDeviceInterface)
	if h == invalidHandle {
		return false
	}
	defer procSetupDiDestroyDeviceInfoList.Call(h)

	const maxInterfaces = 1024 // a guard, not a limit anyone reaches
	for i := 0; i < maxInterfaces; i++ {
		d := spDeviceInterfaceData{CbSize: uint32(unsafe.Sizeof(spDeviceInterfaceData{}))}
		r, _, err := procSetupDiEnumDeviceInterfaces.Call(h, 0, uintptr(unsafe.Pointer(guid)), uintptr(i), uintptr(unsafe.Pointer(&d)))
		if r == 0 {
			return err == syscall.Errno(errNoMoreItems)
		}
		k, _, _ := procSetupDiOpenDeviceInterfaceRegKey.Call(h, uintptr(unsafe.Pointer(&d)), 0, keyQueryValue)
		if k == invalidHandle {
			fn(0)
			continue
		}
		fn(syscall.Handle(k))
		syscall.RegCloseKey(syscall.Handle(k))
	}
	return true
}

func regDWORD(k syscall.Handle, name string) (uint32, bool) {
	p, _ := syscall.UTF16PtrFromString(name)
	var typ, v uint32
	n := uint32(4)
	if syscall.RegQueryValueEx(k, p, nil, &typ, (*byte)(unsafe.Pointer(&v)), &n) != nil || typ != syscall.REG_DWORD {
		return 0, false
	}
	return v, true
}

func regString(k syscall.Handle, name string) string {
	p, _ := syscall.UTF16PtrFromString(name)
	var typ uint32
	buf := make([]uint16, 64)
	n := uint32(len(buf) * 2)
	if syscall.RegQueryValueEx(k, p, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n) != nil || typ != syscall.REG_SZ {
		return ""
	}
	return syscall.UTF16ToString(buf[:n/2])
}
