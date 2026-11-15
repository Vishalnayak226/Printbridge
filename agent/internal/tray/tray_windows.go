//go:build windows

// Package tray puts an icon in the Windows notification area.
//
// Not decoration. The single most common support call on an agent like this
// is "printing stopped working", and the first question is always "is it
// running?". Without a visible icon the honest answer is "open Task Manager
// and look for a process", which no one at a packing bench will do. An icon
// turns that into a glance, and the menu gives them Quit without hunting.
//
// Written against the Win32 API directly: a tray icon is ~300 lines of
// well-understood calls, where every Go systray library pulls in cgo or a
// dependency tree larger than this entire agent.
package tray

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procPostMessageW        = user32.NewProc("PostMessageW")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmCommand      = 0x0111
	wmUser         = 0x0400
	wmTrayCallback = wmUser + 1

	wmRButtonUp = 0x0205
	wmLButtonUp = 0x0202

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	idiApplication = 32512

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfGrayed    = 0x00000001

	tpmLeftAlign   = 0x0000
	tpmRightButton = 0x0002

	idQuit   = 1001
	idStatus = 1002
)

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeout         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type point struct{ x, y int32 }

// Tray is a running notification-area icon.
type Tray struct {
	hwnd   uintptr
	nid    notifyIconData
	status string
	onQuit func()
}

// Run creates the icon and pumps messages until Stop is called or the user
// chooses Quit. It MUST be called from the goroutine that owns the main OS
// thread: Win32 delivers window messages only to the thread that created the
// window, so a message loop on a migrated goroutine silently receives nothing.
func Run(tooltip, status string, onQuit func()) (*Tray, error) {
	t := &Tray{status: status, onQuit: onQuit}

	hInstance, _, _ := procGetModuleHandleW.Call(0)

	className, err := syscall.UTF16PtrFromString("PrintBridgeTrayWindow")
	if err != nil {
		return nil, err
	}

	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   syscall.NewCallback(t.wndProc),
		hInstance:     hInstance,
		lpszClassName: className,
	}
	if r, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return nil, fmt.Errorf("tray: RegisterClassEx failed: %v", callErr)
	}

	// A message-only window (HWND_MESSAGE = -3) is invisible and never
	// appears in the taskbar, which is what a tray-only app wants.
	const hwndMessage = ^uintptr(2) // -3
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0,
		hwndMessage,
		0, hInstance, 0,
	)
	if hwnd == 0 {
		return nil, fmt.Errorf("tray: CreateWindowEx failed: %v", callErr)
	}
	t.hwnd = hwnd

	icon := loadAppIcon(hInstance)

	t.nid = notifyIconData{
		cbSize:           uint32(unsafe.Sizeof(notifyIconData{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	copyTip(&t.nid.szTip, tooltip)

	if r, _, callErr := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid))); r == 0 {
		procDestroyWindow.Call(hwnd)
		return nil, fmt.Errorf("tray: Shell_NotifyIcon(add) failed: %v", callErr)
	}

	go t.pump()
	return t, nil
}

func (t *Tray) pump() {
	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		// GetMessage returns 0 on WM_QUIT and -1 on error; both end the loop.
		if int32(r) <= 0 {
			return
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (t *Tray) wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmTrayCallback:
		// lParam carries the mouse event. Both buttons open the menu: an
		// operator told to "click the printer icon" should not have to be
		// told which button.
		switch uint32(lParam) {
		case wmRButtonUp, wmLButtonUp:
			t.showMenu()
		}
		return 0

	case wmCommand:
		if uint32(wParam)&0xFFFF == idQuit {
			t.Stop()
			if t.onQuit != nil {
				t.onQuit()
			}
		}
		return 0

	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func (t *Tray) showMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	// Status first, greyed out: it is information, not an action.
	if s, err := syscall.UTF16PtrFromString(t.status); err == nil {
		procAppendMenuW.Call(menu, mfString|mfGrayed, idStatus, uintptr(unsafe.Pointer(s)))
	}
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	if q, err := syscall.UTF16PtrFromString("Quit PrintBridge"); err == nil {
		procAppendMenuW.Call(menu, mfString, idQuit, uintptr(unsafe.Pointer(q)))
	}

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))

	// Required by Win32: without this the menu will not dismiss when the user
	// clicks elsewhere, and sticks on screen over whatever they do next.
	procSetForegroundWindow.Call(t.hwnd)

	procTrackPopupMenu.Call(
		menu, tpmLeftAlign|tpmRightButton,
		uintptr(pt.x), uintptr(pt.y), 0, t.hwnd, 0,
	)
	procPostMessageW.Call(t.hwnd, wmCommand, 0, 0)
}

// SetStatus updates the tooltip and menu text, so the icon can report what
// the agent is actually doing.
func (t *Tray) SetStatus(tooltip, status string) {
	t.status = status
	copyTip(&t.nid.szTip, tooltip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&t.nid)))
}

// Stop removes the icon and closes the window.
func (t *Tray) Stop() {
	if t.hwnd == 0 {
		return
	}
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&t.nid)))
	procDestroyWindow.Call(t.hwnd)
	t.hwnd = 0
}

func copyTip(dst *[128]uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)-1]
		u[len(u)-1] = 0
	}
	for i := range dst {
		dst[i] = 0
	}
	copy(dst[:], u)
}

var (
	procLoadImageW       = user32.NewProc("LoadImageW")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
)

const (
	imageIcon       = 1
	lrDefaultColor  = 0x0000
	smCxSmIcon      = 49
	smCySmIcon      = 50
	appIconResource = 1 // RT_GROUP_ICON id written by cmd/mkicon
)

// loadAppIcon returns the PrintBridge logo at the size the notification area
// wants, falling back to the generic Windows icon if it cannot be loaded.
//
// The size comes from SM_CXSMICON, which reports the real scaled size (20px
// at 125%, 24px at 150%) because the executable carries a DPI-awareness
// manifest. LoadImage then picks the matching image from the icon group
// rather than stretching a 16px one - the difference between a crisp icon and
// a blurred one on most laptops.
func loadAppIcon(hInstance uintptr) uintptr {
	cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cx == 0 || cy == 0 {
		cx, cy = 16, 16
	}

	icon, _, _ := procLoadImageW.Call(
		hInstance,
		appIconResource, // MAKEINTRESOURCE(1)
		imageIcon,
		cx, cy,
		lrDefaultColor,
	)
	if icon != 0 {
		return icon
	}

	// The resource is linked from a .syso built for windows/amd64 only; on any
	// other build there is no logo to load, and a generic icon is far better
	// than no icon at all.
	icon, _, _ = procLoadIconW.Call(0, uintptr(idiApplication))
	return icon
}

// Supported reports whether this platform has a notification-area icon.
func Supported() bool { return true }

var procMessageBoxW = user32.NewProc("MessageBoxW")

// Notice shows a simple OK message box. Used where there is no tray icon to
// speak through yet - such as telling someone who opened PrintBridge a second
// time that it is already running, instead of silently doing nothing.
func Notice(title, text string) {
	t, err1 := syscall.UTF16PtrFromString(title)
	m, err2 := syscall.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return
	}
	const mbOK, mbIconInformation, mbSetForeground = 0x0, 0x40, 0x10000
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)),
		mbOK|mbIconInformation|mbSetForeground)
}

// AskSupported reports whether Ask can put a question to the person here.
func AskSupported() bool { return true }

// Ask shows a Yes / No question on top of every window and reports Yes. No
// is the default button, so an Enter pressed while typing elsewhere refuses.
func Ask(title, text string) bool {
	t, err1 := syscall.UTF16PtrFromString(title)
	m, err2 := syscall.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return false
	}
	const mbYesNo, mbIconQuestion, mbDefButton2, mbSetForeground, mbTopmost, idYes = 0x4, 0x20, 0x100, 0x10000, 0x40000, 6
	r, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)),
		mbYesNo|mbIconQuestion|mbDefButton2|mbSetForeground|mbTopmost)
	return r == idYes
}
