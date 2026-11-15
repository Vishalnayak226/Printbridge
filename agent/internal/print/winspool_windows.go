//go:build windows

package print

import (
	"fmt"
	"syscall"
	"unsafe"
)

// Windows print backend, built directly on winspool.drv.
//
// No cgo and no golang.org/x/sys: syscall.NewLazyDLL resolves these lazily at
// first use, which is all we need and keeps the dependency list empty.
var (
	winspool = syscall.NewLazyDLL("winspool.drv")

	procOpenPrinterW        = winspool.NewProc("OpenPrinterW")
	procClosePrinter        = winspool.NewProc("ClosePrinter")
	procStartDocPrinterW    = winspool.NewProc("StartDocPrinterW")
	procEndDocPrinter       = winspool.NewProc("EndDocPrinter")
	procStartPagePrinter    = winspool.NewProc("StartPagePrinter")
	procEndPagePrinter      = winspool.NewProc("EndPagePrinter")
	procWritePrinter        = winspool.NewProc("WritePrinter")
	procEnumPrintersW       = winspool.NewProc("EnumPrintersW")
	procGetDefaultPrinter   = winspool.NewProc("GetDefaultPrinterW")
	procDocumentPropertiesW = winspool.NewProc("DocumentPropertiesW")
)

const (
	printerEnumLocal       = 0x00000002
	printerEnumConnections = 0x00000004

	// PRINTER_INFO_2 carries the driver name, port and status we report.
	printerInfoLevel = 2

	errInsufficientBuffer = 122
)

// printerInfo2 mirrors Win32 PRINTER_INFO_2W.
//
// Field order and types must match the C struct exactly: EnumPrinters writes
// raw structs into our buffer and we reinterpret them. Any mismatch reads
// garbage rather than failing cleanly, so this is laid out field-for-field
// against the SDK header and padded the same way.
type printerInfo2 struct {
	ServerName         *uint16
	PrinterName        *uint16
	ShareName          *uint16
	PortName           *uint16
	DriverName         *uint16
	Comment            *uint16
	Location           *uint16
	DevMode            uintptr
	SepFile            *uint16
	PrintProcessor     *uint16
	Datatype           *uint16
	Parameters         *uint16
	SecurityDescriptor uintptr
	Attributes         uint32
	Priority           uint32
	DefaultPriority    uint32
	StartTime          uint32
	UntilTime          uint32
	Status             uint32
	CJobs              uint32
	AveragePPM         uint32
}

// docInfo1 mirrors Win32 DOC_INFO_1W.
type docInfo1 struct {
	DocName    *uint16
	OutputFile *uint16
	Datatype   *uint16
}

// WinBackend is the Windows implementation of Backend.
type WinBackend struct{}

func NewBackend() Backend { return &WinBackend{} }

// List enumerates local queues and connected network queues.
func (w *WinBackend) List() ([]Printer, error) {
	flags := uint32(printerEnumLocal | printerEnumConnections)

	// Standard two-call pattern: ask for the size, then fill.
	var needed, returned uint32
	r1, _, err := procEnumPrintersW.Call(
		uintptr(flags), 0, uintptr(printerInfoLevel),
		0, 0,
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if r1 == 0 && needed == 0 {
		return nil, fmt.Errorf("print: EnumPrinters sizing failed: %w", err)
	}
	if needed == 0 {
		return nil, ErrNoPrinters
	}

	buf := make([]byte, needed)
	r1, _, err = procEnumPrintersW.Call(
		uintptr(flags), 0, uintptr(printerInfoLevel),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("print: EnumPrinters failed: %w", err)
	}

	defaultName, _ := w.Default()

	out := make([]Printer, 0, returned)
	for i := uint32(0); i < returned; i++ {
		// The structs sit at the head of the buffer; their strings point
		// further into the same allocation, which is why buf must stay alive
		// for the whole loop.
		pi := (*printerInfo2)(unsafe.Pointer(&buf[uintptr(i)*unsafe.Sizeof(printerInfo2{})]))
		name := utf16PtrToString(pi.PrinterName)
		if name == "" {
			continue
		}
		out = append(out, Printer{
			Name:     name,
			Driver:   utf16PtrToString(pi.DriverName),
			Port:     utf16PtrToString(pi.PortName),
			Status:   describeStatus(pi.Status),
			JobCount: int(pi.CJobs),
			Default:  name == defaultName,
		})
	}

	if len(out) == 0 {
		return nil, ErrNoPrinters
	}
	return out, nil
}

// Default returns the system default printer's name.
func (w *WinBackend) Default() (string, error) {
	var size uint32
	r1, _, _ := procGetDefaultPrinter.Call(0, uintptr(unsafe.Pointer(&size)))
	// Expected to fail with ERROR_INSUFFICIENT_BUFFER while reporting size.
	if size == 0 {
		if r1 == 0 {
			return "", fmt.Errorf("print: no default printer is set")
		}
		return "", nil
	}

	buf := make([]uint16, size)
	r1, _, err := procGetDefaultPrinter.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("print: GetDefaultPrinter failed: %w", err)
	}
	return syscall.UTF16ToString(buf), nil
}

// PrintRaw sends bytes to the queue untouched.
//
// This is the fast path and the one that matters most: ZPL, TSPL and ESC/POS
// all go through here. Datatype "RAW" tells the spooler not to let the
// driver reinterpret the stream, which is what makes a printer's own
// firmware draw the barcode rather than us rasterising a picture of one.
func (w *WinBackend) PrintRaw(printer, jobName string, data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("print: nothing to print")
	}
	if jobName == "" {
		jobName = "PrintBridge"
	}

	pName, err := syscall.UTF16PtrFromString(printer)
	if err != nil {
		return fmt.Errorf("print: bad printer name: %w", err)
	}

	var handle syscall.Handle
	r1, _, callErr := procOpenPrinterW.Call(
		uintptr(unsafe.Pointer(pName)),
		uintptr(unsafe.Pointer(&handle)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("%w: %q (%v)", ErrPrinterNotFound, printer, callErr)
	}
	defer procClosePrinter.Call(uintptr(handle))

	docName, _ := syscall.UTF16PtrFromString(jobName)
	rawType, _ := syscall.UTF16PtrFromString("RAW")
	di := docInfo1{DocName: docName, Datatype: rawType}

	r1, _, callErr = procStartDocPrinterW.Call(
		uintptr(handle), 1, uintptr(unsafe.Pointer(&di)),
	)
	if r1 == 0 {
		return fmt.Errorf("print: StartDocPrinter failed: %w", callErr)
	}
	docStarted := true
	defer func() {
		if docStarted {
			procEndDocPrinter.Call(uintptr(handle))
		}
	}()

	r1, _, callErr = procStartPagePrinter.Call(uintptr(handle))
	if r1 == 0 {
		return fmt.Errorf("print: StartPagePrinter failed: %w", callErr)
	}

	// WritePrinter may accept fewer bytes than offered, so loop until the
	// whole buffer is in. A short write that goes unnoticed prints a
	// truncated label, which on a thermal roll looks like a hardware fault.
	for off := 0; off < len(data); {
		var written uint32
		r1, _, callErr = procWritePrinter.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&data[off])),
			uintptr(len(data)-off),
			uintptr(unsafe.Pointer(&written)),
		)
		if r1 == 0 {
			procEndPagePrinter.Call(uintptr(handle))
			return fmt.Errorf("print: WritePrinter failed after %d of %d bytes: %w", off, len(data), callErr)
		}
		if written == 0 {
			procEndPagePrinter.Call(uintptr(handle))
			return fmt.Errorf("print: WritePrinter accepted 0 bytes at offset %d of %d", off, len(data))
		}
		off += int(written)
	}

	r1, _, callErr = procEndPagePrinter.Call(uintptr(handle))
	if r1 == 0 {
		return fmt.Errorf("print: EndPagePrinter failed: %w", callErr)
	}

	r1, _, callErr = procEndDocPrinter.Call(uintptr(handle))
	docStarted = false
	if r1 == 0 {
		return fmt.Errorf("print: EndDocPrinter failed: %w", callErr)
	}
	return nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	// Length is unknown, so walk to the NUL. Capped to guard against a
	// non-terminated string sending us off the end of the buffer.
	const maxLen = 32 << 10
	var out []uint16
	for i := 0; i < maxLen; i++ {
		c := *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + uintptr(i)*2))
		if c == 0 {
			break
		}
		out = append(out, c)
	}
	return syscall.UTF16ToString(out)
}

// describeStatus turns the PRINTER_STATUS_* bitmask into something an
// operator can act on. Only the states worth surfacing are named; anything
// else reports as "ready" because an unrecognised bit is not a reason to tell
// someone their printer is broken.
func describeStatus(status uint32) string {
	const (
		statusPaused          = 0x00000001
		statusError           = 0x00000002
		statusPendingDeletion = 0x00000004
		statusPaperJam        = 0x00000008
		statusPaperOut        = 0x00000010
		statusManualFeed      = 0x00000020
		statusPaperProblem    = 0x00000040
		statusOffline         = 0x00000080
		statusOutOfMemory     = 0x00000200
		statusDoorOpen        = 0x00400000
		statusNotAvailable    = 0x00001000
		statusBusy            = 0x00000200
	)
	switch {
	case status == 0:
		return "ready"
	case status&statusPaperOut != 0:
		return "out of paper"
	case status&statusPaperJam != 0:
		return "paper jam"
	case status&statusDoorOpen != 0:
		return "door open"
	case status&statusOffline != 0:
		return "offline"
	case status&statusPaused != 0:
		return "paused"
	case status&statusPendingDeletion != 0:
		return "deleting"
	case status&statusPaperProblem != 0:
		return "paper problem"
	case status&statusManualFeed != 0:
		return "waiting for manual feed"
	case status&statusOutOfMemory != 0:
		return "out of memory"
	case status&statusNotAvailable != 0:
		return "not available"
	case status&statusError != 0:
		return "error"
	default:
		return "ready"
	}
}
