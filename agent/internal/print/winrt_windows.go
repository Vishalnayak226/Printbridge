//go:build windows

package print

// PDF rendering via the Windows PDF engine (Windows.Data.Pdf, WinRT).
//
// This is the decision that keeps the agent small. Windows 10 and later ship
// a PDF rasteriser; calling it costs nothing in binary size, whereas bundling
// PDFBox + a JRE costs ~145MB and bundling pdfium costs ~8MB plus a
// third-party licence to track.
//
// The price is COM plumbing by hand. Every GUID and vtable index below was
// read off THIS machine's own WinRT metadata (via reflection over
// C:\Windows\System32\WinMetadata), not copied from memory or a blog - a
// wrong vtable index does not fail cleanly, it calls the wrong function and
// corrupts the stack.
//
// Vtable layout reminder: every WinRT interface begins with IUnknown
// (QueryInterface=0, AddRef=1, Release=2) then IInspectable (GetIids=3,
// GetRuntimeClassName=4, GetTrustLevel=5), so a declared method at
// declaration index N sits at vtable slot N+6.

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	combase = syscall.NewLazyDLL("combase.dll")
	ole32   = syscall.NewLazyDLL("ole32.dll")
	shcore  = syscall.NewLazyDLL("shcore.dll")

	procRoInitialize           = combase.NewProc("RoInitialize")
	procRoUninitialize         = combase.NewProc("RoUninitialize")
	procRoGetActivationFactory = combase.NewProc("RoGetActivationFactory")
	procRoActivateInstance     = combase.NewProc("RoActivateInstance")
	procWindowsCreateString    = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = combase.NewProc("WindowsDeleteString")

	procCreateStreamOnHGlobal = ole32.NewProc("CreateStreamOnHGlobal")

	procCreateRandomAccessStreamOverStream = shcore.NewProc("CreateRandomAccessStreamOverStream")
)

// GUIDs, all read from this machine's WinRT metadata.
var (
	iidPdfDocumentStatics   = mustGUID("433a0b5f-c007-4788-90f2-08143d922599")
	iidPdfDocument          = mustGUID("ac7ebedd-80fa-4089-846e-81b77ff5a86c")
	iidPdfPage              = mustGUID("9db4b0c8-5320-4cfc-ad76-493fdad0e594")
	iidPdfPageRenderOptions = mustGUID("3c98056f-b7cf-4c29-9a04-52d90267f425")
	iidAsyncOpPdfDocument   = mustGUID("d6b166ec-099a-5ee2-ad2e-f4c88614aabb")
	iidAsyncInfo            = mustGUID("00000036-0000-0000-c000-000000000046")
	iidAsyncAction          = mustGUID("5a648006-843a-4da9-865b-9d26e5dfad7b")
	iidRandomAccessStream   = mustGUID("905a0fe1-bc53-11df-8c49-001e4fc686da")

	pngEncoderID = mustGUID("27949969-876a-41d7-9447-568f6a35a4dc")
)

// Vtable slot numbers.
const (
	// IUnknown / IInspectable
	slotQueryInterface = 0
	slotRelease        = 2

	// IPdfDocumentStatics
	slotLoadFromStreamAsync = 8

	// IPdfDocument
	slotGetPage      = 6
	slotGetPageCount = 7

	// IPdfPage
	slotRenderWithOptionsToStreamAsync = 7
	slotGetPageSize                    = 10

	// IPdfPageRenderOptions
	slotPutDestinationWidth  = 9
	slotPutDestinationHeight = 11
	slotPutBitmapEncoderID   = 17

	// IAsyncInfo
	slotGetStatus = 7

	// IAsyncOperation<T> / IAsyncAction
	slotGetResults = 8

	// IStream (IUnknown 0-2, ISequentialStream Read=3 Write=4, IStream Seek=5...)
	slotStreamRead  = 3
	slotStreamWrite = 4
	slotStreamSeek  = 5
	slotStreamStat  = 12
)

// AsyncStatus values.
const (
	asyncStarted   = 0
	asyncCompleted = 1
	asyncCanceled  = 2
	asyncError     = 3
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

func mustGUID(s string) guid {
	var g guid
	var d4 [8]byte
	n, err := fmt.Sscanf(s, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		&g.Data1, &g.Data2, &g.Data3,
		&d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7])
	if err != nil || n != 11 {
		panic("print: malformed GUID constant " + s)
	}
	g.Data4 = d4
	return g
}

// call invokes vtable slot n on a COM object.
//
// `go vet` reports "possible misuse of unsafe.Pointer" on the two
// conversions below, and it is right to flag the pattern in general: a
// uintptr is not a pointer as far as the garbage collector is concerned, so
// converting one back can resurrect an address the GC has moved or freed.
//
// It is nonetheless correct here, and the warning is accepted deliberately:
// these addresses belong to COM objects allocated by Windows, outside the Go
// heap entirely. The GC neither moves nor collects them; their lifetime is
// governed by AddRef/Release, and every object is held alive by an explicit
// `defer release(...)` for as long as it is used. This is the same approach
// golang.org/x/sys/windows takes for COM.
//
// Do not "fix" this by reshaping it until vet is quiet without re-testing
// the PDF path end to end - a wrong vtable index or a lost reference does not
// fail cleanly, it corrupts memory.
func call(obj uintptr, slot int, args ...uintptr) uintptr {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	fn := *(*uintptr)(unsafe.Pointer(vtbl + uintptr(slot)*unsafe.Sizeof(uintptr(0))))
	all := append([]uintptr{obj}, args...)
	r, _, _ := syscall.SyscallN(fn, all...)
	return r
}

func release(obj uintptr) {
	if obj != 0 {
		call(obj, slotRelease)
	}
}

// hresult turns a COM status into an error.
func hresult(hr uintptr, what string) error {
	if int32(hr) >= 0 {
		return nil
	}
	return fmt.Errorf("print: %s failed (hresult 0x%08X)", what, uint32(hr))
}

// hstring is a WinRT string handle.
type hstring struct{ h uintptr }

func newHString(s string) (hstring, error) {
	u16, err := syscall.UTF16FromString(s)
	if err != nil {
		return hstring{}, err
	}
	// Length excludes the trailing NUL that UTF16FromString appends.
	var h uintptr
	hr, _, _ := procWindowsCreateString.Call(
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)-1),
		uintptr(unsafe.Pointer(&h)),
	)
	if err := hresult(hr, "WindowsCreateString"); err != nil {
		return hstring{}, err
	}
	return hstring{h: h}, nil
}

func (h hstring) free() {
	if h.h != 0 {
		procWindowsDeleteString.Call(h.h)
	}
}

// comStream is an IStream over an HGLOBAL, used to move bytes in and out of
// WinRT without a WinRT DataWriter/DataReader dance.
type comStream struct{ p uintptr }

func newCOMStream() (*comStream, error) {
	var p uintptr
	// deleteOnRelease = TRUE so the HGLOBAL is freed with the stream.
	hr, _, _ := procCreateStreamOnHGlobal.Call(0, 1, uintptr(unsafe.Pointer(&p)))
	if err := hresult(hr, "CreateStreamOnHGlobal"); err != nil {
		return nil, err
	}
	return &comStream{p: p}, nil
}

func (s *comStream) write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	var written uint32
	hr := call(s.p, slotStreamWrite,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&written)))
	if err := hresult(hr, "IStream::Write"); err != nil {
		return err
	}
	if int(written) != len(b) {
		return fmt.Errorf("print: short write to stream (%d of %d)", written, len(b))
	}
	return nil
}

func (s *comStream) seekStart() error {
	// Seek takes a 64-bit LARGE_INTEGER by value; on amd64 that is one slot.
	hr := call(s.p, slotStreamSeek, 0, 0, 0)
	return hresult(hr, "IStream::Seek")
}

// size reports the stream length via IStream::Stat.
func (s *comStream) size() (uint64, error) {
	// STATSTG: pwcsName(ptr) type(u32+pad) cbSize(u64) ... We only need cbSize,
	// which sits at offset 16 on amd64 after the pointer and padded type.
	var stat [72]byte
	const statFlagNoName = 1
	hr := call(s.p, slotStreamStat, uintptr(unsafe.Pointer(&stat[0])), statFlagNoName)
	if err := hresult(hr, "IStream::Stat"); err != nil {
		return 0, err
	}
	return *(*uint64)(unsafe.Pointer(&stat[16])), nil
}

func (s *comStream) readAll() ([]byte, error) {
	n, err := s.size()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("print: renderer produced no output")
	}
	if n > 256<<20 {
		return nil, fmt.Errorf("print: rendered page is implausibly large (%d bytes)", n)
	}
	if err := s.seekStart(); err != nil {
		return nil, err
	}

	buf := make([]byte, n)
	var off uint64
	for off < n {
		var read uint32
		hr := call(s.p, slotStreamRead,
			uintptr(unsafe.Pointer(&buf[off])), uintptr(n-off), uintptr(unsafe.Pointer(&read)))
		if err := hresult(hr, "IStream::Read"); err != nil {
			return nil, err
		}
		if read == 0 {
			break
		}
		off += uint64(read)
	}
	return buf[:off], nil
}

func (s *comStream) close() { release(s.p) }

// toRandomAccessStream wraps an IStream as the IRandomAccessStream that the
// WinRT PDF APIs require.
func (s *comStream) toRandomAccessStream() (uintptr, error) {
	var ras uintptr
	hr, _, _ := procCreateRandomAccessStreamOverStream.Call(
		s.p,
		0, // BSOS_DEFAULT
		uintptr(unsafe.Pointer(&iidRandomAccessStream)),
		uintptr(unsafe.Pointer(&ras)),
	)
	if err := hresult(hr, "CreateRandomAccessStreamOverStream"); err != nil {
		return 0, err
	}
	return ras, nil
}

// awaitAsync polls an async operation to completion.
//
// Polling rather than registering a completion handler is deliberate: a
// handler means implementing a COM interface in Go, with a vtable and
// callbacks from a foreign thread. Polling a rasterise that takes
// milliseconds costs nothing and removes that entire class of bug.
func awaitAsync(op uintptr, what string) error {
	var info uintptr
	hr := call(op, slotQueryInterface, uintptr(unsafe.Pointer(&iidAsyncInfo)), uintptr(unsafe.Pointer(&info)))
	if err := hresult(hr, what+": QueryInterface(IAsyncInfo)"); err != nil {
		return err
	}
	defer release(info)

	deadline := time.Now().Add(60 * time.Second)
	for {
		var status int32
		hr := call(info, slotGetStatus, uintptr(unsafe.Pointer(&status)))
		if err := hresult(hr, what+": get_Status"); err != nil {
			return err
		}

		switch status {
		case asyncCompleted:
			return nil
		case asyncCanceled:
			return fmt.Errorf("print: %s was cancelled", what)
		case asyncError:
			return fmt.Errorf("print: %s failed inside the Windows PDF engine "+
				"(the file may be corrupt or password protected)", what)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("print: %s did not finish within 60s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// renderPDF rasterises every page of a PDF at the given DPI.
//
// maxW and maxH cap the rendered size, and should be the printer's printable
// area in device pixels. Rendering larger than that is pure waste: GDI simply
// scales the excess back down. Unclamped, a 600dpi laser driver asks for ~78
// megapixels per A4 page against a printable area of ~34MP, which took 119
// seconds for a 10-page document - unusable at a packing bench. Pass 0 for
// either to leave it unclamped.
func renderPDF(pdf []byte, dpi, maxW, maxH int) ([]image.Image, error) {
	// WinRT apartment state is per-thread, so this goroutine must not be
	// migrated to another OS thread midway through.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// RO_INIT_MULTITHREADED. S_FALSE (already initialised on this thread) is
	// success, so only a negative HRESULT is fatal.
	hr, _, _ := procRoInitialize.Call(1)
	if int32(hr) >= 0 {
		defer procRoUninitialize.Call()
	} else if uint32(hr) != 0x80010106 { // RPC_E_CHANGED_MODE: already STA, usable
		return nil, hresult(hr, "RoInitialize")
	}

	docIface, closeDoc, err := openPDF(pdf)
	if err != nil {
		return nil, err
	}
	defer closeDoc()

	// 4. Page count
	var pageCount uint32
	hrv := call(docIface, slotGetPageCount, uintptr(unsafe.Pointer(&pageCount)))
	if err := hresult(hrv, "get_PageCount"); err != nil {
		return nil, err
	}
	if pageCount == 0 {
		return nil, errors.New("print: the PDF contained no pages")
	}

	// What the engine does on this machine, measured rather than assumed
	// (pdfunits.go).
	eng := measureEngine()

	pages := make([]image.Image, 0, pageCount)
	for i := uint32(0); i < pageCount; i++ {
		img, err := renderOnePage(docIface, i, dpi, eng, maxW, maxH)
		if err != nil {
			return nil, fmt.Errorf("print: page %d of %d: %w", i+1, pageCount, err)
		}
		pages = append(pages, img)
	}
	return pages, nil
}

// openPDF loads a PDF into the Windows PDF engine and returns its
// IPdfDocument. The caller holds the OS thread with WinRT initialised, and
// calls closeDoc once it is done with the document.
func openPDF(pdf []byte) (docIface uintptr, closeDoc func(), err error) {
	var held []func()
	cleanup := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	// 1. PDF bytes -> IStream -> IRandomAccessStream
	in, err := newCOMStream()
	if err != nil {
		return 0, nil, err
	}
	held = append(held, in.close)
	if err := in.write(pdf); err != nil {
		return 0, nil, err
	}
	if err := in.seekStart(); err != nil {
		return 0, nil, err
	}
	inRAS, err := in.toRandomAccessStream()
	if err != nil {
		return 0, nil, err
	}
	held = append(held, func() { release(inRAS) })

	// 2. Activation factory for PdfDocument
	clsName, err := newHString("Windows.Data.Pdf.PdfDocument")
	if err != nil {
		return 0, nil, err
	}
	defer clsName.free()

	var statics uintptr
	hr, _, _ := procRoGetActivationFactory.Call(
		clsName.h,
		uintptr(unsafe.Pointer(&iidPdfDocumentStatics)),
		uintptr(unsafe.Pointer(&statics)),
	)
	if err := hresult(hr, "RoGetActivationFactory(PdfDocument)"); err != nil {
		return 0, nil, fmt.Errorf("%w - the Windows PDF engine is unavailable on this system", err)
	}
	held = append(held, func() { release(statics) })

	// 3. LoadFromStreamAsync
	var loadOp uintptr
	hrv := call(statics, slotLoadFromStreamAsync, inRAS, uintptr(unsafe.Pointer(&loadOp)))
	if err := hresult(hrv, "LoadFromStreamAsync"); err != nil {
		return 0, nil, err
	}
	held = append(held, func() { release(loadOp) })

	if err := awaitAsync(loadOp, "loading the PDF"); err != nil {
		return 0, nil, err
	}

	var opForResult uintptr
	hrv = call(loadOp, slotQueryInterface,
		uintptr(unsafe.Pointer(&iidAsyncOpPdfDocument)), uintptr(unsafe.Pointer(&opForResult)))
	if err := hresult(hrv, "QueryInterface(IAsyncOperation<PdfDocument>)"); err != nil {
		return 0, nil, err
	}
	held = append(held, func() { release(opForResult) })

	var doc uintptr
	hrv = call(opForResult, slotGetResults, uintptr(unsafe.Pointer(&doc)))
	if err := hresult(hrv, "GetResults(PdfDocument)"); err != nil {
		return 0, nil, err
	}
	held = append(held, func() { release(doc) })

	var di uintptr
	hrv = call(doc, slotQueryInterface,
		uintptr(unsafe.Pointer(&iidPdfDocument)), uintptr(unsafe.Pointer(&di)))
	if err := hresult(hrv, "QueryInterface(IPdfDocument)"); err != nil {
		return 0, nil, err
	}
	held = append(held, func() { release(di) })
	return di, cleanup, nil
}

// openPage returns one page of an open document as an IPdfPage.
func openPage(docIface uintptr, index uint32) (pageIface uintptr, closePage func(), err error) {
	var page uintptr
	hrv := call(docIface, slotGetPage, uintptr(index), uintptr(unsafe.Pointer(&page)))
	if err := hresult(hrv, "GetPage"); err != nil {
		return 0, nil, err
	}
	var pi uintptr
	hrv = call(page, slotQueryInterface,
		uintptr(unsafe.Pointer(&iidPdfPage)), uintptr(unsafe.Pointer(&pi)))
	if err := hresult(hrv, "QueryInterface(IPdfPage)"); err != nil {
		release(page)
		return 0, nil, err
	}
	return pi, func() { release(pi); release(page) }, nil
}

// engineScale is what the Windows PDF engine was measured to do on this
// machine (pdfunits.go).
type engineScale struct {
	upi float64 // units per inch that PdfPage.Size reports in
	out float64 // output pixels per requested destination pixel
}

// measureEngine sizes and renders a page known to be one inch square
// (pdfunits.go). Any failure keeps the documented behaviour, 96 units per
// inch and no output scaling: the measurement must never stop a job.
func measureEngine() engineScale {
	eng := engineScale{upi: defaultUnitsPerInch, out: 1}
	doc, closeDoc, err := openPDF(inchPDF)
	if err != nil {
		return eng
	}
	defer closeDoc()
	page, closePage, err := openPage(doc, 0)
	if err != nil {
		return eng
	}
	defer closePage()
	var size pdfSize
	if err := hresult(call(page, slotGetPageSize, uintptr(unsafe.Pointer(&size))), "get_Size"); err != nil {
		return eng
	}
	eng.upi = unitsPerInch(float64(size.Width))
	req := uint32(eng.upi + 0.5)
	img, err := rasterise(page, req, req)
	if err != nil {
		return eng
	}
	eng.out = outputScale(int(req), img.Bounds().Dx())
	return eng
}

// renderOnePage rasterises a single page to an image at dpi.
func renderOnePage(docIface uintptr, index uint32, dpi int, eng engineScale, maxW, maxH int) (image.Image, error) {
	pageIface, closePage, err := openPage(docIface, index)
	if err != nil {
		return nil, err
	}
	defer closePage()

	// The page's size in pixels at the printer's real resolution. Left at the
	// engine's default size and stretched up by GDI, a barcode on a 203dpi
	// thermal label loses its bar edges and stops scanning. PdfPage.Size is
	// in eng.upi units per inch (96, device-independent pixels), never PDF
	// points (72): reading it as points over-renders every page by a third.
	var size pdfSize
	hrv := call(pageIface, slotGetPageSize, uintptr(unsafe.Pointer(&size)))
	if err := hresult(hrv, "get_Size"); err != nil {
		return nil, err
	}

	destW := uint32(float64(size.Width) * float64(dpi) / eng.upi)
	destH := uint32(float64(size.Height) * float64(dpi) / eng.upi)

	// Never render more pixels than the printer can place. Scaled down
	// proportionally so the page keeps its aspect ratio.
	if maxW > 0 && maxH > 0 && destW > 0 && destH > 0 {
		scale := 1.0
		if s := float64(maxW) / float64(destW); s < scale {
			scale = s
		}
		if s := float64(maxH) / float64(destH); s < scale {
			scale = s
		}
		if scale < 1.0 {
			destW = uint32(float64(destW) * scale)
			destH = uint32(float64(destH) * scale)
		}
	}

	// Guard both ends: a malformed page reporting zero would render nothing,
	// and an absurd page size could still ask for a gigabyte of bitmap.
	const maxEdge = 20000
	if destW == 0 || destH == 0 || destW > maxEdge || destH > maxEdge {
		destW, destH = 0, 0 // fall back to the engine's own default size
	}

	// The engine multiplies the requested size by the screen scaling
	// (pdfunits.go), so ask for that much less to get destW x destH.
	if destW > 0 && eng.out != 1 {
		destW = uint32(float64(destW)/eng.out + 0.5)
		destH = uint32(float64(destH)/eng.out + 0.5)
	}
	return rasterise(pageIface, destW, destH)
}

// rasterise renders an open page, asking the engine for destW x destH
// (zero: its own default size).
func rasterise(pageIface uintptr, destW, destH uint32) (image.Image, error) {
	// Output stream for the encoded bitmap.
	out, err := newCOMStream()
	if err != nil {
		return nil, err
	}
	defer out.close()
	outRAS, err := out.toRandomAccessStream()
	if err != nil {
		return nil, err
	}
	defer release(outRAS)

	opts, err := newRenderOptions(destW, destH)
	if err != nil {
		return nil, err
	}
	defer release(opts)

	var action uintptr
	hrv := call(pageIface, slotRenderWithOptionsToStreamAsync, outRAS, opts, uintptr(unsafe.Pointer(&action)))
	if err := hresult(hrv, "RenderToStreamAsync"); err != nil {
		return nil, err
	}
	defer release(action)

	if err := awaitAsync(action, "rendering the page"); err != nil {
		return nil, err
	}

	encoded, err := out.readAll()
	if err != nil {
		return nil, err
	}

	img, _, err := image.Decode(bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("print: could not decode the rendered page: %w", err)
	}
	return img, nil
}

// newRenderOptions builds a PdfPageRenderOptions asking for PNG output.
//
// PNG is requested explicitly rather than taking the default. The default
// encoder is BMP, and the agent registers only the PNG/JPEG/GIF stdlib
// decoders - taking the default would mean either shipping a BMP decoder or
// failing on every PDF, both avoidable by setting one GUID.
func newRenderOptions(destW, destH uint32) (uintptr, error) {
	name, err := newHString("Windows.Data.Pdf.PdfPageRenderOptions")
	if err != nil {
		return 0, err
	}
	defer name.free()

	var inst uintptr
	hr, _, _ := procRoActivateInstance.Call(name.h, uintptr(unsafe.Pointer(&inst)))
	if err := hresult(hr, "RoActivateInstance(PdfPageRenderOptions)"); err != nil {
		return 0, err
	}
	defer release(inst)

	var opts uintptr
	hrv := call(inst, slotQueryInterface,
		uintptr(unsafe.Pointer(&iidPdfPageRenderOptions)), uintptr(unsafe.Pointer(&opts)))
	if err := hresult(hrv, "QueryInterface(IPdfPageRenderOptions)"); err != nil {
		return 0, err
	}

	// A GUID is 16 bytes. The Windows x64 calling convention passes any
	// struct larger than 8 bytes BY REFERENCE through a hidden pointer, so
	// this is one pointer argument, not the three register-sized pieces the
	// struct decomposes into. Passing the pieces compiles fine and corrupts
	// the callee's stack at runtime.
	hrv = call(opts, slotPutBitmapEncoderID, uintptr(unsafe.Pointer(&pngEncoderID)))
	if err := hresult(hrv, "put_BitmapEncoderId"); err != nil {
		release(opts)
		return 0, err
	}

	// Zero means "use the engine's default size"; only override when the
	// caller worked out a real target.
	if destW > 0 && destH > 0 {
		if err := hresult(call(opts, slotPutDestinationWidth, uintptr(destW)), "put_DestinationWidth"); err != nil {
			release(opts)
			return 0, err
		}
		if err := hresult(call(opts, slotPutDestinationHeight, uintptr(destH)), "put_DestinationHeight"); err != nil {
			release(opts)
			return 0, err
		}
	}

	return opts, nil
}

// pdfSize mirrors Windows.Foundation.Size: two 32-bit floats, in the
// engine's units (engineScale.upi), not PDF points.
type pdfSize struct {
	Width  float32
	Height float32
}
