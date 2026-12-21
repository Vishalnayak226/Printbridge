//go:build windows

package print

import (
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// GDI printing: put a raster image onto a page.
//
// This is the shared bottom half of every pixel format. PDF and HTML both
// reduce to "render to bitmaps, then print the bitmaps", so they render
// through whatever the OS provides and then land here. Keeping the device
// handling in one place means the page setup, scaling and cleanup are written
// and tested once.
var (
	gdi32 = syscall.NewLazyDLL("gdi32.dll")

	procCreateDCW         = gdi32.NewProc("CreateDCW")
	procDeleteDC          = gdi32.NewProc("DeleteDC")
	procStartDocW         = gdi32.NewProc("StartDocW")
	procEndDoc            = gdi32.NewProc("EndDoc")
	procStartPage         = gdi32.NewProc("StartPage")
	procEndPage           = gdi32.NewProc("EndPage")
	procStretchDIBits     = gdi32.NewProc("StretchDIBits")
	procGetDeviceCaps     = gdi32.NewProc("GetDeviceCaps")
	procSetStretchBltMode = gdi32.NewProc("SetStretchBltMode")
	procAbortDoc          = gdi32.NewProc("AbortDoc")

	procSetJobW = winspool.NewProc("SetJobW")
)

// GetDeviceCaps indices we use.
const (
	capHorzRes         = 8   // printable width in pixels
	capVertRes         = 10  // printable height in pixels
	capLogPixelsX      = 88  // horizontal DPI
	capLogPixelsY      = 90  // vertical DPI
	capPhysicalWidth   = 110 // full page width incl. unprintable margin
	capPhysicalHeight  = 111
	capPhysicalOffsetX = 112 // left unprintable margin
	capPhysicalOffsetY = 113
)

const (
	srcCopy             = 0x00CC0020
	diRGBColors         = 0
	biRGB               = 0
	stretchColorOnColor = 3 // plain stretch: the fallback when a driver refuses halftone
	stretchHalftone     = 4 // best quality downscale; matters for barcodes
)

// A label driver that refuses a page now and then takes the same pixels a
// moment later. ERP 452.1: on a store PC the DeTong DP27 driver refused about
// one label page in five, on a different page each time, and one refused page
// lost the whole job, so the operator pressed Retry until a run went through.
// A refused page is now drawn again on the same page (pageTries), and a job
// that still loses a page is started again from the top (jobTries).
//
// ERP 588.1: a Windows queue starts printing a job while it is still being
// drawn, so on minn's 3-across tags the pages before a refused one were
// already out when 0.3.4 aborted the job, the refused page stopped mid-tag,
// and the restart printed those labels again from there, off the die-cut.
// Every job is now held in the queue (holdJob) until its last page is in: an
// aborted try is dropped whole and nothing of it reaches the paper. Only a
// held job is started again; a queue that cannot hold one (it prints
// directly) fails with what to change instead of printing labels twice.
//
// ERP 623.1: on minn's DP27 a page refused once stays refused for that whole
// job, whatever is drawn, and a fresh job is as likely to go through as the
// first. Three fresh runs of every page still lost 23 of 55 runs on
// 2026-12-18. So on a label printer a refused run goes page by page instead
// (printPageJobs): each page is its own held job, drawn once and sent afresh
// up to pageJobTries times, and none is let go until all are in. The DP27
// driver sends the same bytes either way. The ERP page (print-agent.js) stops
// waiting after 30 s and the operator prints again, so a run that is not in
// by runLimit gives up with nothing printed.
const (
	pageTries    = 4
	jobTries     = 3
	pageJobTries = 12
	stripRows    = 64 // rows per strip on the last page try
	retryPause   = 150 * time.Millisecond
	jobPauseFor  = 500 * time.Millisecond
	runLimit     = 24 * time.Second
)

// errPageRefused marks a page the driver would not take on any try; only that
// failure starts the job again.
var errPageRefused = errors.New("the printer driver did not take the page")

// errNotHeld is a page job the queue would not hold: it is aborted before
// anything is drawn, since it would print ahead of the pages before it.
var errNotHeld = errors.New("the Windows queue did not hold the page")

// SetJob controls and the queue attribute that bypasses the spooler.
const (
	jobControlPause   = 1
	jobControlResume  = 2
	jobControlDelete  = 5
	printerAttrDirect = 0x00000002 // PRINTER_ATTRIBUTE_DIRECT
)

// heldJob is a spooler job paused from its StartDoc to its EndDoc, so the
// queue sends none of it to the printer until every page is in (588.1). An
// abort (printerDC.close) deletes it while it is still held. One with no
// queue handle (h 0) is a tests' stand-in that holds nothing.
type heldJob struct {
	h  uintptr
	id uint32
}

// holdJob pauses the job StartDoc just made. It returns nil when Windows will
// not hold it: a queue that prints directly has no spooled job to hold, and a
// job may not be paused by its owner on a locked-down computer. A job written
// to a file (docOutput, tests only) is not held either: its EndDoc waits for
// the file, which a held job never writes. A variable so tests can stand in a
// queue that holds, or one that will not.
var holdJob = func(printer string, id uint32) *heldJob {
	if id == 0 || docOutput != "" {
		return nil
	}
	if _, attrs, _, ok := printerState(printer); !ok || attrs&printerAttrDirect != 0 {
		return nil
	}
	name, err := syscall.UTF16PtrFromString(printer)
	if err != nil {
		return nil
	}
	var h uintptr
	if r, _, _ := procOpenPrinterW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
		return nil
	}
	if r, _, _ := procSetJobW.Call(h, uintptr(id), 0, 0, jobControlPause); r == 0 {
		procClosePrinter.Call(h)
		return nil
	}
	return &heldJob{h: h, id: id}
}

// release lets the queue print the finished job. A refused resume is tried
// once more: a job left held would sit in the queue unprinted.
func (j *heldJob) release() error {
	if j == nil || j.h == 0 {
		return nil
	}
	for try := 1; try <= 2; try++ {
		if r, _, callErr := procSetJobW.Call(j.h, uintptr(j.id), 0, 0, jobControlResume); r != 0 {
			return nil
		} else if try == 2 {
			return fmt.Errorf("print: the job is held in the Windows queue (resume it there): %v", callErr)
		}
		time.Sleep(retryPause)
	}
	return nil
}

// drop deletes a finished job that is still held, so it never prints.
func (j *heldJob) drop() {
	if j != nil && j.h != 0 {
		procSetJobW.Call(j.h, uintptr(j.id), 0, 0, jobControlDelete)
	}
}

// close lets go of the queue handle; a job not released stays as it is, and
// the abort that follows a failed try deletes it.
func (j *heldJob) close() {
	if j != nil && j.h != 0 {
		procClosePrinter.Call(j.h)
	}
}

// errDirectQueue explains a refused page on a queue that could not hold the
// job: the pages before it may already be on the labels, so the job is not
// printed again over them.
func errDirectQueue(err error) error {
	return fmt.Errorf("%w · its Windows queue prints as the job is drawn, so the labels before it may be out: in its Printer properties › Advanced, choose \"Spool print documents\" and \"Start printing after last page is spooled\"", err)
}

// stretchDIBits puts rows of a 32-bit top-down DIB on the page and reports
// whether the driver took them. A variable so tests can stand in a driver that
// refuses.
var stretchDIBits = func(hdc uintptr, dx, dy, dw, dh, w, h int, bits []byte, bi *bitmapInfoHeader) bool {
	r, _, _ := procStretchDIBits.Call(
		hdc,
		uintptr(dx), uintptr(dy), uintptr(dw), uintptr(dh), // destination
		0, 0, uintptr(w), uintptr(h), // source
		uintptr(unsafe.Pointer(&bits[0])),
		uintptr(unsafe.Pointer(bi)),
		diRGBColors,
		srcCopy,
	)
	// 0 is "failed or no rows copied"; GDI_ERROR (-1) is a refused format.
	// StretchDIBits is not documented to set an error code, so none is
	// reported. On minn's DP27 it was always "The segment is already
	// unlocked" (158), set during the call: Go clears the code before it.
	return int32(r) > 0
}

// docOutput, when set, sends jobs to this file instead of the printer. Only
// tests set it, to drive a real driver without paper.
var docOutput string

// docInfoGDI mirrors Win32 DOCINFOW. Distinct from docInfo1 (DOC_INFO_1W) in
// winspool_windows.go: different API, different struct, and conflating them
// corrupts the stack.
type docInfoGDI struct {
	cbSize       int32
	lpszDocName  *uint16
	lpszOutput   *uint16
	lpszDatatype *uint16
	fwType       uint32
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

// printerDC wraps a device context for one print job.
type printerDC struct {
	hdc      uintptr
	started  bool
	pageOpen bool
	jobID    uint32 // the spooler's job, from StartDoc
	drawOnce bool   // a refused page is not drawn again (printPageJobs)
}

// openPrinterDC creates a device context for a named printer, on its default
// paper.
func openPrinterDC(printer string) (*printerDC, error) {
	return openPrinterDCOn(printer, nil)
}

// openPrinterDCOn creates a device context with the given DEVMODE (from
// paperDevMode), or on the printer's default settings when devmode is nil.
func openPrinterDCOn(printer string, devmode []byte) (*printerDC, error) {
	driver, err := syscall.UTF16PtrFromString("WINSPOOL")
	if err != nil {
		return nil, err
	}
	device, err := syscall.UTF16PtrFromString(printer)
	if err != nil {
		return nil, fmt.Errorf("print: bad printer name: %w", err)
	}

	var dm unsafe.Pointer
	if len(devmode) > 0 {
		dm = unsafe.Pointer(&devmode[0])
	}
	hdc, _, callErr := procCreateDCW.Call(
		uintptr(unsafe.Pointer(driver)),
		uintptr(unsafe.Pointer(device)),
		0, uintptr(dm),
	)
	runtime.KeepAlive(devmode)
	if hdc == 0 {
		return nil, fmt.Errorf("%w: %q (CreateDC: %v)", ErrPrinterNotFound, printer, callErr)
	}
	return &printerDC{hdc: hdc}, nil
}

// DEVMODEW offsets and flags for setting a job's paper. The offsets are fixed
// by the struct's layout: 32 WCHARs of device name, four WORDs, dmFields,
// then dmOrientation, dmPaperSize, dmPaperLength and dmPaperWidth.
const (
	dmFieldsOffset      = 72
	dmPaperSizeOffset   = 78
	dmPaperLengthOffset = 80
	dmPaperWidthOffset  = 82

	dmPaperSizeFlag   = 0x00000002
	dmPaperLengthFlag = 0x00000004
	dmPaperWidthFlag  = 0x00000008
	dmFormNameFlag    = 0x00010000
	dmPaperUser       = 256 // DMPAPER_USER: the size is in dmPaperWidth/Length

	dmOutBuffer = 2 // DM_OUT_BUFFER
	dmInBuffer  = 8 // DM_IN_BUFFER
)

// paperDevMode returns the printer's default settings with the paper set to
// p, merged and checked by its driver. It returns nil when the driver will
// not say, and the job then prints on the default paper, scaled as before:
// a driver quirk should cost sharpness, not the label.
func paperDevMode(printer string, p paperSize) []byte {
	name, err := syscall.UTF16PtrFromString(printer)
	if err != nil {
		return nil
	}
	var h uintptr
	if r, _, _ := procOpenPrinterW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
		return nil
	}
	defer procClosePrinter.Call(h)

	n, _, _ := procDocumentPropertiesW.Call(0, h, uintptr(unsafe.Pointer(name)), 0, 0, 0)
	size := int(int32(n))
	if size < dmPaperWidthOffset+2 {
		return nil
	}
	in := make([]byte, size)
	r, _, _ := procDocumentPropertiesW.Call(0, h, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&in[0])), 0, dmOutBuffer)
	if int32(r) < 0 {
		return nil
	}

	fields := binary.LittleEndian.Uint32(in[dmFieldsOffset:])
	fields = fields&^dmFormNameFlag | dmPaperSizeFlag | dmPaperLengthFlag | dmPaperWidthFlag
	binary.LittleEndian.PutUint32(in[dmFieldsOffset:], fields)
	binary.LittleEndian.PutUint16(in[dmPaperSizeOffset:], dmPaperUser)
	binary.LittleEndian.PutUint16(in[dmPaperLengthOffset:], uint16(p.h))
	binary.LittleEndian.PutUint16(in[dmPaperWidthOffset:], uint16(p.w))

	out := make([]byte, size)
	r, _, _ = procDocumentPropertiesW.Call(0, h, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&in[0])), dmInBuffer|dmOutBuffer)
	if int32(r) < 0 {
		return nil
	}
	return out
}

func (p *printerDC) caps(index int) int {
	v, _, _ := procGetDeviceCaps.Call(p.hdc, uintptr(index))
	return int(int32(v))
}

func (p *printerDC) startDoc(jobName string) error {
	name, _ := syscall.UTF16PtrFromString(jobName)
	di := docInfoGDI{
		cbSize:      int32(unsafe.Sizeof(docInfoGDI{})),
		lpszDocName: name,
	}
	if docOutput != "" {
		di.lpszOutput, _ = syscall.UTF16PtrFromString(docOutput)
	}
	r, _, callErr := procStartDocW.Call(p.hdc, uintptr(unsafe.Pointer(&di)))
	if int32(r) <= 0 {
		return fmt.Errorf("print: StartDoc failed: %v", callErr)
	}
	p.started = true
	p.jobID = uint32(r)
	return nil
}

func (p *printerDC) startPage() error {
	r, _, callErr := procStartPage.Call(p.hdc)
	if int32(r) <= 0 {
		return fmt.Errorf("print: StartPage failed: %v", callErr)
	}
	p.pageOpen = true
	return nil
}

func (p *printerDC) endPage() error {
	r, _, callErr := procEndPage.Call(p.hdc)
	p.pageOpen = false
	if int32(r) <= 0 {
		return fmt.Errorf("print: EndPage failed: %v", callErr)
	}
	return nil
}

func (p *printerDC) endDoc() error {
	r, _, callErr := procEndDoc.Call(p.hdc)
	p.started = false
	if int32(r) <= 0 {
		return fmt.Errorf("print: EndDoc failed: %v", callErr)
	}
	return nil
}

// close releases the DC, aborting any half-finished job.
//
// Abort rather than silently completing: a job that failed partway should not
// emerge as a partial label, which on a thermal roll is indistinguishable
// from a hardware fault and wastes stock.
func (p *printerDC) close() {
	if p.hdc == 0 {
		return
	}
	if p.pageOpen || p.started {
		procAbortDoc.Call(p.hdc)
	}
	procDeleteDC.Call(p.hdc)
	p.hdc = 0
}

// drawImage places img on the current page, scaled to fit.
//
// Scaling preserves aspect ratio. A stretched barcode is an unscannable
// barcode, so distorting to fill the page is never the right default.
func (p *printerDC) drawImage(img image.Image, scaleToFit bool) error {
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w <= 0 || h <= 0 {
		return fmt.Errorf("print: image has no pixels")
	}

	// Convert to a 32-bit BGRA top-down DIB, which is what StretchDIBits
	// consumes directly. Going through RGBA first handles every source
	// format (paletted PNG, grayscale, CMYK JPEG) without special cases.
	rgba, ok := img.(*image.RGBA)
	if !ok || rgba.Bounds() != bounds {
		conv := image.NewRGBA(bounds)
		draw.Draw(conv, bounds, img, bounds.Min, draw.Src)
		rgba = conv
	}

	// RGBA -> BGRA. A full page at 600dpi is tens of millions of pixels, so
	// this is the hot path of the whole pixel pipeline: slicing four bytes at
	// a time lets the compiler drop the per-component bounds checks that an
	// x*4+n form pays on every single write.
	pixels := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		srcRow := rgba.Pix[y*rgba.Stride : y*rgba.Stride+w*4]
		dstRow := pixels[y*w*4 : (y+1)*w*4]
		for x := 0; x+4 <= len(srcRow); x += 4 {
			s := srcRow[x : x+4 : x+4]
			d := dstRow[x : x+4 : x+4]
			d[0], d[1], d[2], d[3] = s[2], s[1], s[0], s[3]
		}
	}

	bi := bitmapInfoHeader{
		Size:  uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width: int32(w),
		// Negative height means a top-down DIB, matching Go's image layout.
		// With a positive height GDI reads the rows bottom-up and the page
		// comes out mirrored vertically.
		Height:      int32(-h),
		Planes:      1,
		BitCount:    32,
		Compression: biRGB,
		SizeImage:   uint32(w * h * 4),
	}

	destW := p.caps(capHorzRes)
	destH := p.caps(capVertRes)
	if destW <= 0 || destH <= 0 {
		return fmt.Errorf("print: printer reported no printable area")
	}

	dx, dy, dw, dh := 0, 0, destW, destH
	if scaleToFit {
		// Fit inside the printable area, centred. A page that already fills
		// it is copied pixel for pixel (fitScale).
		scale := fitScale(w, h, destW, destH)
		dw = int(float64(w) * scale)
		dh = int(float64(h) * scale)
		dx = (destW - dw) / 2
		dy = (destH - dh) / 2
	}

	// Halftone gives the best downscale quality. It matters here: a barcode
	// downscaled with the default mode loses bar edges and stops scanning.
	// A refused page is tried again (see pageTries): twice as it was, then
	// with the plain stretch mode, then in strips of rows, which some drivers
	// take when they will not take the page whole.
	for try := 1; try <= pageTries; try++ {
		if try > 1 {
			time.Sleep(retryPause)
		}
		mode := stretchHalftone
		if try >= 3 {
			mode = stretchColorOnColor
		}
		procSetStretchBltMode.Call(p.hdc, uintptr(mode))
		if try < pageTries {
			if stretchDIBits(p.hdc, dx, dy, dw, dh, w, h, pixels, &bi) {
				return nil
			}
			if p.drawOnce {
				return fmt.Errorf("print: %w", errPageRefused)
			}
			continue
		}
		if drawStrips(p.hdc, dx, dy, dw, dh, w, h, pixels) {
			return nil
		}
	}
	return fmt.Errorf("print: %w (%d tries)", errPageRefused, pageTries)
}

// drawStrips puts the page on in strips of stripRows rows, each its own
// top-down DIB, so no driver has to read part of a bitmap. Strip edges are
// rounded from the same scale, so strips meet without a gap or an overlap.
func drawStrips(hdc uintptr, dx, dy, dw, dh, w, h int, pixels []byte) bool {
	for y0 := 0; y0 < h; y0 += stripRows {
		y1 := y0 + stripRows
		if y1 > h {
			y1 = h
		}
		top := dy + y0*dh/h
		bottom := dy + y1*dh/h
		if bottom <= top {
			continue // a strip scaled below one row adds nothing
		}
		bi := bitmapInfoHeader{
			Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			Width:       int32(w),
			Height:      int32(-(y1 - y0)),
			Planes:      1,
			BitCount:    32,
			Compression: biRGB,
			SizeImage:   uint32(w * (y1 - y0) * 4),
		}
		if !stretchDIBits(hdc, dx, top, dw, bottom-top, w, y1-y0, pixels[y0*w*4:y1*w*4], &bi) {
			return false
		}
	}
	return true
}

// printImages sends a sequence of rendered pages to a printer as one job, on
// its default paper.
func printImages(printer, jobName string, pages []image.Image, opts Options) error {
	return printImagesOn(printer, jobName, pages, opts, nil)
}

// printImagesOn is printImages with the job's settings from paperDevMode
// (nil for the printer's defaults).
func printImagesOn(printer, jobName string, pages []image.Image, opts Options, devmode []byte) error {
	if len(pages) == 0 {
		return fmt.Errorf("print: nothing to print")
	}
	if jobName == "" {
		jobName = "PrintBridge"
	}

	// One OS thread from CreateDC to DeleteDC: a printer driver may keep
	// per-thread state for its device context, and Go otherwise moves a
	// goroutine between threads at any call.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	giveUp := time.Now().Add(runLimit)
	var err error
	for try := 1; try <= jobTries; try++ {
		if try > 1 {
			time.Sleep(jobPauseFor)
		}
		held := false
		if held, err = printJob(printer, jobName, pages, devmode); !errors.Is(err, errPageRefused) {
			return err
		}
		if !held {
			return errDirectQueue(err)
		}
		if isLabelPrinter(printer) {
			return printPageJobs(printer, jobName, pages, devmode, giveUp)
		}
	}
	return err
}

// isLabelPrinter reports whether a refused run may go page by page: on a desk
// printer that would part the two sides of a sheet. A variable for tests.
var isLabelPrinter = func(printer string) bool {
	dpi, printableW, _ := printerGeometry(printer)
	return isNarrowPrinter(printableW, dpi)
}

// printPageJobs prints each page as a job of its own, for a driver that
// refuses a page now and then (623.1). Every job stays held until the last
// page is in, then they are let go in page order. A page lost on every try,
// or a run not in by giveUp, deletes them all: the run prints whole or not at
// all.
func printPageJobs(printer, jobName string, pages []image.Image, devmode []byte, giveUp time.Time) error {
	jobs := make([]*heldJob, 0, len(pages))
	defer func() {
		for _, j := range jobs {
			j.close()
		}
	}()
	dropFrom := func(i int) {
		for _, j := range jobs[i:] {
			j.drop()
		}
	}

	for n := 1; n <= len(pages); n++ {
		for try := 1; ; try++ {
			if time.Now().After(giveUp) {
				dropFrom(0)
				return fmt.Errorf("print: page %d of %d: the printer driver is too slow taking the pages; nothing printed, print fewer labels at a time", n, len(pages))
			}
			job, err := spoolJob(printer, fmt.Sprintf("%s (%d/%d)", jobName, n, len(pages)), pages, devmode, n)
			if err == nil {
				jobs = append(jobs, job)
				break
			}
			again := errors.Is(err, errPageRefused) || errors.Is(err, errNotHeld)
			if !again || try == pageJobTries {
				dropFrom(0)
				_, attrs, _, _ := printerState(printer)
				return fmt.Errorf("%w · sent %d times on its own, nothing printed · queue settings %#x", err, try, attrs)
			}
			time.Sleep(min(time.Duration(try)*retryPause, jobPauseFor))
		}
	}

	for i, j := range jobs {
		if err := j.release(); err != nil {
			dropFrom(i)
			if i == 0 {
				return err
			}
			return fmt.Errorf("pages 1 to %d printed, the rest did not: %w", i, err)
		}
	}
	return nil
}

// printJob is one try at the whole job, held in the queue until its last page
// is in (holdJob). A failure aborts it (close), so a held try that lost a
// page leaves nothing in the spooler and nothing on the paper. held reports
// whether the queue held it.
func printJob(printer, jobName string, pages []image.Image, devmode []byte) (held bool, err error) {
	job, err := spoolJob(printer, jobName, pages, devmode, 0)
	if err != nil {
		return job != nil, err
	}
	defer job.close()
	return job != nil, job.release()
}

// spoolJob puts one job in the queue and leaves it held there: every page, or
// just page only when that is not 0. A page on its own must be held. job is
// nil when the queue did not hold it; after an error it is already closed and
// says only that the try was held.
func spoolJob(printer, jobName string, pages []image.Image, devmode []byte, only int) (job *heldJob, err error) {
	dc, err := openPrinterDCOn(printer, devmode)
	if err != nil {
		return nil, err
	}
	defer dc.close()
	dc.drawOnce = only != 0

	if err := dc.startDoc(jobName); err != nil {
		return nil, err
	}
	job = holdJob(printer, dc.jobID)
	defer func() {
		if err != nil {
			job.close()
		}
	}()
	if only != 0 && job == nil {
		return nil, fmt.Errorf("print: page %d: %w", only, errNotHeld)
	}

	for i, page := range pages {
		if only != 0 && i+1 != only {
			continue
		}
		if err := dc.startPage(); err != nil {
			return job, fmt.Errorf("print: page %d: %w", i+1, err)
		}
		if err := dc.drawImage(page, true); err != nil {
			return job, fmt.Errorf("print: page %d: %w", i+1, err)
		}
		if err := dc.endPage(); err != nil {
			return job, fmt.Errorf("print: page %d: %w", i+1, err)
		}
	}

	if err := dc.endDoc(); err != nil {
		job.drop() // past EndDoc there is no abort, and it would stay held
		return job, err
	}
	return job, nil
}

// PrinterDPI reports a printer's reported resolution, used to decide how
// finely a PDF page should be rasterised.
func PrinterDPI(printer string) (x, y int, err error) {
	dc, err := openPrinterDC(printer)
	if err != nil {
		return 0, 0, err
	}
	defer dc.close()
	return dc.caps(capLogPixelsX), dc.caps(capLogPixelsY), nil
}

// printerGeometry reports a printer's resolution and printable area in one
// device-context open, so a print job does not pay for three.
//
// Falls back to 203dpi (the common thermal-label resolution) with no clamp if
// the printer cannot be queried, which keeps printing working on a device
// with an unhelpful driver rather than failing outright.
func printerGeometry(printer string) (dpi, printableW, printableH int) {
	dc, err := openPrinterDC(printer)
	if err != nil {
		return 203, 0, 0
	}
	defer dc.close()

	dpi = dc.caps(capLogPixelsX)
	if dpi <= 0 {
		dpi = 203
	}
	return dpi, dc.caps(capHorzRes), dc.caps(capVertRes)
}
