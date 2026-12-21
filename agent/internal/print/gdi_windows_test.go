//go:build windows

package print

import (
	"errors"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// ERP 452.1: a driver that refuses a page now and then must not lose the job.
// These print through a real driver into a file (Microsoft Print to PDF, or
// PB_TEST_PRINTER, e.g. a DP27 label driver), with stretchDIBits standing in
// for a driver that refuses.

type stretchCall struct{ dy, dh, srcH int }

// refusingDriver wraps the real StretchDIBits. refuse decides, per call
// (numbered from 1), whether the "driver" refuses it.
func refusingDriver(t *testing.T, refuse func(n int, c stretchCall, pageH int) bool) *[]stretchCall {
	t.Helper()
	printer := os.Getenv("PB_TEST_PRINTER")
	if printer == "" {
		printer = "Microsoft Print to PDF"
	}
	dc, err := openPrinterDC(printer)
	if err != nil {
		t.Skipf("no %q on this computer: %v", printer, err)
	}
	dc.close()
	testPrinter = printer

	real := stretchDIBits
	docOutput = filepath.Join(t.TempDir(), "out.prn")
	calls := &[]stretchCall{}
	stretchDIBits = func(hdc uintptr, dx, dy, dw, dh, w, h int, bits []byte, bi *bitmapInfoHeader) bool {
		c := stretchCall{dy: dy, dh: dh, srcH: h}
		*calls = append(*calls, c)
		if refuse(len(*calls), c, testPageH) {
			return false
		}
		return real(hdc, dx, dy, dw, dh, w, h, bits, bi)
	}
	// A job written to a file cannot be held (holdJob), so these stand in a
	// queue that holds: a held try that lost a page is started again.
	realHold, realLabel := holdJob, isLabelPrinter
	holdJob = func(string, uint32) *heldJob { return &heldJob{} }
	isLabelPrinter = func(string) bool { return false } // whole-run tests; the page-by-page ones say true
	t.Cleanup(func() { stretchDIBits = real; docOutput = ""; holdJob = realHold; isLabelPrinter = realLabel })
	return calls
}

var testPrinter string

const testPageH = 200 // taller than stripRows, so the strip try has several strips

func labelPages(n int) []image.Image {
	pages := make([]image.Image, n)
	for i := range pages {
		img := image.NewRGBA(image.Rect(0, 0, 400, testPageH))
		for y := 0; y < testPageH; y++ {
			for x := 0; x < 400; x++ {
				c := color.RGBA{255, 255, 255, 255}
				if (x/4+i)%3 == 0 {
					c = color.RGBA{0, 0, 0, 255}
				}
				img.SetRGBA(x, y, c)
			}
		}
		pages[i] = img
	}
	return pages
}

// printed waits for the output file: a held job (588.1) is written by the
// spooler after its release, a moment after the call returns.
func printed(t *testing.T) {
	t.Helper()
	var err error
	for i := 0; i < 50; i++ {
		var st os.FileInfo
		if st, err = os.Stat(docOutput); err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("nothing reached the output file: %v", err)
}

// The DP27 case: the first try at every page is refused, the second taken.
func TestRefusedPageIsDrawnAgain(t *testing.T) {
	calls := refusingDriver(t, func(n int, _ stretchCall, _ int) bool { return n%2 == 1 })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(5), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	if len(*calls) != 10 {
		t.Errorf("calls = %d, want 10 (two per page)", len(*calls))
	}
	printed(t)
}

// A driver that takes strips but not the whole page gets the page in strips
// that meet with no gap and no overlap.
func TestStripsWhenTheWholePageIsRefused(t *testing.T) {
	calls := refusingDriver(t, func(_ int, c stretchCall, pageH int) bool { return c.srcH == pageH })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(1), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	whole := (*calls)[0]
	strips := (*calls)[pageTries-1:]
	if len(strips) != (testPageH+stripRows-1)/stripRows {
		t.Fatalf("strips = %d, want %d", len(strips), (testPageH+stripRows-1)/stripRows)
	}
	next, rows := whole.dy, 0
	for i, s := range strips {
		if s.dy != next {
			t.Errorf("strip %d starts at %d, want %d (gap or overlap)", i, s.dy, next)
		}
		next = s.dy + s.dh
		rows += s.srcH
	}
	if next != whole.dy+whole.dh || rows != testPageH {
		t.Errorf("strips end at %d with %d source rows, want %d and %d", next, rows, whole.dy+whole.dh, testPageH)
	}
	printed(t)
}

// A page lost on every try starts the job again; the second run prints.
func TestJobStartsAgainAfterALostPage(t *testing.T) {
	// First job: three whole tries and the first strip of page 1 refused.
	calls := refusingDriver(t, func(n int, _ stretchCall, _ int) bool { return n <= pageTries })
	if err := printImagesOn(testPrinter, "pb-test", labelPages(3), Options{}, nil); err != nil {
		t.Fatalf("job failed: %v", err)
	}
	if len(*calls) != pageTries+3 {
		t.Errorf("calls = %d, want %d (a lost first run, then one per page)", len(*calls), pageTries+3)
	}
	printed(t)
}

// A driver that never takes a page fails with a plain reason, after every try.
func TestDriverThatNeverTakesAPage(t *testing.T) {
	calls := refusingDriver(t, func(int, stretchCall, int) bool { return true })
	err := printImagesOn(testPrinter, "pb-test", labelPages(2), Options{}, nil)
	if !errors.Is(err, errPageRefused) {
		t.Fatalf("err = %v, want errPageRefused", err)
	}
	if want := jobTries * pageTries; len(*calls) != want {
		t.Errorf("calls = %d, want %d (page 1 only, every try of every run)", len(*calls), want)
	}
	t.Logf("operator sees: %v", err)
}

// A queue that cannot hold the job (it prints directly) is not printed again
// over labels that may already be out (588.1): one run, and the reason says
// what to change.
func TestQueueThatCannotHoldIsNotRestarted(t *testing.T) {
	calls := refusingDriver(t, func(int, stretchCall, int) bool { return true })
	holdJob = func(string, uint32) *heldJob { return nil }
	err := printImagesOn(testPrinter, "pb-test", labelPages(2), Options{}, nil)
	if !errors.Is(err, errPageRefused) || !strings.Contains(err.Error(), "Spool print documents") {
		t.Fatalf("err = %v, want a refused page and the spool setting", err)
	}
	if len(*calls) != pageTries {
		t.Errorf("calls = %d, want %d (one run, not started again)", len(*calls), pageTries)
	}
	t.Logf("operator sees: %v", err)
}

// ERP 623.1: on a label printer a run that lost a page goes page by page, and
// a page refused again costs a fresh job for that page only.
func TestRefusedLabelRunGoesPageByPage(t *testing.T) {
	// The whole run loses page 2: three whole tries (calls 2-4), then the
	// first strip (5). On its own, page 2 loses its first two jobs (7, 8),
	// one draw each, and goes in on the third.
	calls := refusingDriver(t, func(n int, _ stretchCall, _ int) bool { return n >= 2 && n <= 5 || n == 7 || n == 8 })
	isLabelPrinter = func(string) bool { return true }
	if err := printImagesOn(testPrinter, "pb-test", labelPages(3), Options{}, nil); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if want := 1 + pageTries + 1 + 3 + 1; len(*calls) != want {
		t.Errorf("calls = %d, want %d", len(*calls), want)
	}
	printed(t)
}

// A label page the driver never takes ends the run after its own tries, and
// says nothing printed.
func TestLabelPageNeverTaken(t *testing.T) {
	calls := refusingDriver(t, func(int, stretchCall, int) bool { return true })
	isLabelPrinter = func(string) bool { return true }
	err := printImagesOn(testPrinter, "pb-test", labelPages(2), Options{}, nil)
	if !errors.Is(err, errPageRefused) || !strings.Contains(err.Error(), "nothing printed") {
		t.Fatalf("err = %v, want a refused page and nothing printed", err)
	}
	if want := pageTries + pageJobTries; len(*calls) != want {
		t.Errorf("calls = %d, want %d", len(*calls), want)
	}
	t.Logf("operator sees: %v", err)
}

// A run that is not in before the ERP page stops waiting gives up, even when
// no page is refused: printed later, it would come out twice.
func TestSlowPageJobsGiveUp(t *testing.T) {
	calls := refusingDriver(t, func(int, stretchCall, int) bool { return false })
	err := printPageJobs(testPrinter, "pb-test", labelPages(2), nil, time.Now().Add(-time.Second))
	if err == nil || !strings.Contains(err.Error(), "nothing printed") || len(*calls) != 0 {
		t.Fatalf("err = %v after %d draws, want nothing printed and none", err, len(*calls))
	}
}

// On a real queue: while the pages go in one by one every job is held, then
// all are let go in page order; a run that loses a page for good leaves the
// queue empty.
func TestPageJobsAreHeldThenLetGoTogether(t *testing.T) {
	printer := offlinePrinter(t)
	names := []string{"pb-pages (1/3)", "pb-pages (2/3)", "pb-pages (3/3)"}
	real := stretchDIBits
	t.Cleanup(func() {
		stretchDIBits = real
		for _, n := range names {
			deleteJob(t, printer, n)
		}
	})
	var n, page3 int
	never := false
	stretchDIBits = func(hdc uintptr, dx, dy, dw, dh, w, h int, bits []byte, bi *bitmapInfoHeader) bool {
		n++
		if n <= pageTries {
			return false // the whole run loses page 1
		}
		if _, found, _ := jobOf(t, printer, names[2]); found {
			page3++
			for _, before := range names[:2] {
				if st, found, _ := jobOf(t, printer, before); !found || st&jobStatusPaused == 0 {
					t.Errorf("%s: found %v, status %#x while page 3 went in; want it held", before, found, st)
				}
			}
			if never {
				return false
			}
		}
		return real(hdc, dx, dy, dw, dh, w, h, bits, bi)
	}
	if err := printImagesOn(printer, "pb-pages", labelPages(3), Options{}, nil); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if page3 == 0 {
		t.Error("page 3 was never seen going in on its own")
	}
	var last uint32
	for _, name := range names {
		st, found, id := jobOf(t, printer, name)
		if !found || st&jobStatusPaused != 0 || id <= last {
			t.Errorf("%s: found %v, status %#x, job %d after %d; want it let go, in page order", name, found, st, id, last)
		}
		last = id
		deleteJob(t, printer, name)
	}

	n, never = 0, true
	if err := printImagesOn(printer, "pb-pages", labelPages(3), Options{}, nil); !errors.Is(err, errPageRefused) {
		t.Fatalf("err = %v, want a refused page", err)
	}
	time.Sleep(500 * time.Millisecond)
	for _, name := range names {
		if st, found, _ := jobOf(t, printer, name); found {
			t.Errorf("%s is still in the queue (status %#x) after the run failed", name, st)
		}
	}
}

// ERP 588.1, on a real queue: PB_TEST_OFFLINE_PRINTER names a queue whose
// printer is unplugged (on the dev laptop the DP27 driver's "LD0801 Label
// Printer"), so its jobs wait and print nothing; each test deletes its own.
// Every page is drawn while the job is held, EndDoc returns, and the job is
// let go after its last page.
func TestJobIsHeldWhileItIsDrawn(t *testing.T) {
	printer := offlinePrinter(t)
	runtime.LockOSThread() // one thread from CreateDC to DeleteDC, as printImagesOn
	defer runtime.UnlockOSThread()
	real := stretchDIBits
	var states []uint32
	stretchDIBits = func(hdc uintptr, dx, dy, dw, dh, w, h int, bits []byte, bi *bitmapInfoHeader) bool {
		st, _, _ := jobOf(t, printer, "pb-held")
		states = append(states, st)
		return real(hdc, dx, dy, dw, dh, w, h, bits, bi)
	}
	t.Cleanup(func() { stretchDIBits = real; deleteJob(t, printer, "pb-held") })
	held, err := printJob(printer, "pb-held", labelPages(3), nil)
	if err != nil || !held {
		t.Fatalf("held = %v, err = %v; want a held job that went in", held, err)
	}
	for i, st := range states {
		if st&jobStatusPaused == 0 {
			t.Errorf("page %d drawn while the job was not held (status %#x)", i+1, st)
		}
	}
	if st, found, _ := jobOf(t, printer, "pb-held"); !found || st&jobStatusPaused != 0 {
		t.Errorf("after its last page: found %v, status %#x; want it in the queue, let go", found, st)
	}
}

// A held try abandoned after a page went in (as a refused page leaves it) is
// deleted whole, never sent.
func TestAbandonedHeldTryIsDeleted(t *testing.T) {
	printer := offlinePrinter(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Cleanup(func() { deleteJob(t, printer, "pb-abort") })
	dc, err := openPrinterDCOn(printer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dc.startDoc("pb-abort"); err != nil {
		t.Fatal(err)
	}
	job := holdJob(printer, dc.jobID)
	if job == nil {
		dc.close()
		t.Fatal("the queue did not hold the job")
	}
	if dc.startPage() != nil || dc.drawImage(labelPages(1)[0], true) != nil || dc.endPage() != nil || dc.startPage() != nil {
		t.Error("the first page did not go in")
	}
	job.close()
	dc.close() // abort, as printJob does on a refused page
	for i := 0; i < 30; i++ {
		if _, found, _ := jobOf(t, printer, "pb-abort"); !found {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("the abandoned try is still in the queue")
}

func offlinePrinter(t *testing.T) string {
	t.Helper()
	printer := os.Getenv("PB_TEST_OFFLINE_PRINTER")
	if printer == "" {
		t.Skip("PB_TEST_OFFLINE_PRINTER is not set")
	}
	if (&WinBackend{}).Ready(printer) == nil {
		t.Skipf("%q would print now; these tests need its printer unplugged", printer)
	}
	return printer
}

const jobStatusPaused = 0x00000001

var procEnumJobsW = winspool.NewProc("EnumJobsW")

// jobInfo1 mirrors Win32 JOB_INFO_1W.
type jobInfo1 struct {
	JobID        uint32
	PrinterName  *uint16
	MachineName  *uint16
	UserName     *uint16
	Document     *uint16
	Datatype     *uint16
	StatusText   *uint16
	Status       uint32
	Priority     uint32
	Position     uint32
	TotalPages   uint32
	PagesPrinted uint32
	Submitted    [8]uint16
}

// jobOf finds the queue's job with this document name: its status bits and
// id.
func jobOf(t *testing.T, printer, doc string) (status uint32, found bool, id uint32) {
	t.Helper()
	name, _ := syscall.UTF16PtrFromString(printer)
	var h uintptr
	if r, _, _ := procOpenPrinterW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
		t.Fatalf("OpenPrinter %q failed", printer)
	}
	defer procClosePrinter.Call(h)
	var need, n uint32
	procEnumJobsW.Call(h, 0, 255, 1, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if need == 0 {
		return 0, false, 0
	}
	buf := make([]byte, need)
	if r, _, _ := procEnumJobsW.Call(h, 0, 255, 1, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return 0, false, 0
	}
	size := unsafe.Sizeof(jobInfo1{})
	for i := uint32(0); i < n; i++ {
		j := (*jobInfo1)(unsafe.Pointer(&buf[uintptr(i)*size]))
		if utf16PtrToString(j.Document) == doc {
			return j.Status, true, j.JobID
		}
	}
	return 0, false, 0
}

// deleteJob removes a test's job, so it never prints when the printer is
// plugged in again.
func deleteJob(t *testing.T, printer, doc string) {
	t.Helper()
	for {
		_, found, id := jobOf(t, printer, doc)
		if !found {
			return
		}
		name, _ := syscall.UTF16PtrFromString(printer)
		var h uintptr
		procOpenPrinterW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&h)), 0)
		r, _, _ := procSetJobW.Call(h, uintptr(id), 0, 0, jobControlDelete)
		procClosePrinter.Call(h)
		if r == 0 {
			t.Errorf("could not delete test job %q (%d): delete it in the queue", doc, id)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
