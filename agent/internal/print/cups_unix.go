//go:build darwin || linux

package print

// macOS and Linux print backend, built on the CUPS command-line tools that
// ship with both systems (`lp`, `lpstat`).
//
// This is simpler than the Windows backend, not harder. CUPS understands PDF
// and common image formats natively and converts them for whatever printer
// is attached, so there is no rasteriser to drive: a PDF is handed to `lp`
// as-is. Raw printer languages (ZPL, TSPL, ESC/POS) go through with
// `-o raw`, which tells CUPS not to filter them - the equivalent of the
// Windows "RAW" datatype.
//
// The command-line tools are used rather than libcups so the agent stays a
// pure Go program: libcups would need cgo, and cgo would mean a Mac (with
// Apple's SDK) to build it on.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// CUPSBackend prints through the system's CUPS service.
type CUPSBackend struct {
	lp, lpstat string
}

// NewBackend returns the CUPS backend.
func NewBackend() Backend {
	return &CUPSBackend{
		lp:     findTool("lp"),
		lpstat: findTool("lpstat"),
	}
}

// findTool prefers /usr/bin, where both systems install CUPS, over PATH: an
// agent started by launchd gets a minimal PATH, and a tool "not found" there
// would read as "no printers installed".
func findTool(name string) string {
	if p := "/usr/bin/" + name; fileExists(p) {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// cupsTimeout bounds a single CUPS command. Submitting a job only queues it,
// so this is generous; it exists so a wedged CUPS daemon produces an error
// rather than a print request that never answers.
const cupsTimeout = 60 * time.Second

// run executes a CUPS tool and returns its combined output.
//
// LANG and LC_ALL are forced to C so the output is in English: the parsers
// in cups_parse.go match English phrases, and on a Mac set to any other
// language they would otherwise silently find no printers at all.
func (c *CUPSBackend) run(stdin []byte, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cupsTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = append(os.Environ(), "LANG=C", "LC_ALL=C")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("print: %s did not respond within %s", tool, cupsTimeout)
	}
	return out.String(), err
}

// List returns every CUPS queue.
func (c *CUPSBackend) List() ([]Printer, error) {
	out, err := c.run(nil, c.lpstat, "-p")
	if isNoPrinters(out) {
		return nil, ErrNoPrinters
	}
	if err != nil {
		return nil, fmt.Errorf("print: could not list printers: %v: %s", err, strings.TrimSpace(out))
	}

	printers := parseLpstatPrinters(out)
	if len(printers) == 0 {
		return nil, ErrNoPrinters
	}
	if def, err := c.Default(); err == nil {
		for i := range printers {
			printers[i].Default = printers[i].Name == def
		}
	}
	return printers, nil
}

// Default returns the system default queue.
func (c *CUPSBackend) Default() (string, error) {
	out, _ := c.run(nil, c.lpstat, "-d")
	if name, ok := parseLpstatDefault(out); ok {
		return name, nil
	}
	return "", errors.New("print: no default printer is set")
}

// submit sends one job to a queue via `lp`, reading the document from stdin
// so nothing is written to disk.
func (c *CUPSBackend) submit(printer, jobName string, data []byte, options ...string) error {
	if len(data) == 0 {
		return errors.New("print: nothing to print")
	}
	if !safeQueueName(printer) {
		return fmt.Errorf("%w: %q is not a valid printer name", ErrPrinterNotFound, printer)
	}

	args := []string{"-d", printer, "-t", cleanJobName(jobName)}
	for _, o := range options {
		args = append(args, "-o", o)
	}
	// No file argument: lp reads the job from stdin.

	out, err := c.run(data, c.lp, args...)
	if err != nil {
		if isUnknownPrinter(out) {
			// The usual cause is the ERP's printer set up with a name copied
			// from Windows. On a Mac the queue name is what "Detect Printers"
			// shows - often with underscores instead of spaces.
			return fmt.Errorf("%w: %q (on this Mac, use the exact name shown by Detect Printers)",
				ErrPrinterNotFound, printer)
		}
		return fmt.Errorf("print: the print system refused the job: %s", strings.TrimSpace(out))
	}
	if parseLpRequestID(out) == "" {
		// lp exited 0 but did not confirm a queued job - report it rather
		// than claim success for a label that may never print.
		return fmt.Errorf("print: the print system did not confirm the job: %s", strings.TrimSpace(out))
	}
	return nil
}

// PrintRaw sends bytes to the queue unfiltered - ZPL, TSPL, ESC/POS.
func (c *CUPSBackend) PrintRaw(printer, jobName string, data []byte) error {
	return c.submit(printer, jobName, data, "raw")
}

// PrintPDF hands a PDF to CUPS, which converts it for the printer itself.
func (c *CUPSBackend) PrintPDF(printer, jobName string, pdf []byte, opts Options) error {
	if !bytes.HasPrefix(pdf, []byte("%PDF")) {
		return fmt.Errorf("print: data does not look like a PDF (first bytes %q) - "+
			"check the item's flavor is base64 if it was encoded", preview(pdf))
	}
	return c.submit(printer, jobName, pdf, pageOptions(opts)...)
}

// PrintImage hands a PNG/JPEG/GIF to CUPS, which also handles images natively.
func (c *CUPSBackend) PrintImage(printer, jobName string, img []byte, opts Options) error {
	return c.submit(printer, jobName, img, pageOptions(opts)...)
}

// PrintHTML renders the HTML to PDF with a headless browser, then prints it.
func (c *CUPSBackend) PrintHTML(printer, jobName string, html string, opts Options) error {
	if strings.TrimSpace(html) == "" {
		return errors.New("print: the HTML document was empty")
	}
	pdf, err := htmlToPDF(html)
	if err != nil {
		return err
	}
	return c.PrintPDF(printer, jobName, pdf, opts)
}

// pageOptions maps the print options the ERP sends onto CUPS job options.
func pageOptions(o Options) []string {
	var opts []string
	if o.ScaleContent {
		// Fit the page to the paper rather than cropping it - the same
		// behaviour the Windows backend gives by scaling to the printable area.
		opts = append(opts, "fit-to-page")
	}
	switch strings.ToLower(o.Orientation) {
	case "landscape":
		opts = append(opts, "landscape")
	}
	return opts
}
