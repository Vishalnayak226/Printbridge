//go:build windows

package print

// Pixel printing: images, PDF and HTML rendered to a page.
//
// The sizing decision that defines this agent: nothing here bundles a
// rasteriser. Images decode with the Go stdlib; PDF and HTML render through
// facilities Windows already ships. That is why the binary is ~7MB rather
// than the ~226MB a bundled PDF + browser engine costs.

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"strings"

	// Registering the stdlib decoders is all "image support" costs us.
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
)

// PrintImage decodes a raster image and prints it through GDI.
func (w *WinBackend) PrintImage(printer, jobName string, data []byte, opts Options) error {
	if len(data) == 0 {
		return errors.New("print: image data was empty")
	}

	img, format, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		// Name what arrived; "unknown format" alone sends people hunting in
		// the wrong place when the real cause is a base64/flavor mismatch
		// that delivered something which is not an image at all.
		return fmt.Errorf("print: could not decode image (%d bytes, first bytes %q): %w",
			len(data), preview(data), err)
	}
	_ = format

	return printImages(printer, jobName, []image.Image{img}, opts)
}

// PrintPDF renders a PDF through the Windows PDF engine and prints the pages.
func (w *WinBackend) PrintPDF(printer, jobName string, pdf []byte, opts Options) error {
	if len(pdf) == 0 {
		return errors.New("print: PDF data was empty")
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF")) {
		return fmt.Errorf("print: data does not look like a PDF (first bytes %q) - "+
			"check the item's flavor is base64 if it was encoded", preview(pdf))
	}

	// Rasterise at the printer's own resolution, but never beyond what it can
	// actually place. Too low and a barcode goes soft and stops scanning; too
	// high and a 10-page job takes two minutes rendering pixels GDI will only
	// throw away again.
	dpi, printableW, printableH := printerGeometry(printer)
	deviceDPI := dpi

	// Cap the rasterisation resolution. Laser drivers commonly report 600dpi,
	// and honouring that literally means ~78 megapixels per A4 page - over a
	// gigabyte of bitmap for a ten-page document, and about two minutes of
	// work, for detail no one can see. 300dpi is past the resolution of text
	// and well past what any barcode scanner resolves, and it quarters the
	// pixel count. Thermal printers report 203dpi and are unaffected.
	const maxRenderDPI = 300
	if dpi > maxRenderDPI {
		dpi = maxRenderDPI
	}

	// A label or receipt printer prints a page on paper of the page's own
	// size (paper.go), so the page is rendered whole rather than clamped to
	// the default paper. Its pages are small; the clamp is for desk lasers.
	narrow := isNarrowPrinter(printableW, deviceDPI)
	maxW, maxH := printableW, printableH
	if narrow {
		maxW, maxH = 0, 0
	}

	pages, err := renderPDF(pdf, dpi, maxW, maxH)
	if err != nil {
		return err
	}
	if len(pages) == 0 {
		return errors.New("print: the PDF contained no pages")
	}

	// The first page sets the job's paper; a PDF of mixed sizes fits the
	// rest onto it as before.
	var devmode []byte
	if narrow {
		b := pages[0].Bounds()
		if p, ok := pagePaper(b.Dx(), b.Dy(), dpi, printableW, deviceDPI); ok {
			devmode = paperDevMode(printer, p)
		}
	}
	return printImagesOn(printer, jobName, pages, opts, devmode)
}

// PrintHTML renders HTML and prints it.
//
// NOT YET IMPLEMENTED. The plan is WebView2 (standard on Windows 11,
// installable on 10) rendering to PDF, which then takes the PDF path above.
//
// Returning an error rather than quietly doing nothing is deliberate: a print
// agent that accepts a job and prints nothing leaves an operator waiting at
// the bench for a label that is never coming.
func (w *WinBackend) PrintHTML(printer, jobName string, html string, opts Options) error {
	if strings.TrimSpace(html) == "" {
		return errors.New("print: the HTML document was empty")
	}

	pdf, err := htmlToPDF(html)
	if err != nil {
		return err
	}
	return w.PrintPDF(printer, jobName, pdf, opts)
}
