// Package print is the printing layer.
//
// The platform-specific work sits behind these interfaces so adding macOS or
// Linux later means writing one new file per backend rather than reworking
// the dispatcher.
package print

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrNoPrinters      = errors.New("print: no printers are installed on this PC")
	ErrPrinterNotFound = errors.New("print: printer not found")
	ErrUnsupported     = errors.New("print: unsupported on this platform")
)

// Printer is one OS print queue.
type Printer struct {
	Name     string `json:"name"`
	Driver   string `json:"driver,omitempty"`
	Default  bool   `json:"default,omitempty"`
	Port     string `json:"port,omitempty"`
	Status   string `json:"status,omitempty"`
	JobCount int    `json:"jobCount,omitempty"`
}

// DataItem is one element of a print job's data array.
//
// The field names and accepted values are fixed by the wire protocol this
// agent implements; see docs/PROTOCOL.md.
type DataItem struct {
	Type   string `json:"type"`   // "raw" | "pixel"
	Format string `json:"format"` // "command" | "pdf" | "html" | "image"
	Flavor string `json:"flavor"` // "plain" | "base64" | "file" | "hex"
	Data   string `json:"data"`
}

// Options is the print configuration a job carries.
//
// Only the fields this agent acts on are declared. The client sends the full
// set because the reference implementation reads them all; unknown keys are
// ignored rather than rejected, so a client written against QZ Tray keeps
// working without us having to track every option it ever added.
type Options struct {
	Copies       int     `json:"copies"`
	JobName      string  `json:"jobName"`
	Orientation  string  `json:"orientation"`
	ColorType    string  `json:"colorType"`
	Density      float64 `json:"density"`
	Rotation     float64 `json:"rotation"`
	ScaleContent bool    `json:"scaleContent"`
	Units        string  `json:"units"`
	ForceRaw     bool    `json:"forceRaw"`
	Encoding     string  `json:"encoding"`
	Size         *struct {
		Width  float64 `json:"width"`
		Height float64 `json:"height"`
	} `json:"size"`
	Margins interface{} `json:"margins"`
}

// Job is a decoded print request.
type Job struct {
	PrinterName string
	Options     Options
	Items       []DataItem
}

// ReadyChecker is a backend that can say, before a job, whether the printer
// would print it now. A job sent to an unplugged printer waits in the OS
// queue and comes out whenever the printer is next plugged in, long after the
// page was told it printed, so the job is refused instead with the reason.
// A backend that cannot tell does not implement it and prints as before.
type ReadyChecker interface {
	Ready(printer string) error
}

// Backend is the per-platform implementation.
type Backend interface {
	// List returns every installed print queue.
	List() ([]Printer, error)
	// Default returns the system default queue's name.
	Default() (string, error)
	// PrintRaw sends bytes straight to the queue with no driver processing.
	PrintRaw(printer, jobName string, data []byte) error
	// PrintPDF rasterises and prints a PDF through the OS.
	PrintPDF(printer, jobName string, pdf []byte, opts Options) error
	// PrintHTML renders and prints HTML through the OS.
	PrintHTML(printer, jobName string, html string, opts Options) error
	// PrintImage prints a decoded raster image.
	PrintImage(printer, jobName string, img []byte, opts Options) error
}

// Decode turns one DataItem's Data field into bytes according to its flavor.
//
// "hex" is accepted because ESC/POS control sequences are commonly written as
// hex by hand, and "plain" is treated as literal text, which is what raw ZPL
// arrives as.
func (d DataItem) Decode() ([]byte, error) {
	switch strings.ToLower(d.Flavor) {
	case "", "plain":
		return []byte(d.Data), nil
	case "base64":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(d.Data))
		if err != nil {
			return nil, fmt.Errorf("print: data is not valid base64: %w", err)
		}
		return b, nil
	case "hex":
		return decodeLooseHex(d.Data)
	case "file":
		// Reading a local path on behalf of a web page is exactly the kind of
		// capability that turns a print agent into a file-exfiltration tool,
		// so it is gated behind the file-communications feature and its own
		// allow-list rather than silently honoured here.
		return nil, errors.New("print: 'file' flavor is not enabled for print data")
	default:
		return nil, fmt.Errorf("print: unknown flavor %q", d.Flavor)
	}
}

// decodeLooseHex accepts hex with arbitrary separators, which is how hand
// written ESC/POS sequences normally look ("1B 40 1D 56 42").
func decodeLooseHex(s string) ([]byte, error) {
	var clean strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			clean.WriteRune(r)
		case r == ' ', r == ',', r == ':', r == '-', r == '\n', r == '\r', r == '\t':
			// separator, skip
		case r == 'x', r == 'X':
			// tolerate 0x prefixes
		default:
			return nil, fmt.Errorf("print: invalid character %q in hex data", r)
		}
	}
	h := clean.String()
	if len(h)%2 != 0 {
		return nil, errors.New("print: hex data has an odd number of digits")
	}
	out := make([]byte, len(h)/2)
	for i := 0; i < len(out); i++ {
		var v byte
		for j := 0; j < 2; j++ {
			c := h[i*2+j]
			var nib byte
			switch {
			case c >= '0' && c <= '9':
				nib = c - '0'
			case c >= 'a' && c <= 'f':
				nib = c - 'a' + 10
			default:
				nib = c - 'A' + 10
			}
			v = v<<4 | nib
		}
		out[i] = v
	}
	return out, nil
}

// Copies returns a sane copy count. A job that asks for zero copies is
// asking for one; a job asking for thousands is almost certainly a bug or a
// hostile page, and capping it protects a shared label roll.
func (o Options) CopyCount() int {
	const maxCopies = 1000
	if o.Copies < 1 {
		return 1
	}
	if o.Copies > maxCopies {
		return maxCopies
	}
	return o.Copies
}
