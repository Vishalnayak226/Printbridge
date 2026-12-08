// Package agent wires the protocol, trust and printing layers together.
package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/print"
	"printbridge/agent/internal/update"
	"printbridge/agent/internal/ws"
)

// Version is reported by getVersion.
//
// It deliberately reports a QZ-compatible version number. Existing client
// code does feature checks like `version >= 2.1`, and answering with
// something it cannot parse makes pages refuse to talk to us for no good
// reason. The product name is surfaced separately, so nothing here is
// pretending to BE QZ Tray - it is stating which protocol revision it speaks.
const (
	Version      = "2.3.0"
	ProductName  = "PrintBridge"
	BuildVersion = "0.3.4"
)

// Agent holds the shared state behind the call handlers.
type Agent struct {
	Trust   *auth.Store
	Origins *auth.Origins
	Printer print.Backend
	Logger  *log.Logger

	// Ask, when set, asks the person at this PC whether a page from an
	// address that is not on the list may print (Yes = true). Remember
	// keeps a Yes for the next start. Both nil = never ask, refuse.
	Ask      func(origin string) bool
	Remember func(origin string) error

	// Updater, when set, answers printbridge.update: a page asks the agent
	// to replace itself with a newer signed release from the page's site.
	Updater *update.Updater

	askMu    sync.Mutex
	asked    map[string]bool
	asking   bool // a box is on screen now
	refusals int  // answers of No this run

	printing atomic.Int32 // prints running now; an update waits for zero
}

// Idle reports whether no print is running, so an update may stop the agent.
func (a *Agent) Idle() bool { return a.printing.Load() == 0 }

// Handle routes one call.
//
// Security gate first, always: nothing below this point runs for an untrusted
// caller except the explicitly-unsigned calls. Keeping that check here, in
// one place, rather than in each handler is deliberate - a new handler added
// later is protected by default rather than by its author remembering.
func (a *Agent) Handle(s *ws.Session, req *ws.Request) (interface{}, error) {
	// The certificate handshake is a message with no "call" at all:
	//   {certificate: "...", timestamp: ..., uid: "..."}
	// It carries a uid and the client waits on the acknowledgement, so it
	// must be answered successfully here rather than falling through to the
	// unknown-call branch below.
	if req.Call == "" && req.Certificate != "" {
		if err := a.acceptCertificate(s, req.Certificate); err != nil {
			return nil, err
		}
		_, trusted := s.Certificate()
		return map[string]interface{}{"trusted": trusted}, nil
	}

	if err := a.authorize(s, req); err != nil {
		return nil, err
	}

	switch req.Call {
	case "getVersion":
		return Version, nil

	// PrintBridge's own release, for an ERP that offers an update when the
	// PC's agent is older than its download. An agent before 0.2.0 answers
	// "not supported", which says the same.
	case "printbridge.version":
		return BuildVersion, nil

	case "getNetworkInfo", "websocket.getNetworkInfo":
		return map[string]string{"hostname": hostname()}, nil

	// The computer's name, so a page can keep "which printer for which kind
	// of print" per computer rather than per browser.
	case "networking.hostname":
		return hostname(), nil

	// Replace this agent with a newer signed release kept on the page's own
	// site (update.DefaultPath unless params.path names another).
	case "printbridge.update":
		return a.update(s, req)

	case "printers.find":
		return a.printersFind(req)

	case "printers.getDefault":
		return a.Printer.Default()

	case "printers.getStatus":
		return a.printersStatus()

	case "print":
		a.printing.Add(1)
		defer a.printing.Add(-1)
		return nil, a.print(req)

	default:
		// Naming the call makes an unsupported-feature report actionable
		// instead of a shrug.
		return nil, fmt.Errorf("call %q is not supported by this agent", req.Call)
	}
}

// authorize enforces the certificate-and-signature gate.
func (a *Agent) authorize(s *ws.Session, req *ws.Request) error {
	if !ws.RequiresSignature(req.Call) {
		// Any web page can open this socket. Beyond the getVersion
		// handshake, an unsigned call (the PC's name, its printers) answers
		// only a page this computer trusts.
		if req.Call == "getVersion" || a.trustedPage(s) {
			return nil
		}
		return fmt.Errorf("call %q needs a page this computer trusts", req.Call)
	}

	pemText, trusted := s.Certificate()
	if pemText == "" {
		return fmt.Errorf("no certificate has been presented on this connection")
	}
	if !trusted {
		return fmt.Errorf("this site's certificate is not trusted by %s; "+
			"provision its certificate into %s", ProductName, a.Trust.Dir())
	}

	cert, err := auth.ParseCertificatePEM(pemText)
	if err != nil {
		return err
	}

	signed, err := auth.SignedString(req.Call, req.Params, req.Timestamp)
	if err != nil {
		return err
	}

	if err := auth.Verify(cert, signed, req.Signature); err != nil {
		return err
	}
	return nil
}

// trustedPage reports whether the page on this connection is one this
// computer trusts: its address is allowed, or its certificate was trusted.
func (a *Agent) trustedPage(s *ws.Session) bool {
	if _, trusted := s.Certificate(); trusted {
		return true
	}
	return a.Origins != nil && a.Origins.Allows(s.Origin)
}

// acceptCertificate records the certificate a page presents and decides
// whether it is trusted.
//
// An untrusted certificate is NOT an error here. The connection stays open so
// unsigned calls keep working and a setup page can report "found the agent,
// but this site is not provisioned" - which is a far more useful diagnosis
// than a dropped socket.
func (a *Agent) acceptCertificate(s *ws.Session, pemText string) error {
	cert, err := auth.ParseCertificatePEM(pemText)
	if err != nil {
		s.SetCertificate("", false)
		return err
	}

	// Two independent ways to be trusted; either is enough.
	//
	//  1. The page comes from an origin the operator configured (the ERP's
	//     URL, set once at install). The browser vouches for the origin and
	//     page script cannot forge it, so the certificate that page presents
	//     is the ERP's own. This is the normal path, and the reason no
	//     certificate file has to be copied onto any PC.
	//  2. The certificate itself was provisioned into the trust store. Kept
	//     for non-browser clients and for anyone who prefers explicit pinning.
	//
	// Signatures are verified against the presented certificate either way, so
	// trusting the origin does not mean trusting unsigned requests.
	var trustErr error
	switch {
	case a.Origins != nil && a.Origins.Allows(s.Origin):
		// trusted by origin
	default:
		trustErr = a.Trust.IsTrusted(cert)
	}
	s.SetCertificate(pemText, trustErr == nil)

	if trustErr != nil {
		a.logf("NOT trusted: page origin %q (allowed: %v); certificate %q: %v",
			s.Origin, a.originList(), cert.Subject.CommonName, trustErr)
		a.askAbout(s, pemText)
	} else {
		a.logf("trusted: page origin %q, certificate %q", s.Origin, cert.Subject.CommonName)
	}
	return nil
}

// askAbout asks once whether a page from an address that is not on the list
// may print, the way QZ Tray asks: a client on its own domain or an office
// IP then needs no installer of its own. Yes adds the address for good and
// trusts the waiting connection, so the page that asked can print at once.
// No - or closing the box - is kept until the agent restarts, so a page that
// keeps reconnecting cannot ask again and again; after MaxRefusals of them
// nothing is asked until then. The question runs off the
// connection's goroutine: the page's handshake is answered (untrusted) now
// rather than held open while someone reads the box.
// MaxRefusals is how many answers of No stop the agent asking until it restarts.
const MaxRefusals = 3

func (a *Agent) askAbout(s *ws.Session, pemText string) {
	if a.Ask == nil || a.Origins == nil || s.Origin == "null" {
		return
	}
	origin, err := auth.NormalizeOrigin(s.Origin)
	if err != nil {
		return
	}
	a.askMu.Lock()
	if a.asked == nil {
		a.asked = make(map[string]bool)
	}
	// One box at a time, and none after MaxRefusals answers of No: a site
	// cannot bury the screen in boxes by connecting from many addresses.
	if a.asked[origin] || a.asking || a.refusals >= MaxRefusals {
		a.askMu.Unlock()
		return
	}
	a.asked[origin] = true
	a.asking = true
	a.askMu.Unlock()

	go func() {
		yes := a.Ask(origin)
		a.askMu.Lock()
		a.asking = false
		if !yes {
			a.refusals++
		}
		a.askMu.Unlock()
		if !yes {
			a.logf("printing refused on this PC for %s", origin)
			return
		}
		if err := a.Origins.Add(origin); err != nil {
			a.logf("could not allow %s: %v", origin, err)
			return
		}
		if a.Remember != nil {
			if err := a.Remember(origin); err != nil {
				a.logf("allowed %s until PrintBridge restarts - could not save it: %v", origin, err)
			}
		}
		s.SetCertificate(pemText, true)
		a.logf("printing allowed on this PC for %s", origin)
	}()
}

func (a *Agent) originList() []string {
	if a.Origins == nil {
		return nil
	}
	return a.Origins.List()
}

func (a *Agent) printersFind(req *ws.Request) (interface{}, error) {
	printers, err := a.Printer.List()
	if err != nil {
		return nil, err
	}

	// printers.find takes an optional {query: "..."} and filters by substring.
	var params struct {
		Query string `json:"query"`
	}
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}

	// The reference client expects an array of NAMES, not objects. Returning
	// richer objects here would look like an improvement and would break
	// every existing caller that does `names.forEach(...)`.
	names := make([]string, 0, len(printers))
	for _, p := range printers {
		if params.Query != "" && !strings.Contains(strings.ToLower(p.Name), strings.ToLower(params.Query)) {
			continue
		}
		names = append(names, p.Name)
	}
	return names, nil
}

func (a *Agent) printersStatus() (interface{}, error) {
	printers, err := a.Printer.List()
	if err != nil {
		return nil, err
	}
	return printers, nil
}

// printParams is the shape of a print call's params.
type printParams struct {
	Printer struct {
		Name string `json:"name"`
	} `json:"printer"`
	Options print.Options    `json:"options"`
	Data    []print.DataItem `json:"data"`
}

func (a *Agent) print(req *ws.Request) error {
	var p printParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return fmt.Errorf("print: malformed parameters: %w", err)
	}

	name := strings.TrimSpace(p.Printer.Name)
	if name == "" {
		return fmt.Errorf("print: no printer named in the request")
	}
	if len(p.Data) == 0 {
		return fmt.Errorf("print: the request contained no data to print")
	}

	jobName := p.Options.JobName
	if jobName == "" {
		jobName = ProductName
	}

	// Ask first: a printer that is off or unplugged would hold the job and
	// print it later, when nobody expects it.
	if rc, ok := a.Printer.(print.ReadyChecker); ok {
		if err := rc.Ready(name); err != nil {
			return err
		}
	}

	copies := p.Options.CopyCount()

	// Raw items are concatenated into ONE spooler job rather than sent
	// individually. A sheet of 24 barcode stickers arrives as 24 items, and
	// one job per item makes the printer cut or feed between every label.
	var rawBatch []byte
	flushRaw := func() error {
		if len(rawBatch) == 0 {
			return nil
		}
		defer func() { rawBatch = nil }()
		for i := 0; i < copies; i++ {
			if err := a.Printer.PrintRaw(name, jobName, rawBatch); err != nil {
				return err
			}
		}
		return nil
	}

	for i, item := range p.Data {
		switch strings.ToLower(item.Type) {
		case "", "raw":
			b, err := item.Decode()
			if err != nil {
				return fmt.Errorf("print: item %d: %w", i, err)
			}
			rawBatch = append(rawBatch, b...)

		case "pixel", "image":
			// Anything buffered must reach the printer before the pixel job,
			// or the pages come out in the wrong order.
			if err := flushRaw(); err != nil {
				return err
			}
			if err := a.printPixel(name, jobName, item, p.Options, copies); err != nil {
				return fmt.Errorf("print: item %d: %w", i, err)
			}

		default:
			return fmt.Errorf("print: item %d has unknown type %q", i, item.Type)
		}
	}

	return flushRaw()
}

func (a *Agent) printPixel(name, jobName string, item print.DataItem, opts print.Options, copies int) error {
	b, err := item.Decode()
	if err != nil {
		return err
	}

	for i := 0; i < copies; i++ {
		switch strings.ToLower(item.Format) {
		case "pdf":
			err = a.Printer.PrintPDF(name, jobName, b, opts)
		case "html":
			err = a.Printer.PrintHTML(name, jobName, string(b), opts)
		case "image":
			err = a.Printer.PrintImage(name, jobName, b, opts)
		default:
			return fmt.Errorf("unknown pixel format %q", item.Format)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// update runs printbridge.update. Only a page from an address on the allowed
// list may ask: a certificate pinned in the trust store says nothing about
// which site the request came from, and the update file is fetched from that
// site.
func (a *Agent) update(s *ws.Session, req *ws.Request) (interface{}, error) {
	if a.Updater == nil {
		return update.Result{Current: BuildVersion, Status: "off"}, nil
	}
	if a.Origins == nil || !a.Origins.Allows(s.Origin) {
		return nil, fmt.Errorf("printbridge.update: only a page from an allowed address can update %s", ProductName)
	}
	var p struct {
		Path string `json:"path"`
	}
	if len(req.Params) > 0 && string(req.Params) != "null" {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, fmt.Errorf("printbridge.update: malformed parameters: %w", err)
		}
	}
	origin, err := auth.NormalizeOrigin(s.Origin)
	if err != nil {
		return nil, err
	}
	return a.Updater.Check(origin, p.Path), nil
}

func (a *Agent) logf(format string, args ...interface{}) {
	if a.Logger != nil {
		a.Logger.Printf(format, args...)
	}
}

// hostname is reported by getNetworkInfo. A failure here is not worth an
// error path - the caller only uses it for display.
func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "localhost"
	}
	return h
}
