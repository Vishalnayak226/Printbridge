// Command printbridge-agent is a lightweight silent-printing agent.
//
// It speaks the same loopback WebSocket protocol as QZ Tray, so a web page
// already written against that protocol works unchanged, but it is an
// independent implementation in Go: one static binary, no runtime to install,
// no third-party dependencies and therefore no third-party licence.
//
//	printbridge-agent                       run with defaults
//	printbridge-agent -trust ./certs        trust certificates from a directory
//	printbridge-agent -port 8182            bind a specific port
//	printbridge-agent -list                 list printers and exit
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"printbridge/agent/internal/agent"
	"printbridge/agent/internal/auth"
	"printbridge/agent/internal/certs"
	"printbridge/agent/internal/print"
	"printbridge/agent/internal/startup"
	"printbridge/agent/internal/tray"
	"printbridge/agent/internal/update"
	"printbridge/agent/internal/ws"
)

func main() {
	// macOS: a double-click on PrintBridge.app installs or shows status, and
	// never runs the agent itself. Checked before flags are parsed - see
	// launcher_darwin.go. Always false on Windows and Linux.
	if runLauncherIfApp() {
		return
	}

	var (
		trustDir    = flag.String("trust", defaultTrustDir(), "directory of trusted signing certificates (*.crt, *.pem)")
		port        = flag.Int("port", 0, "bind this port instead of probing the default list")
		list        = flag.Bool("list", false, "list printers and exit")
		quiet       = flag.Bool("quiet", false, "log errors only")
		logFile     = flag.String("log", "", "write the log here (default: alongside the agent data)")
		urlFlag     = flag.String("url", "", "ERP address(es) allowed to print, comma-separated (also read from erp-url.txt)")
		removeRoots = flag.Bool("remove-roots", false, "remove the local TLS roots this agent installed, then exit (used by the uninstaller)")
		version     = flag.Bool("version", false, "print version and exit")
		securePort  = flag.Int("secure-port", 0, "bind this wss:// port instead of probing the default list")
		noTLS       = flag.Bool("no-tls", false, "do not serve wss:// at all")
		certDir     = flag.String("cert-dir", "", "directory holding the generated TLS material")
		autostart   = flag.Bool("autostart", true, "register to start at logon")
		noTray      = flag.Bool("no-tray", false, "do not show a notification-area icon")
		installRoot = flag.Bool("install-root", false, "add the generated TLS root to this user's trust store (Windows will confirm)")
		wake        = flag.Bool("wake", false, "started by the printbridge: link or at logon, not by a person - exit quietly when already running")
		noAsk       = flag.Bool("no-ask", false, "refuse an address that is not on the list instead of asking at this PC")
	)
	flag.Parse()

	if *removeRoots {
		n, err := certs.RemoveOwnRoots()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("removed %d PrintBridge certificate(s) from the trust store\n", n)
		return
	}

	if *version {
		fmt.Printf("%s %s (protocol %s, %s/%s)\n",
			agent.ProductName, agent.BuildVersion, agent.Version, runtime.GOOS, runtime.GOARCH)
		return
	}

	// Always log to a file as well as stderr. The installed build is a GUI
	// binary with no console, so stderr goes nowhere - and "printing stopped
	// working" is impossible to diagnose without a log to look at.
	logger := log.New(newLogSink(*logFile), "", log.LstdFlags)
	if *quiet {
		logger = log.New(newLogSink(*logFile), "", 0)
	}

	backend := print.NewBackend()

	if *list {
		if err := listPrinters(backend); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	// A missing trust directory is survivable and reported, not fatal: the
	// agent still answers getVersion so a setup page can detect it and say
	// what is wrong. Refusing to start looks identical to "not installed".
	if err := os.MkdirAll(*trustDir, 0o755); err != nil {
		logger.Printf("warning: cannot create trust directory %s: %v", *trustDir, err)
	}
	trust, err := auth.NewStore(*trustDir)
	if err != nil {
		logger.Fatalf("cannot load trusted certificates: %v", err)
	}

	origins, err := loadOrigins(*urlFlag)
	if err != nil {
		logger.Printf("WARNING: %v", err)
	}

	// Ctrl-C, service stop, the tray's Quit and a finished update download
	// all arrive here; closing the listener lets in-flight prints finish
	// rather than cutting a label in half.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	quit := func() {
		select {
		case stop <- os.Interrupt:
		default:
		}
	}

	a := &agent.Agent{Trust: trust, Origins: origins, Printer: backend, Logger: logger}
	a.Updater = &update.Updater{
		Current: agent.BuildVersion,
		Key:     update.ReleaseKey(),
		Dir:     filepath.Join(defaultDataDir(), "update"),
		Idle:    a.Idle,
		Quit:    quit,
		Logf:    logger.Printf,
	}
	if !*noAsk && tray.AskSupported() {
		a.Ask = func(origin string) bool {
			return tray.Ask("PrintBridge - allow printing?", fmt.Sprintf(
				"A web page at\n\n    %s\n\nwants to print on this computer's printers.\n\n"+
					"Allow it only if this is your ERP. Your answer is remembered.", origin))
		}
		a.Remember = rememberOrigin
	}

	srv := &ws.Server{Handler: a.Handle, Logger: logger}

	// With QZ Tray installed, its ports are left to it (qztray.go, ERP 258.5).
	qzInstalled := qzTrayInstalled()
	ports := portsLeavingFirst(ws.DefaultInsecurePorts, qzInstalled)
	if *port != 0 {
		ports = []int{*port}
	}
	// A copy started before QZ Tray was installed sits on the first default
	// port, so that one is checked too.
	runningOn := ports[0]
	if *port == 0 && ports[0] != ws.DefaultInsecurePorts[0] && agentAlreadyRunning(ws.DefaultInsecurePorts[0]) {
		runningOn = ws.DefaultInsecurePorts[0]
	}

	// One PrintBridge per user. Without this, opening it from the Start menu
	// while it is already running - exactly what the guide suggests when the
	// tray icon is hidden under the ^ arrow - started a SECOND copy on the
	// next port with a second tray icon, which looks like something is broken.
	if agentAlreadyRunning(runningOn) {
		logger.Printf("PrintBridge is already running on port %d - not starting a second copy", runningOn)
		// A wake from the ERP's printbridge: link finds it running whenever
		// the page only missed it for a moment, and the logon start finds it
		// running when the ERP woke it first; nothing to tell anyone. The box
		// is only for a person who opened it by hand.
		if !*wake {
			tray.Notice("PrintBridge", "PrintBridge is already running.\n\n"+
				"Look for the printer icon near the clock - it may be under the ^ arrow.")
		}
		return
	}

	bound, err := srv.ListenInsecure(ports)
	if err != nil {
		logger.Fatalf("could not listen: %v", err)
	}

	logger.Printf("%s %s listening on ws://127.0.0.1:%d", agent.ProductName, agent.BuildVersion, bound)
	if qzInstalled && *port == 0 {
		logger.Printf("QZ Tray is installed: ports %d and %d are left to it",
			ws.DefaultInsecurePorts[0], ws.DefaultSecurePorts[0])
	}

	// wss:// as well, so pages served over https:// can reach us at all.
	// A failure here is reported but not fatal: plain-http pages still work,
	// and an agent that refuses to start is indistinguishable from one that
	// was never installed.
	// wss:// exists for one reason: a browser will not let an https:// page
	// open a plain ws:// socket. When every configured ERP address is http,
	// nothing will ever use it, so it is skipped - no TLS key generated on the
	// bench, and no "please install a certificate" advice in the log that
	// would be wrong for this deployment. With no address configured at all
	// the deployment is unknown, so it is kept available.
	if !*noTLS && !needsTLS(origins) {
		logger.Printf("wss:// not needed: the ERP is served over plain http")
	} else if !*noTLS {
		securePorts := portsLeavingFirst(ws.DefaultSecurePorts, qzInstalled)
		if *securePort != 0 {
			securePorts = []int{*securePort}
		}
		if p, err := startTLS(srv, *certDir, securePorts, *installRoot, logger); err != nil {
			logger.Printf("WARNING: wss:// unavailable (%v)", err)
			logger.Printf("         pages served over https:// will NOT reach this agent")
		} else {
			logger.Printf("%s listening on wss://127.0.0.1:%d", agent.ProductName, p)
		}
	}
	for _, o := range origins.List() {
		logger.Printf("allowing printing from %s", o)
	}
	if trust.Count() > 0 {
		logger.Printf("also trusting %d certificate(s) from %s", trust.Count(), trust.Dir())
	}
	if origins.Count() == 0 && trust.Count() == 0 {
		logger.Printf("WARNING: not configured - no ERP address set. Put the ERP's URL in %s "+
			"(or start with -url https://your-erp) and printing will work.", urlFilePath())
	}

	// Start with Windows, so an operator does not hit a print failure every
	// Monday morning. Rewritten on each start so an upgrade that moves the
	// executable cannot leave a stale entry pointing at nothing. It starts
	// with -wake (209.1): at sign-in Edge can restore an ERP tab that wakes
	// PrintBridge first, and the logon copy then showed "already running".
	if *autostart {
		if err := startup.Enable(append([]string{"-wake"}, startupArgs(*trustDir, *certDir)...)...); err != nil {
			logger.Printf("could not register autostart: %v", err)
		} else {
			logger.Printf("registered to start at logon")
		}
		// Quit from the tray stops the agent but leaves both entries, so it
		// is back at the next logon - and at the next ERP click before that.
		if err := startup.RegisterWakeLink(startupArgs(*trustDir, *certDir)...); err != nil {
			logger.Printf("could not register the printbridge: link: %v", err)
		}
	}

	if !*noTray && tray.Supported() {
		status := "Ready to print"
		if n := origins.List(); len(n) > 0 {
			status = "Ready - printing for " + n[0]
		}
		if origins.Count() == 0 && trust.Count() == 0 {
			status = "Not configured - no ERP address set"
		}
		tip := fmt.Sprintf("%s %s - printing is ready", agent.ProductName, agent.BuildVersion)

		// The message loop must own the main OS thread, so quitting from the
		// menu signals this same shutdown path rather than exiting beside it.
		icon, err := tray.Run(tip, status, quit)
		if err != nil {
			logger.Printf("tray icon unavailable: %v", err)
		} else {
			defer icon.Stop()
		}
	}

	<-stop

	logger.Printf("shutting down")
	srv.Close()
}

// startupArgs reproduces the flags the agent needs to come back up the same
// way at logon. Only non-default paths are carried over - a command line full
// of defaults is harder to read in Task Manager and breaks if a default
// later changes.
func startupArgs(trustDir, certDir string) []string {
	var args []string
	if trustDir != "" && trustDir != defaultTrustDir() {
		args = append(args, "-trust", trustDir)
	}
	if certDir != "" {
		args = append(args, "-cert-dir", certDir)
	}
	return args
}

func listPrinters(b print.Backend) error {
	printers, err := b.List()
	if err != nil {
		return err
	}
	def, _ := b.Default()
	for _, p := range printers {
		marker := " "
		if p.Name == def {
			marker = "*"
		}
		fmt.Printf("%s %-45s  %-12s %s\n", marker, p.Name, p.Status, p.Driver)
	}
	fmt.Printf("\n* = system default\n")
	return nil
}

// defaultTrustDir keeps certificates beside the agent's own data rather than
// next to the binary, so an install under Program Files does not need the
// agent to write into a privileged location at runtime.
// defaultTrustDir decides where trusted signing certificates are read from.
//
// A "trusted" folder beside the executable wins when it contains anything.
// That is what makes a rollout seamless: the installer drops the client's
// certificate next to the binary and the agent finds it with no flags, no
// per-PC copying into a user profile, and nothing for an operator to get
// wrong. It also means one installer per client, each carrying only that
// client's certificate.
//
// Otherwise the per-user location is used, which is the right place for a
// certificate added after installation.
func defaultTrustDir() string {
	if exe, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(exe), "trusted")
		if hasCertificates(beside) {
			return beside
		}
	}
	return filepath.Join(defaultDataDir(), "trusted")
}

// hasCertificates reports whether dir holds at least one certificate file.
//
// Existence alone is not enough: an empty folder left by an uninstall would
// otherwise shadow the user location and silently stop every print.
func hasCertificates(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".crt", ".pem", ".cer":
			return true
		}
	}
	return false
}

// startTLS generates (or reuses) local TLS material, makes sure the browser
// will trust it, and starts the wss:// listener.
func startTLS(srv *ws.Server, certDir string, ports []int, installRoot bool, logger *log.Logger) (int, error) {
	if certDir == "" {
		certDir = filepath.Join(defaultDataDir(), "tls")
	}

	material, err := certs.Ensure(certDir, certs.DefaultHostnames)
	if err != nil {
		return 0, err
	}
	if material.Generated {
		logger.Printf("generated a new local TLS root in %s", certDir)
	}

	// Trust is what makes the socket usable; without it the browser closes
	// the connection and the page reports nothing more useful than "failed".
	trusted, err := certs.InstalledInTrustStore(material.RootPEM)
	if err != nil {
		logger.Printf("could not check the trust store: %v", err)
	}
	if !trusted {
		if !installRoot {
			logger.Printf("NOTE: the local TLS root is not trusted by this user yet.")
			logger.Printf("      Run once with -install-root to add it (Windows will ask for confirmation),")
			logger.Printf("      or import %s by hand.", material.RootPath)
		} else if err := certs.InstallInTrustStore(material.RootPEM); err != nil {
			logger.Printf("WARNING: %v", err)
		} else {
			logger.Printf("installed the local TLS root into this user's trust store")
		}
	}

	pair, err := tls.X509KeyPair(material.CertPEM, material.KeyPEM)
	if err != nil {
		return 0, fmt.Errorf("could not load the generated key pair: %w", err)
	}

	return srv.ListenSecure(ports, &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	})
}

// newLogSink returns a writer that fans out to stderr and a log file.
//
// A failure to open the file is not fatal and is not reported anywhere: the
// agent's job is to print, and refusing to start because a log file could not
// be opened would trade a minor diagnostic loss for a total outage.
func newLogSink(path string) io.Writer {
	if path == "" {
		path = filepath.Join(defaultDataDir(), "printbridge.log")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return os.Stderr
	}

	// Roll before opening rather than tracking size as we go: a bench PC runs
	// this for months, and an unbounded log eventually fills a small disk.
	const maxLogBytes = 2 << 20
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return os.Stderr
	}
	// The file goes FIRST, and stderr is wrapped so its failures are ignored.
	//
	// io.MultiWriter stops at the first writer that returns an error. In the
	// installed GUI build there is no console, so every write to os.Stderr
	// fails - and with stderr listed first, the log file never received a
	// single byte. The log looked present and was always empty, which is the
	// worst possible state for the one diagnostic support relies on.
	return io.MultiWriter(f, bestEffort{os.Stderr})
}

// bestEffort writes to w but never reports failure, for a destination whose
// absence must not affect anything else.
type bestEffort struct{ w io.Writer }

func (b bestEffort) Write(p []byte) (int, error) {
	_, _ = b.w.Write(p)
	return len(p), nil
}

// urlFilePath is where the ERP's address is kept: a plain text file beside
// the program, so it can be read or corrected in Notepad without tools.
func urlFilePath() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), "erp-url.txt")
	}
	return "erp-url.txt"
}

// builtInOrigins are trusted by every install, so one installer serves every
// client of the Wholeops ERP, each at its own subdomain. Any other address
// is asked about once at the PC (Agent.Ask) or listed in erp-url.txt.
var builtInOrigins = []string{"https://wholeops.in", "https://*.wholeops.in"}

// rememberOrigin keeps an address allowed at this PC for the next start, as
// one more line of erp-url.txt.
func rememberOrigin(origin string) error {
	f, err := os.OpenFile(urlFilePath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(f, "\r\n# allowed at this PC %s\r\n%s\r\n", time.Now().Format("2006-01-02"), origin); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// loadOrigins builds the allow-list from the built-in addresses, the -url
// flag and erp-url.txt.
//
// The file takes one URL per line; blank lines and lines starting with # are
// ignored, so an administrator can leave notes or disable an entry. Both
// sources are merged, so a one-off -url adds to the installed address rather
// than silently replacing it.
//
// It never returns a nil list, even on error: an unreadable file must leave
// the agent running and reporting "not configured", not crash it.
func loadOrigins(flagValue string) (*auth.Origins, error) {
	urls := append([]string{}, builtInOrigins...)
	for _, u := range strings.Split(flagValue, ",") {
		if u = strings.TrimSpace(u); u != "" {
			urls = append(urls, u)
		}
	}

	var fileErr error
	if data, err := os.ReadFile(urlFilePath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")) // Notepad's BOM
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			urls = append(urls, line)
		}
	} else if !os.IsNotExist(err) {
		fileErr = fmt.Errorf("cannot read %s: %w", urlFilePath(), err)
	}

	// Add entries one at a time so a single typo is reported and skipped
	// instead of discarding every other valid address with it.
	origins, _ := auth.NewOrigins()
	var bad []string
	for _, u := range urls {
		if err := origins.Add(u); err != nil {
			bad = append(bad, err.Error())
		}
	}
	if len(bad) > 0 {
		return origins, fmt.Errorf("ignored invalid ERP address: %s", strings.Join(bad, "; "))
	}
	return origins, fileErr
}

// needsTLS reports whether wss:// should be served: when any configured ERP
// address is https, or when none is configured and the deployment is unknown.
func needsTLS(o *auth.Origins) bool {
	list := o.List()
	if len(list) == 0 {
		return true
	}
	for _, origin := range list {
		if strings.HasPrefix(origin, "https://") {
			return true
		}
	}
	return false
}

// agentAlreadyRunning reports whether a PrintBridge agent already answers on
// port. It checks for this agent's own banner, so some other program on the
// port (an old QZ Tray, say) does not count, and PrintBridge falls through to
// the next port as before.
func agentAlreadyRunning(port int) bool {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return strings.HasPrefix(string(body), "PrintBridge agent is running")
}
