// Package update replaces this PrintBridge with a newer release, in place.
//
// The web page that prints asks for it (the printbridge.update call), and the
// agent fetches a small signed file from that page's own address:
//
//	<page origin>/downloads/printbridge-update.json
//
// That file names the installer beside it, its size and SHA-256, and carries
// an Ed25519 signature made with the PrintBridge release key. The agent only
// acts when all of these hold:
//
//   - this build carries the release public key (a developer build does not,
//     and never updates itself);
//   - the signature is good for this key;
//   - the version is newer than the running one (an old signed file replayed
//     later does nothing);
//   - the downloaded installer has exactly the signed size and SHA-256.
//
// Then it waits until no print is running, starts the installer silently and
// stops, and the installer starts the new agent. Nothing is asked at the PC:
// the user installed PrintBridge once and that consent covers its updates, as
// it does for any browser. A file downloaded by the agent carries no
// "downloaded from the internet" mark, so Windows shows no warning either.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultPath is where a page keeps the update file when it names none.
const DefaultPath = "/downloads/printbridge-update.json"

// MaxInstallerSize caps a download, so a wrong file cannot fill the disk.
const MaxInstallerSize = 64 << 20

// CheckEvery is how often the agent looks for an update, however many pages
// ask. Several open tabs then cost one small request, not one each.
const CheckEvery = 10 * time.Minute

// releaseKey is the release public key, base64, set at build time:
//
//	go build -ldflags "-X printbridge/agent/internal/update.releaseKey=<base64>"
//
// installer/build.ps1 does this. Empty means updates are off.
var releaseKey string

// ReleaseKey returns the public key built into this agent, or nil.
func ReleaseKey() ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(releaseKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(raw)
}

// Manifest is the update file.
type Manifest struct {
	Product   string `json:"product"`
	Version   string `json:"version"`
	File      string `json:"file"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// SignedText is what the signature covers: every field the agent acts on.
func (m Manifest) SignedText() []byte {
	return []byte("PrintBridge update\n" +
		"version " + m.Version + "\n" +
		"file " + m.File + "\n" +
		"size " + strconv.FormatInt(m.Size, 10) + "\n" +
		"sha256 " + strings.ToLower(m.SHA256) + "\n")
}

// Sign fills in m.Signature with the release private key.
func Sign(key ed25519.PrivateKey, m *Manifest) {
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, m.SignedText()))
}

// Verify checks the manifest's signature and that its fields are usable.
func Verify(key ed25519.PublicKey, m Manifest) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("this PrintBridge has no release key, so it does not update itself")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(key, m.SignedText(), sig) {
		return errors.New("the update file's signature is not valid for PrintBridge")
	}
	if err := checkFileName(m.File); err != nil {
		return err
	}
	if _, ok := parseVersion(m.Version); !ok {
		return fmt.Errorf("the update file names version %q, which is not a version number", m.Version)
	}
	if m.Size <= 0 || m.Size > MaxInstallerSize {
		return fmt.Errorf("the update file names a size of %d bytes", m.Size)
	}
	if raw, err := hex.DecodeString(m.SHA256); err != nil || len(raw) != sha256.Size {
		return errors.New("the update file's SHA-256 is not valid")
	}
	return nil
}

// Newer reports whether version a is later than version b. Versions are
// dotted numbers ("0.3.0"); anything else is never newer.
func Newer(a, b string) bool {
	va, okA := parseVersion(a)
	vb, okB := parseVersion(b)
	if !okA || !okB {
		return false
	}
	for i := 0; i < len(va) || i < len(vb); i++ {
		var x, y int
		if i < len(va) {
			x = va[i]
		}
		if i < len(vb) {
			y = vb[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func parseVersion(v string) ([]int, bool) {
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// checkFileName allows only a bare installer name, so the download always
// comes from the same folder as the signed update file.
func checkFileName(name string) error {
	if name == "" || strings.ContainsAny(name, `/\:?#%`) || strings.Contains(name, "..") ||
		!strings.HasSuffix(strings.ToLower(name), ".exe") {
		return fmt.Errorf("the update file names the installer %q; it must be a plain .exe name", name)
	}
	return nil
}

// ManifestURL is where the update file is fetched: path on the page's own
// origin. A path may not point at another site.
func ManifestURL(origin, path string) (*url.URL, error) {
	base, err := url.Parse(origin)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return nil, fmt.Errorf("cannot update from a page at %q", origin)
	}
	if path == "" {
		path = DefaultPath
	}
	ref, err := url.Parse(path)
	if err != nil || ref.Scheme != "" || ref.Host != "" || !strings.HasPrefix(ref.Path, "/") ||
		strings.HasPrefix(path, "//") || strings.Contains(path, `\`) {
		return nil, fmt.Errorf("the update file must be a path on the page's own site, not %q", path)
	}
	return base.ResolveReference(ref), nil
}

// Result is what printbridge.update answers.
type Result struct {
	Current string `json:"current"`
	Latest  string `json:"latest,omitempty"`
	// Status is one of:
	//   current     - this is the latest release
	//   updating    - a newer release is downloading or installing
	//   off         - this build does not update itself
	//   unsupported - updates are not built for this operating system
	//   failed      - the last check failed; Error says why
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Updater looks for and installs updates. The zero value is not usable; see
// the fields marked required.
type Updater struct {
	Current string            // required: this build's version
	Key     ed25519.PublicKey // nil = updates off
	Dir     string            // required: where installers are downloaded
	Client  *http.Client      // nil = a client with sensible timeouts

	// Idle reports whether no print is running. The installer stops the
	// agent, so it starts only between prints.
	Idle func() bool
	// Quit stops the agent once the installer is running.
	Quit func()
	Logf func(format string, args ...interface{})

	// Install starts the downloaded installer, silently and detached. Nil
	// means the operating system's own (see install_windows.go).
	Install func(path string) error

	mu      sync.Mutex
	checked time.Time
	last    Result
	busy    bool
}

// Check looks for a newer release at origin+path and, when there is one,
// starts replacing this agent in the background. It returns at once with what
// it found; a second call within CheckEvery returns the same answer.
func (u *Updater) Check(origin, path string) Result {
	install := u.Install
	if install == nil {
		install = osInstall
	}
	if u.Key == nil {
		return Result{Current: u.Current, Status: "off"}
	}
	if install == nil {
		return Result{Current: u.Current, Status: "unsupported"}
	}

	u.mu.Lock()
	if u.busy || (!u.checked.IsZero() && time.Since(u.checked) < CheckEvery) {
		r := u.last
		u.mu.Unlock()
		return r
	}
	u.checked = time.Now()
	u.mu.Unlock()

	r, start := u.check(origin, path, install)
	u.mu.Lock()
	u.last = r
	u.busy = start != nil
	u.mu.Unlock()
	if start != nil {
		go start()
	}
	return r
}

// check fetches and verifies the update file. When a newer release is there
// it also returns the work that replaces this agent, for Check to start.
func (u *Updater) check(origin, path string, install func(string) error) (Result, func()) {
	fail := func(err error) (Result, func()) {
		u.logf("update check failed: %v", err)
		return Result{Current: u.Current, Status: "failed", Error: err.Error()}, nil
	}
	mURL, err := ManifestURL(origin, path)
	if err != nil {
		return fail(err)
	}
	m, err := u.fetchManifest(mURL)
	if err != nil {
		return fail(err)
	}
	if err := Verify(u.Key, m); err != nil {
		return fail(err)
	}
	if !Newer(m.Version, u.Current) {
		return Result{Current: u.Current, Latest: m.Version, Status: "current"}, nil
	}
	if n := u.runs(m.SHA256); n >= MaxRuns {
		return fail(fmt.Errorf("the installer for %s already ran %d times and this is still %s: the update file names a newer version than the program inside it", m.Version, n, u.Current))
	}

	fileURL := mURL.ResolveReference(&url.URL{Path: m.File})
	u.logf("PrintBridge %s is available at %s (this is %s); updating", m.Version, fileURL, u.Current)
	return Result{Current: u.Current, Latest: m.Version, Status: "updating"},
		func() { u.replace(fileURL.String(), m, install) }
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (u *Updater) fetchManifest(at *url.URL) (Manifest, error) {
	var m Manifest
	c := *u.client()
	c.Timeout = 20 * time.Second
	resp, err := c.Get(at.String())
	if err != nil {
		return m, fmt.Errorf("cannot fetch %s: %w", at, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return m, fmt.Errorf("cannot fetch %s: %s", at, resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&m); err != nil {
		return m, fmt.Errorf("%s is not a PrintBridge update file: %w", at, err)
	}
	return m, nil
}

// replace downloads, checks and starts the installer, then stops the agent.
// Any failure leaves the running agent as it was; the next check tries again.
func (u *Updater) replace(fileURL string, m Manifest, install func(string) error) {
	path, err := u.download(fileURL, m)
	if err == nil {
		u.waitIdle(5 * time.Minute)
		// Recorded BEFORE the start: the installer's first act is to kill
		// this agent, which can come before anything written after it.
		u.noteRun(m.SHA256)
		err = install(path)
	}
	u.mu.Lock()
	u.busy = false
	if err != nil {
		u.last = Result{Current: u.Current, Latest: m.Version, Status: "failed", Error: err.Error()}
	}
	u.mu.Unlock()
	if err != nil {
		u.logf("update to %s failed: %v", m.Version, err)
		return
	}
	u.logf("installer for %s started; stopping so it can replace this agent", m.Version)
	if u.Quit != nil {
		u.Quit()
	}
}

// MaxRuns caps how often one installer file is run. After a good update the
// new agent reports the new version and never asks again. An agent still
// asking after MaxRuns has been given a release whose update file names a
// newer version than the program inside it; without the cap every PC would
// reinstall it every CheckEvery for ever. Below the cap, an installer that
// crashed once is simply tried again.
const MaxRuns = 3

// ranFile records the SHA-256 of the installer last started and how many
// times, as "<sha256> <count>".
const ranFile = "last-update.txt"

func (u *Updater) runs(sha string) int {
	b, err := os.ReadFile(filepath.Join(u.Dir, ranFile))
	if err != nil {
		return 0
	}
	var got string
	var n int
	if _, err := fmt.Sscan(string(b), &got, &n); err != nil || !strings.EqualFold(got, sha) {
		return 0
	}
	return n
}

func (u *Updater) noteRun(sha string) {
	line := fmt.Sprintf("%s %d\n", strings.ToLower(sha), u.runs(sha)+1)
	if err := os.WriteFile(filepath.Join(u.Dir, ranFile), []byte(line), 0o644); err != nil {
		u.logf("cannot record the update run: %v", err)
	}
}

// download saves the installer and checks it against the signed size and
// SHA-256. Older downloads are removed first, so the folder holds one file.
func (u *Updater) download(fileURL string, m Manifest) (string, error) {
	if err := os.MkdirAll(u.Dir, 0o755); err != nil {
		return "", err
	}
	if old, _ := filepath.Glob(filepath.Join(u.Dir, "printbridge-setup-*.exe")); len(old) > 0 {
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
	resp, err := u.client().Get(fileURL)
	if err != nil {
		return "", fmt.Errorf("cannot download %s: %w", fileURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cannot download %s: %s", fileURL, resp.Status)
	}

	path := filepath.Join(u.Dir, "printbridge-setup-"+m.Version+".exe")
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, m.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != m.Size {
		err = fmt.Errorf("the installer is %d bytes, the update file says %d", n, m.Size)
	}
	if err == nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), m.SHA256) {
		err = errors.New("the installer does not match the signed SHA-256")
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (u *Updater) waitIdle(max time.Duration) {
	if u.Idle == nil {
		return
	}
	deadline := time.Now().Add(max)
	for !u.Idle() && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
	}
}

func (u *Updater) logf(format string, args ...interface{}) {
	if u.Logf != nil {
		u.Logf(format, args...)
	}
}
