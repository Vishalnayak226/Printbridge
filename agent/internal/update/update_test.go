package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type release struct {
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	installer []byte
	manifest  Manifest
}

func newRelease(t *testing.T, version string) *release {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &release{pub: pub, priv: priv, installer: []byte("MZ pretend installer " + version)}
	sum := sha256.Sum256(r.installer)
	r.manifest = Manifest{Product: "PrintBridge", Version: version, File: "printbridge-setup.exe",
		Size: int64(len(r.installer)), SHA256: hex.EncodeToString(sum[:])}
	Sign(priv, &r.manifest)
	return r
}

// serve hosts the update file and installer the way the ERP does.
func (r *release) serve(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		switch req.URL.Path {
		case DefaultPath:
			_ = json.NewEncoder(w).Encode(r.manifest)
		case "/downloads/printbridge-setup.exe":
			_, _ = w.Write(r.installer)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

type installed struct {
	path string
	data []byte
	quit chan struct{}
}

func newUpdater(t *testing.T, key ed25519.PublicKey, current string, got *installed) *Updater {
	got.quit = make(chan struct{}, 1)
	return &Updater{
		Current: current,
		Key:     key,
		Dir:     t.TempDir(),
		Idle:    func() bool { return true },
		Quit:    func() { got.quit <- struct{}{} },
		Install: func(path string) error {
			got.path = path
			data, err := os.ReadFile(path)
			got.data = data
			return err
		},
	}
}

func waitQuit(t *testing.T, got *installed) {
	t.Helper()
	select {
	case <-got.quit:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent was not stopped after the installer started")
	}
}

func TestNewerReleaseIsDownloadedVerifiedAndInstalled(t *testing.T) {
	r := newRelease(t, "0.3.0")
	srv, _ := r.serve(t)
	var got installed
	u := newUpdater(t, r.pub, "0.2.0", &got)

	res := u.Check(srv.URL, "")
	if res.Status != "updating" || res.Latest != "0.3.0" {
		t.Fatalf("Check = %+v, want updating to 0.3.0", res)
	}
	waitQuit(t, &got)
	if string(got.data) != string(r.installer) {
		t.Fatalf("installed %q, want the signed installer", got.data)
	}
	if filepath.Dir(got.path) != u.Dir {
		t.Fatalf("installer saved at %s, want inside %s", got.path, u.Dir)
	}
}

// TestMislabelledReleaseRunsAtMostMaxRuns: an update file naming a newer
// version than the program inside it looks newer again after every install.
// It runs MaxRuns times, then it is refused - not reinstalled every ten
// minutes for ever. A corrected release (another file) still installs.
func TestMislabelledReleaseRunsAtMostMaxRuns(t *testing.T) {
	r := newRelease(t, "0.3.1")
	srv, _ := r.serve(t)
	var got installed
	u := newUpdater(t, r.pub, "0.3.0", &got) // the "update" leaves it at 0.3.0
	runs := 0
	install := u.Install
	u.Install = func(p string) error { runs++; return install(p) }
	nextPageLoad := func() Result {
		u.mu.Lock()
		u.checked = time.Time{} // ten minutes later
		u.mu.Unlock()
		return u.Check(srv.URL, "")
	}

	for i := 1; i <= MaxRuns+2; i++ {
		res := nextPageLoad()
		if i <= MaxRuns {
			if res.Status != "updating" {
				t.Fatalf("check %d: %+v, want updating", i, res)
			}
			waitQuit(t, &got)
			continue
		}
		if res.Status != "failed" || !strings.Contains(res.Error, "already ran") {
			t.Fatalf("check %d: %+v, want failed: already ran", i, res)
		}
	}
	if runs != MaxRuns {
		t.Fatalf("the installer ran %d times, want %d", runs, MaxRuns)
	}

	r.installer = []byte("MZ corrected installer 0.3.1")
	sum := sha256.Sum256(r.installer)
	r.manifest.Size, r.manifest.SHA256 = int64(len(r.installer)), hex.EncodeToString(sum[:])
	Sign(r.priv, &r.manifest)
	if res := nextPageLoad(); res.Status != "updating" {
		t.Fatalf("corrected release: %+v, want updating", res)
	}
	waitQuit(t, &got)
	if runs != MaxRuns+1 || string(got.data) != string(r.installer) {
		t.Fatalf("corrected release not installed (runs %d, data %q)", runs, got.data)
	}
}

func TestSameOrOlderReleaseIsLeftAlone(t *testing.T) {
	for _, current := range []string{"0.3.0", "0.10.0", "1.0"} {
		r := newRelease(t, "0.3.0")
		srv, _ := r.serve(t)
		var got installed
		u := newUpdater(t, r.pub, current, &got)
		if res := u.Check(srv.URL, ""); res.Status != "current" {
			t.Fatalf("running %s, offered 0.3.0: Check = %+v, want current", current, res)
		}
		if got.path != "" {
			t.Fatalf("running %s: installer started for an older release", current)
		}
	}
}

func TestTamperedUpdatesAreRefused(t *testing.T) {
	cases := map[string]func(r *release){
		"installer changed after signing": func(r *release) { r.installer = []byte("MZ evil installer 0.3.") },
		"version raised after signing":    func(r *release) { r.manifest.Version = "9.9.9" },
		"signed by another key": func(r *release) {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			Sign(other, &r.manifest)
		},
		"file outside the folder": func(r *release) {
			r.manifest.File = "../evil.exe"
			Sign(r.priv, &r.manifest)
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRelease(t, "0.3.0")
			tamper(r)
			srv, _ := r.serve(t)
			var got installed
			u := newUpdater(t, r.pub, "0.2.0", &got)
			res := u.Check(srv.URL, "")
			if res.Status == "updating" {
				// The installer is checked after download, off this call.
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					u.mu.Lock()
					busy, last := u.busy, u.last
					u.mu.Unlock()
					if !busy {
						res = last
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			if res.Status != "failed" || got.path != "" {
				t.Fatalf("Check = %+v, installed %q; want failed and nothing installed", res, got.path)
			}
			if left, _ := filepath.Glob(filepath.Join(u.Dir, "*.exe")); len(left) != 0 {
				t.Fatalf("a refused download was left on disk: %v", left)
			}
		})
	}
}

func TestBuildWithoutKeyNeverUpdates(t *testing.T) {
	r := newRelease(t, "0.3.0")
	srv, hits := r.serve(t)
	var got installed
	u := newUpdater(t, nil, "0.2.0", &got)
	if res := u.Check(srv.URL, ""); res.Status != "off" {
		t.Fatalf("Check = %+v, want off", res)
	}
	if hits.Load() != 0 {
		t.Fatal("a build without the release key fetched the update file")
	}
}

func TestChecksAreRateLimited(t *testing.T) {
	r := newRelease(t, "0.3.0")
	srv, hits := r.serve(t)
	var got installed
	u := newUpdater(t, r.pub, "0.3.0", &got)
	for i := 0; i < 5; i++ {
		if res := u.Check(srv.URL, ""); res.Status != "current" {
			t.Fatalf("call %d: Check = %+v", i, res)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("five pages asking fetched the update file %d times, want 1", n)
	}
}

func TestUpdateWaitsForPrintsToFinish(t *testing.T) {
	r := newRelease(t, "0.3.0")
	srv, _ := r.serve(t)
	var got installed
	u := newUpdater(t, r.pub, "0.2.0", &got)
	var printing atomic.Bool
	printing.Store(true)
	var startedWhilePrinting atomic.Bool
	install := u.Install
	u.Install = func(path string) error {
		startedWhilePrinting.Store(printing.Load())
		return install(path)
	}
	u.Idle = func() bool { return !printing.Load() }

	u.Check(srv.URL, "")
	time.Sleep(700 * time.Millisecond)
	printing.Store(false)
	waitQuit(t, &got)
	if startedWhilePrinting.Load() {
		t.Fatal("the installer started while a print was running")
	}
}

func TestManifestURLStaysOnThePagesSite(t *testing.T) {
	good := map[string]string{
		"":                    "https://app.example.com/downloads/printbridge-update.json",
		"/pb/update.json":     "https://app.example.com/pb/update.json",
		"/pb/update.json?v=2": "https://app.example.com/pb/update.json?v=2",
	}
	for path, want := range good {
		u, err := ManifestURL("https://app.example.com", path)
		if err != nil || u.String() != want {
			t.Errorf("ManifestURL(%q) = %v, %v; want %s", path, u, err, want)
		}
	}
	for _, path := range []string{"https://evil.example/u.json", "//evil.example/u.json", `\\evil\u.json`, "relative.json", "file:///c:/x.json"} {
		if u, err := ManifestURL("https://app.example.com", path); err == nil {
			t.Errorf("ManifestURL(%q) = %v; want refused", path, u)
		}
	}
	if _, err := ManifestURL("null", ""); err == nil {
		t.Error("a page with no origin was given an update address")
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.3.0", "0.2.0", true},
		{"0.10.0", "0.9.9", true},
		{"1.0", "0.99.99", true},
		{"0.3.0", "0.3.0", false},
		{"0.3", "0.3.0", false},
		{"0.2.9", "0.3.0", false},
		{"0.3.0-beta", "0.2.0", false},
		{"", "0.2.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestReleaseKeyFromBuildFlag(t *testing.T) {
	old := releaseKey
	t.Cleanup(func() { releaseKey = old })
	pub, _, _ := ed25519.GenerateKey(rand.Reader)

	releaseKey = ""
	if ReleaseKey() != nil {
		t.Fatal("an empty build flag gave a key")
	}
	releaseKey = "not base64!"
	if ReleaseKey() != nil {
		t.Fatal("a broken build flag gave a key")
	}
	releaseKey = " " + base64.StdEncoding.EncodeToString(pub) + "\r\n"
	if !ReleaseKey().Equal(pub) {
		t.Fatal("the build flag's key was not read back")
	}
}
