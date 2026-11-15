// Command mkmacapp packages the macOS build of PrintBridge as PrintBridge.app,
// zipped, ready to send to a client. It runs on any OS - it is how the macOS
// installer gets built on the Windows machine this project is developed on.
//
//	go run ./cmd/mkmacapp -amd64 agent-amd64 -arm64 agent-arm64 \
//	    -icns PrintBridge.icns -url https://erp.client.com -out client-mac.zip
//
// What it does that would normally need a Mac:
//
//   - Combines the Intel and Apple Silicon builds into one universal binary
//     (Apple's `lipo` does this on a Mac). The format is a short big-endian
//     header listing each slice followed by the slices, page-aligned; the
//     result is read back with Go's own Mach-O parser before it is used.
//   - Writes the zip with the program marked executable. A zip made by the
//     usual Windows tools loses that bit, and the Mac then refuses to open
//     the app with no useful explanation.
//
// It does NOT sign or notarise the app - that needs an Apple Developer
// account. The Apple Silicon slice carries the ad-hoc signature Go's linker
// adds automatically (without which an M-series Mac will not run it at all);
// the tool checks it is there and refuses to continue if it is not.
package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/xml"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	loadCmdCodeSignature = 0x1d // LC_CODE_SIGNATURE
	loadCmdBuildVersion  = 0x32 // LC_BUILD_VERSION
)

type slice struct {
	name  string
	data  []byte
	cpu   macho.Cpu
	sub   uint32
	align uint32 // log2
}

func readSlice(path, name string) slice {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("%s: %v", name, err)
	}
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		log.Fatalf("%s: not a Mach-O executable: %v", name, err)
	}
	s := slice{name: name, data: data, cpu: f.Cpu, sub: f.SubCpu, align: 12}
	if f.Cpu == macho.CpuArm64 {
		s.align = 14 // 16KB pages on Apple Silicon, as lipo uses
	}
	return s
}

// hasLoadCommand reports whether a Mach-O contains a given load command.
func hasLoadCommand(data []byte, cmd uint32) bool {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) >= 4 && f.ByteOrder.Uint32(raw[:4]) == cmd {
			return true
		}
	}
	return false
}

// minimumMacOS reads the minimum macOS version the Go linker recorded in the
// binary, so Info.plist states the truth rather than a guess that goes stale
// with each Go release.
func minimumMacOS(data []byte) string {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return "12.0"
	}
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) >= 16 && f.ByteOrder.Uint32(raw[:4]) == loadCmdBuildVersion {
			v := f.ByteOrder.Uint32(raw[12:16]) // minos, encoded xxxx.yy.zz
			return fmt.Sprintf("%d.%d", v>>16, (v>>8)&0xff)
		}
	}
	return "12.0"
}

// universal builds a fat Mach-O from the slices.
func universal(slices []slice) []byte {
	const fatMagic = 0xCAFEBABE
	headerSize := 8 + 20*len(slices)

	offsets := make([]uint32, len(slices))
	off := uint32(headerSize)
	for i, s := range slices {
		a := uint32(1) << s.align
		off = (off + a - 1) &^ (a - 1)
		offsets[i] = off
		off += uint32(len(s.data))
	}

	out := make([]byte, off)
	be := binary.BigEndian
	be.PutUint32(out[0:], fatMagic)
	be.PutUint32(out[4:], uint32(len(slices)))
	for i, s := range slices {
		h := out[8+20*i:]
		be.PutUint32(h[0:], uint32(s.cpu))
		be.PutUint32(h[4:], s.sub)
		be.PutUint32(h[8:], offsets[i])
		be.PutUint32(h[12:], uint32(len(s.data)))
		be.PutUint32(h[16:], s.align)
		copy(out[offsets[i]:], s.data)
	}
	return out
}

// verifyUniversal reads the result back with Go's own parser.
func verifyUniversal(fat []byte, want []slice) {
	ff, err := macho.NewFatFile(bytes.NewReader(fat))
	if err != nil {
		log.Fatalf("universal binary does not parse: %v", err)
	}
	if len(ff.Arches) != len(want) {
		log.Fatalf("universal binary has %d slices, want %d", len(ff.Arches), len(want))
	}
	for i, a := range ff.Arches {
		if a.Cpu != want[i].cpu {
			log.Fatalf("slice %d is %v, want %v", i, a.Cpu, want[i].cpu)
		}
	}
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// infoPlist describes the app to macOS.
//
// LSUIElement keeps it out of the Dock: it is an installer and a status
// window, not an app anyone works in, and a Dock icon that appears for a
// second while a dialog opens looks like something crashed.
func infoPlist(version, minOS string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>PrintBridge</string>
	<key>CFBundleDisplayName</key>
	<string>PrintBridge</string>
	<key>CFBundleIdentifier</key>
	<string>com.printbridge.app</string>
	<key>CFBundleExecutable</key>
	<string>printbridge-agent</string>
	<key>CFBundleIconFile</key>
	<string>PrintBridge</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleShortVersionString</key>
	<string>` + esc(version) + `</string>
	<key>CFBundleVersion</key>
	<string>` + esc(version) + `</string>
	<key>LSMinimumSystemVersion</key>
	<string>` + esc(minOS) + `</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
`)
}

func readMe(minOS, origin string) string {
	target := "your ERP"
	if origin != "" {
		target = origin
	}
	return `How to set up PrintBridge on this Mac
=====================================

PrintBridge lets ` + target + ` print straight to
your printers, without a print window each time.

1. Double-click "PrintBridge".

2. Your Mac may say PrintBridge "cannot be opened" or that Apple
   "could not verify" it. That is expected the first time. To allow it:

     - Click "Done" (or "OK") to close the message.
     - Open the Apple menu, then System Settings, then Privacy & Security.
     - Scroll down. Next to "PrintBridge was blocked", click "Open Anyway".
     - Type your Mac password if asked, and click "Open Anyway" again.

3. A message says "PrintBridge is installed and running". That's it.

PrintBridge now starts by itself whenever you log in. To check on it,
or to remove it, double-click PrintBridge again.

If your Mac says PrintBridge "is damaged"
-----------------------------------------
Open Terminal (Applications, then Utilities, then Terminal). Type
xattr -cr followed by a space, drag PrintBridge into the Terminal
window, and press Return. Then double-click PrintBridge again.

Needs macOS ` + minOS + ` or later.
`
}

type zipFile struct {
	name string
	data []byte
	mode os.FileMode
}

func writeZip(path string, files []zipFile) error {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now()

	seenDirs := map[string]bool{}
	addDir := func(dir string) error {
		if dir == "" || dir == "." || seenDirs[dir] {
			return nil
		}
		seenDirs[dir] = true
		h := &zip.FileHeader{Name: dir + "/", Modified: now}
		h.SetMode(os.ModeDir | 0o755)
		_, err := zw.CreateHeader(h)
		return err
	}

	for _, f := range files {
		// Parent directories first, so every unzip tool recreates them with
		// sane permissions.
		parts := strings.Split(f.name, "/")
		for i := 1; i < len(parts); i++ {
			if err := addDir(strings.Join(parts[:i], "/")); err != nil {
				return err
			}
		}
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: now}
		// SetMode records Unix permissions and marks the entry as made on
		// Unix, which is what makes macOS keep the executable bit.
		h.SetMode(f.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := w.Write(f.data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func main() {
	amd64 := flag.String("amd64", "", "macOS Intel build of printbridge-agent")
	arm64 := flag.String("arm64", "", "macOS Apple Silicon build of printbridge-agent")
	icns := flag.String("icns", "", "PrintBridge.icns")
	origin := flag.String("url", "", "the ERP address this installer enables")
	cert := flag.String("cert", "", "optional certificate to pin")
	version := flag.String("version", "0.1.0", "version string")
	out := flag.String("out", "", "write the zip here")
	flag.Parse()

	if *amd64 == "" || *arm64 == "" || *icns == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}

	intel := readSlice(*amd64, "Intel build")
	silicon := readSlice(*arm64, "Apple Silicon build")
	if intel.cpu != macho.CpuAmd64 || silicon.cpu != macho.CpuArm64 {
		log.Fatalf("expected an amd64 and an arm64 build, got %v and %v", intel.cpu, silicon.cpu)
	}
	// Apple Silicon will not execute arm64 code with no signature at all.
	if !hasLoadCommand(silicon.data, loadCmdCodeSignature) {
		log.Fatal("the Apple Silicon build has no code signature; an M-series Mac would refuse to run it")
	}

	slices := []slice{intel, silicon}
	fat := universal(slices)
	verifyUniversal(fat, slices)
	minOS := minimumMacOS(silicon.data)

	icon, err := os.ReadFile(*icns)
	if err != nil {
		log.Fatal(err)
	}

	const app = "PrintBridge.app/Contents/"
	files := []zipFile{
		{app + "Info.plist", infoPlist(*version, minOS), 0o644},
		{app + "PkgInfo", []byte("APPL????"), 0o644},
		{app + "MacOS/printbridge-agent", fat, 0o755},
		{app + "Resources/PrintBridge.icns", icon, 0o644},
	}
	if *origin != "" {
		files = append(files, zipFile{app + "Resources/erp-url.txt", []byte(
			"# The ERP address allowed to print through PrintBridge.\n" + *origin + "\n"), 0o644})
	}
	if *cert != "" {
		data, err := os.ReadFile(*cert)
		if err != nil {
			log.Fatal(err)
		}
		files = append(files, zipFile{app + "Resources/trusted/" + filepath.Base(*cert), data, 0o644})
	}
	files = append(files, zipFile{"How to install PrintBridge.txt", []byte(readMe(minOS, *origin)), 0o644})

	if err := writeZip(*out, files); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s (universal: Intel + Apple Silicon, macOS %s+)\n", *out, minOS)
}
