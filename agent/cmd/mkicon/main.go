// Command mkicon draws the PrintBridge logo and writes every file that
// carries it. It is a developer tool, run when the logo changes; its outputs
// are committed, so a normal build never needs it.
//
//	go run ./cmd/mkicon -ico %TEMP%\printbridge.ico \
//	    -syso %TEMP%\rsrc_windows_amd64.syso -preview %TEMP%\logo.png
//
// then copy the two files to installer\printbridge.ico and
// cmd\printbridge-agent\rsrc_windows_amd64.syso.
//
// Write to %TEMP% first, not straight into the project: on a machine with
// Windows Controlled Folder Access on, a freshly built program is refused
// write access under Documents\, and Windows reports that as "The system
// cannot find the file specified" - which sends you looking for a path bug
// that does not exist.
//
// Outputs:
//
//	.ico   for the installer and uninstaller (NSIS reads it directly)
//	.syso  a Windows resource object the Go linker picks up automatically:
//	       it gives printbridge-agent.exe its icon (Explorer, Task Manager,
//	       Startup apps, the Start menu shortcut) and a DPI-awareness
//	       manifest so the tray icon is drawn crisply at 125%/150% scaling
//	       instead of being blown up from 16px and blurred
//
// Drawn in code rather than in an image editor so the logo can be adjusted
// and regenerated without any design tool, and so it stays dependency-free:
// shapes are signed-distance tests, anti-aliased by supersampling.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
)

// Palette, taken from the ERP's own theme (public/styles.css): the light-mode
// --primary-color #44546a and dark-mode #6b82a8, so the agent reads as part of
// the same product.
var (
	bgTop    = rgb(0x7a, 0x90, 0xb8)
	bgBottom = rgb(0x44, 0x54, 0x6a)
	white    = rgb(0xff, 0xff, 0xff)
	slot     = rgb(0x2b, 0x36, 0x46)
	ink      = rgb(0x9a, 0xab, 0xc6)
	ready    = rgb(0x34, 0xd3, 0x99)
)

type col struct{ r, g, b float64 }

func rgb(r, g, b uint8) col { return col{float64(r) / 255, float64(g) / 255, float64(b) / 255} }

func mix(a, b col, t float64) col {
	return col{a.r + (b.r-a.r)*t, a.g + (b.g-a.g)*t, a.b + (b.b-a.b)*t}
}

// sdRoundBox is the signed distance from (px,py) to a rounded rectangle given
// by its corners and radius; negative inside.
func sdRoundBox(px, py, x0, y0, x1, y1, r float64) float64 {
	cx, cy := (x0+x1)/2, (y0+y1)/2
	hw, hh := (x1-x0)/2, (y1-y0)/2
	qx := math.Abs(px-cx) - (hw - r)
	qy := math.Abs(py-cy) - (hh - r)
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

// shade returns the colour at design coordinate (u,v) on a 256-unit canvas,
// and whether the point is inside the icon at all.
//
// Small icons drop the paper lines and the status light: at 16px they are
// sub-pixel, and rather than reading as detail they muddy the printer's
// silhouette - which is the one thing a 16px tray icon has to get across.
func shade(u, v float64, small bool) (col, bool) {
	// Background tile. Windows 11 rounds its own icons at roughly 22%.
	if sdRoundBox(u, v, 0, 0, 256, 256, 56) > 0 {
		return col{}, false
	}
	c := mix(bgTop, bgBottom, v/256)

	in := func(x0, y0, x1, y1, r float64) bool { return sdRoundBox(u, v, x0, y0, x1, y1, r) <= 0 }

	if small {
		// Chunkier geometry: every edge lands on a whole pixel at 16px.
		if in(80, 32, 176, 96, 12) {
			c = white // paper going in
		}
		if in(32, 80, 224, 176, 32) {
			c = white // body
		}
		if in(64, 136, 192, 160, 8) {
			c = slot
		}
		if in(80, 144, 176, 224, 12) {
			c = white // paper coming out
		}
		return c, true
	}

	if in(76, 36, 180, 96, 10) {
		c = white // paper going in
	}
	if in(36, 84, 220, 176, 28) {
		c = white // body
	}
	if in(64, 140, 192, 156, 8) {
		c = slot // where the paper comes out
	}
	if in(76, 148, 180, 222, 10) {
		c = white // paper coming out
	}
	for _, y := range []float64{170, 186, 202} {
		if in(96, y, 160, y+7, 3.5) {
			c = ink // printed lines
		}
	}
	if math.Hypot(u-192, v-112) <= 10 {
		c = ready // "ready" light
	}
	return c, true
}

// render draws the logo at size x size pixels, anti-aliased by averaging an
// ss x ss grid of samples per pixel.
func render(size int) *image.NRGBA { return renderPadded(size, 0) }

// macPadding is the empty margin Apple's icon grid leaves around the tile:
// on a 1024px canvas the rounded square is 824px, 100px in from each edge.
// A Mac icon drawn edge to edge looks noticeably too big next to every other
// app in the Dock and Finder.
const macPadding = 100.0 / 1024.0

// renderPadded draws the logo inside a transparent margin of pad (a fraction
// of the canvas on each side).
func renderPadded(size int, pad float64) *image.NRGBA {
	// The simplified small-size artwork is chosen by the size of the tile
	// itself, not the canvas: a padded 32px Mac icon is a 26px tile.
	small := float64(size)*(1-2*pad) <= 24
	ss := 8
	if size >= 128 {
		ss = 4
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	n := float64(ss * ss)
	toDesign := func(px float64) float64 {
		return (px/float64(size) - pad) / (1 - 2*pad) * 256
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var r, g, b, a float64
			for j := 0; j < ss; j++ {
				for i := 0; i < ss; i++ {
					// Points in the margin map outside 0..256, where shade()
					// reports nothing - so the margin stays transparent.
					u := toDesign(float64(x) + (float64(i)+0.5)/float64(ss))
					v := toDesign(float64(y) + (float64(j)+0.5)/float64(ss))
					if c, ok := shade(u, v, small); ok {
						r += c.r
						g += c.g
						b += c.b
						a++
					}
				}
			}
			if a == 0 {
				continue
			}
			// Average only over covered samples so edge pixels keep their
			// true colour and fade through alpha, rather than darkening.
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(math.Round(r / a * 255)),
				G: uint8(math.Round(g / a * 255)),
				B: uint8(math.Round(b / a * 255)),
				A: uint8(math.Round(a / n * 255)),
			})
		}
	}
	return img
}

// iconSizes covers the tray at every common scaling (16/20/24/32), Explorer
// views (48/64) and the large and jumbo views (128/256).
var iconSizes = []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

// iconImage encodes one ICO image. Sizes below 256 are stored as 32-bit DIBs,
// which every Windows icon API accepts; 256 is stored as PNG, the only
// practical form at that size and supported everywhere since Vista.
func iconImage(img *image.NRGBA) []byte {
	size := img.Bounds().Dx()
	if size >= 256 {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			log.Fatal(err)
		}
		return buf.Bytes()
	}

	maskStride := ((size + 31) / 32) * 4
	var buf bytes.Buffer
	// BITMAPINFOHEADER. Height is doubled: an icon DIB is the colour image
	// followed by a 1-bit transparency mask of the same size.
	binary.Write(&buf, binary.LittleEndian, struct {
		Size                   uint32
		Width, Height          int32
		Planes, BitCount       uint16
		Compression, SizeImage uint32
		XPels, YPels           int32
		ClrUsed, ClrImportant  uint32
	}{40, int32(size), int32(size * 2), 1, 32, 0, uint32(size*size*4 + maskStride*size), 0, 0, 0, 0})

	// Pixels bottom-up, BGRA, straight (non-premultiplied) alpha.
	for y := size - 1; y >= 0; y-- {
		for x := 0; x < size; x++ {
			c := img.NRGBAAt(x, y)
			buf.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	// AND mask, bottom-up: 1 marks fully transparent, for anything that
	// ignores the alpha channel.
	for y := size - 1; y >= 0; y-- {
		row := make([]byte, maskStride)
		for x := 0; x < size; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		buf.Write(row)
	}
	return buf.Bytes()
}

type iconEntry struct {
	size int
	data []byte
}

// writeICO assembles a .ico file: ICONDIR, then one ICONDIRENTRY per image,
// then the image data.
func writeICO(entries []iconEntry) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, [3]uint16{0, 1, uint16(len(entries))})
	offset := 6 + 16*len(entries)
	for _, e := range entries {
		dim := byte(e.size)
		if e.size >= 256 {
			dim = 0 // 0 means 256 in the directory
		}
		buf.Write([]byte{dim, dim, 0, 0})
		binary.Write(&buf, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&buf, binary.LittleEndian, []uint32{uint32(len(e.data)), uint32(offset)})
		offset += len(e.data)
	}
	for _, e := range entries {
		buf.Write(e.data)
	}
	return buf.Bytes()
}

// groupIcon builds an RT_GROUP_ICON resource: the ICO directory again, but
// each entry names an RT_ICON resource id instead of a file offset.
func groupIcon(entries []iconEntry, firstID int) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, [3]uint16{0, 1, uint16(len(entries))})
	for i, e := range entries {
		dim := byte(e.size)
		if e.size >= 256 {
			dim = 0
		}
		buf.Write([]byte{dim, dim, 0, 0})
		binary.Write(&buf, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&buf, binary.LittleEndian, uint32(len(e.data)))
		binary.Write(&buf, binary.LittleEndian, uint16(firstID+i))
	}
	return buf.Bytes()
}

// manifest makes the process DPI-aware. Without it Windows hands the agent a
// 16px icon size at every scaling factor and stretches the result, so the
// tray icon comes out blurred on any modern laptop.
const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="PrintBridge.Agent" version="1.0.0.0" processorArchitecture="amd64"/>
  <description>PrintBridge silent printing agent</description>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
`

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtManifest  = 24
	langEnUS    = 0x0409
)

type resource struct {
	typ, id uint16
	data    []byte
}

// writeSyso writes a COFF object containing a single .rsrc section. The Go
// linker merges any *.syso file in the main package's directory into the
// executable, which is how the icon and manifest get in with no external
// resource compiler.
//
// Layout of the section, in order: the three-level resource directory tree
// (type -> id -> language), the IMAGE_RESOURCE_DATA_ENTRY records, then the
// raw data. Each data entry holds an RVA, which is only known at link time,
// so each gets an ADDR32NB relocation against the section symbol; the field
// itself carries the offset within the section, which the linker adds to.
func writeSyso(resources []resource) []byte {
	// Group by type, types ascending (the loader binary-searches them).
	var types []uint16
	byType := map[uint16][]resource{}
	for _, r := range resources {
		if _, ok := byType[r.typ]; !ok {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}
	for i := range types {
		for j := i + 1; j < len(types); j++ {
			if types[j] < types[i] {
				types[i], types[j] = types[j], types[i]
			}
		}
	}

	const dirSize, entSize, dataEntSize = 16, 8, 16

	// Pass 1: compute offsets.
	off := dirSize + entSize*len(types) // root
	typeDirOff := map[uint16]int{}
	for _, t := range types {
		typeDirOff[t] = off
		off += dirSize + entSize*len(byType[t])
	}
	langDirOff := make([]int, 0, len(resources))
	order := make([]resource, 0, len(resources))
	for _, t := range types {
		for _, r := range byType[t] {
			langDirOff = append(langDirOff, off)
			order = append(order, r)
			off += dirSize + entSize
		}
	}
	dataEntOff := make([]int, len(order))
	for i := range order {
		dataEntOff[i] = off
		off += dataEntSize
	}
	dataOff := make([]int, len(order))
	for i, r := range order {
		off = (off + 7) &^ 7
		dataOff[i] = off
		off += len(r.data)
	}
	sectionSize := (off + 7) &^ 7

	sec := make([]byte, sectionSize)
	le := binary.LittleEndian
	putDir := func(at, n int) {
		// Characteristics, TimeDateStamp, Major/MinorVersion all zero;
		// all entries are numeric ids.
		le.PutUint16(sec[at+14:], uint16(n))
	}
	putEnt := func(at int, id uint32, target int, isDir bool) {
		le.PutUint32(sec[at:], id)
		v := uint32(target)
		if isDir {
			v |= 0x80000000
		}
		le.PutUint32(sec[at+4:], v)
	}

	// Root.
	putDir(0, len(types))
	for i, t := range types {
		putEnt(dirSize+entSize*i, uint32(t), typeDirOff[t], true)
	}
	// Type level -> id level.
	k := 0
	for _, t := range types {
		base := typeDirOff[t]
		putDir(base, len(byType[t]))
		for i, r := range byType[t] {
			putEnt(base+dirSize+entSize*i, uint32(r.id), langDirOff[k], true)
			k++
		}
	}
	// Id level -> language -> data entry; then the data entries and data.
	var relocs []uint32
	for i, r := range order {
		putDir(langDirOff[i], 1)
		putEnt(langDirOff[i]+dirSize, langEnUS, dataEntOff[i], false)

		e := dataEntOff[i]
		le.PutUint32(sec[e:], uint32(dataOff[i])) // relocated to an RVA
		le.PutUint32(sec[e+4:], uint32(len(r.data)))
		relocs = append(relocs, uint32(e))

		copy(sec[dataOff[i]:], r.data)
	}

	// COFF: file header, one section header, section data, relocations,
	// symbol table (one symbol: the section), empty string table.
	const fileHdr, secHdr, relocSize, symSize = 20, 40, 10, 18
	dataPtr := fileHdr + secHdr
	relocPtr := dataPtr + len(sec)
	symPtr := relocPtr + relocSize*len(relocs)

	var out bytes.Buffer
	binary.Write(&out, le, struct {
		Machine              uint16
		NumberOfSections     uint16
		TimeDateStamp        uint32
		PointerToSymbolTable uint32
		NumberOfSymbols      uint32
		SizeOfOptionalHeader uint16
		Characteristics      uint16
	}{0x8664, 1, 0, uint32(symPtr), 1, 0, 0})

	var name [8]byte
	copy(name[:], ".rsrc")
	binary.Write(&out, le, struct {
		Name                 [8]byte
		VirtualSize          uint32
		VirtualAddress       uint32
		SizeOfRawData        uint32
		PointerToRawData     uint32
		PointerToRelocations uint32
		PointerToLinenumbers uint32
		NumberOfRelocations  uint16
		NumberOfLinenumbers  uint16
		Characteristics      uint32
	}{name, 0, 0, uint32(len(sec)), uint32(dataPtr), uint32(relocPtr), 0, uint16(len(relocs)), 0,
		0x40000040}) // INITIALIZED_DATA | MEM_READ

	out.Write(sec)

	const imageRelAMD64Addr32NB = 3
	for _, r := range relocs {
		binary.Write(&out, le, r)         // VirtualAddress (offset in section)
		binary.Write(&out, le, uint32(0)) // SymbolTableIndex: the section symbol
		binary.Write(&out, le, uint16(imageRelAMD64Addr32NB))
	}

	binary.Write(&out, le, struct {
		Name               [8]byte
		Value              uint32
		SectionNumber      int16
		Type               uint16
		StorageClass       uint8
		NumberOfAuxSymbols uint8
	}{name, 0, 1, 0, 3, 0}) // IMAGE_SYM_CLASS_STATIC

	binary.Write(&out, le, uint32(4)) // string table: just its own size
	return out.Bytes()
}

// previewSheet lays every size out on a dark and a light strip, roughly as
// it will appear on each kind of taskbar, for checking by eye.
func previewSheet(imgs map[int]*image.NRGBA) *image.NRGBA {
	sizes := []int{16, 20, 24, 32, 48, 64, 128, 256}
	pad := 24
	w := pad
	for _, s := range sizes {
		w += s + pad
	}
	h := (256 + 2*pad) * 2
	sheet := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		bg := color.NRGBA{0x20, 0x20, 0x20, 0xff} // Windows 11 dark taskbar
		if y >= h/2 {
			bg = color.NRGBA{0xf3, 0xf3, 0xf3, 0xff} // light taskbar
		}
		for x := 0; x < w; x++ {
			sheet.SetNRGBA(x, y, bg)
		}
	}
	for half := 0; half < 2; half++ {
		x := pad
		for _, s := range sizes {
			img := imgs[s]
			oy := half*(h/2) + pad + (256-s)/2
			for yy := 0; yy < s; yy++ {
				for xx := 0; xx < s; xx++ {
					src := img.NRGBAAt(xx, yy)
					if src.A == 0 {
						continue
					}
					dst := sheet.NRGBAAt(x+xx, oy+yy)
					a := float64(src.A) / 255
					sheet.SetNRGBA(x+xx, oy+yy, color.NRGBA{
						R: uint8(float64(src.R)*a + float64(dst.R)*(1-a)),
						G: uint8(float64(src.G)*a + float64(dst.G)*(1-a)),
						B: uint8(float64(src.B)*a + float64(dst.B)*(1-a)),
						A: 0xff,
					})
				}
			}
			x += s + pad
		}
	}
	return sheet
}

func main() {
	icoPath := flag.String("ico", "", "write the .ico here")
	sysoPath := flag.String("syso", "", "write the Windows resource object here")
	previewPath := flag.String("preview", "", "write a PNG preview sheet here")
	icnsPath := flag.String("icns", "", "write the macOS .icns here")
	flag.Parse()

	imgs := map[int]*image.NRGBA{}
	var entries []iconEntry
	for _, s := range iconSizes {
		img := render(s)
		imgs[s] = img
		entries = append(entries, iconEntry{s, iconImage(img)})
	}

	if *icoPath != "" {
		if err := os.WriteFile(*icoPath, writeICO(entries), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", *icoPath)
	}

	if *sysoPath != "" {
		const firstIconID = 1
		var res []resource
		for i, e := range entries {
			res = append(res, resource{rtIcon, uint16(firstIconID + i), e.data})
		}
		// Group id 1: Explorer shows the first icon group as the .exe's icon,
		// and the tray loads it by this id.
		res = append(res, resource{rtGroupIcon, 1, groupIcon(entries, firstIconID)})
		res = append(res, resource{rtManifest, 1, []byte(manifest)})
		if err := os.WriteFile(*sysoPath, writeSyso(res), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", *sysoPath)
	}

	if *icnsPath != "" {
		if err := os.WriteFile(*icnsPath, writeICNS(), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", *icnsPath)
	}

	if *previewPath != "" {
		f, err := os.Create(*previewPath)
		if err != nil {
			log.Fatal(err)
		}
		if err := png.Encode(f, previewSheet(imgs)); err != nil {
			log.Fatal(err)
		}
		f.Close()
		fmt.Println("wrote", *previewPath)
	}
}

// writeICNS assembles a macOS .icns file. Every entry is a PNG, which macOS
// has accepted in .icns since 10.7; older raw formats are not needed.
//
// Each size is listed twice where macOS asks for a retina ("@2x") variant:
// ic11 is 16pt at 2x (32px), ic12 32pt at 2x (64px), and so on.
func writeICNS() []byte {
	type entry struct {
		kind string
		px   int
	}
	entries := []entry{
		{"icp4", 16}, {"ic11", 32}, {"icp5", 32}, {"ic12", 64},
		{"ic07", 128}, {"ic13", 256}, {"ic08", 256}, {"ic14", 512},
		{"ic09", 512}, {"ic10", 1024},
	}
	cache := map[int][]byte{}
	var body bytes.Buffer
	for _, e := range entries {
		data, ok := cache[e.px]
		if !ok {
			var buf bytes.Buffer
			if err := png.Encode(&buf, renderPadded(e.px, macPadding)); err != nil {
				log.Fatal(err)
			}
			data = buf.Bytes()
			cache[e.px] = data
		}
		body.WriteString(e.kind)
		binary.Write(&body, binary.BigEndian, uint32(8+len(data)))
		body.Write(data)
	}
	var out bytes.Buffer
	out.WriteString("icns")
	binary.Write(&out, binary.BigEndian, uint32(8+body.Len()))
	out.Write(body.Bytes())
	return out.Bytes()
}
