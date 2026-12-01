package lnk

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// extraData reads the ExtraData blocks at off ([MS-SHLLINK] 2.5) to the
// terminal block (a size under 4, as YARA-X takes it), then the overlay.
func (p *parser) extraData(off int64) {
	list := obj.Part{Label: "extra data", Cells: []string{hexOff(off)}, Open: true, Right: []bool{false, false}}
	start := off
	n := 0
	defer func() {
		if n > 0 {
			list.Label = "extra data (" + plural(n, "block", "blocks") + ")"
			list.Range = obj.Range{Offset: start, Length: off - start}
			list.Cells = []string{hexOff(start), sizeText(off - start)}
			// The list goes before the terminal block and overlay rows.
			i := len(p.f.Parts)
			for i > 0 && (p.f.Parts[i-1].Label == "terminal block" || p.f.Parts[i-1].Label == "overlay") {
				i--
			}
			p.f.Parts = append(p.f.Parts[:i], append([]obj.Part{list}, p.f.Parts[i:]...)...)
		}
	}()
	for {
		bs, ok := p.u32(off)
		if !ok {
			p.f.Anomaly("no-terminal-block", min(off, p.size-1), "the ExtraData has no terminal block")
			return
		}
		if bs < 4 {
			p.f.Parts = append(p.f.Parts, obj.Part{Label: "terminal block", Cells: []string{hexOff(off), sizeText(4)}, Range: obj.Range{Offset: off, Length: 4}})
			p.overlay(off+4, true)
			return
		}
		if int64(bs) > p.size-off {
			// Not a block: the ExtraData ended with no terminal block and
			// what follows is appended data (a dropper's payload).
			// YARA-X then reports no overlay.
			p.f.Anomaly("no-terminal-block", off, "the ExtraData ends with no terminal block: %s follow, the first 4 read as a size of %d", sizeText(p.size-off), bs)
			p.overlay(off, false)
			return
		}
		blk := p.d[off : off+int64(bs)]
		row := obj.Part{Cells: []string{hexOff(off), sizeText(int64(bs))}, Range: obj.Range{Offset: off, Length: int64(bs)}}
		if bs < 8 {
			p.f.Anomaly("extra-block-size", off, "an ExtraData block of %d bytes has no signature", bs)
			row.Label = "block"
		} else {
			p.block(&row, off, blk)
		}
		if n < maxRows {
			list.Children = append(list.Children, row)
		}
		n++
		off += int64(bs)
	}
}

// fixed are the sizes [MS-SHLLINK] gives the blocks of one size.
var fixed = map[uint32]int{0xa0000001: 0x314, 0xa0000002: 0xcc, 0xa0000003: 0x60, 0xa0000004: 0xc, 0xa0000005: 0x10,
	0xa0000006: 0x314, 0xa0000007: 0x314, 0xa000000b: 0x1c}

// block decodes one ExtraData block (blk is all of it, at off).
func (p *parser) block(row *obj.Part, off int64, blk []byte) {
	sig := le.Uint32(blk[4:])
	name := blockNames[sig]
	if name == "" {
		name = fmt.Sprintf("block %#08x", sig)
		p.f.Anomaly("unknown-extra-block", off+4, "an ExtraData block with signature %#08x", sig)
	}
	row.Label = name
	loc := obj.L(off, int64(len(blk)), name)
	p.add("sb.lnk.extra_blocks", name, "", loc)
	if want, ok := fixed[sig]; ok && len(blk) != want {
		p.f.Anomaly("extra-block-size", off, "the %s block is %d bytes, not %d", name, len(blk), want)
		if len(blk) < want {
			row.Detail = "too short to read"
			return
		}
	}
	var detail []string
	switch sig {
	case 0xa0000001, 0xa0000006, 0xa0000007:
		ansi, uni := cstr(blk[8:268]), ""
		uni, _ = utf16z(blk[268:788])
		v := uni
		if v == "" {
			v = ansi
		}
		path := map[uint32]string{0xa0000001: "sb.lnk.environment_target", 0xa0000006: "sb.lnk.darwin_id", 0xa0000007: "sb.lnk.icon_environment"}[sig]
		p.text(path, v, loc)
		row.Path, row.Value = path, clip(v)
		detail = append(detail, v)
		if ansi != "" && uni != "" && ansi != uni {
			detail = append(detail, "ANSI "+ansi)
		}
		switch sig {
		case 0xa0000001:
			p.envTarget = v
		case 0xa0000007:
			p.iconEnv = v
		}
	case 0xa0000002:
		detail = p.console(off, blk)
	case 0xa0000003:
		p.trackers = append(p.trackers, tracker{off: off, data: blk[8:]})
		t := decodeTracker(blk[8:])
		detail = append(detail, "machine "+t.machine)
		if t.mac != "" {
			detail = append(detail, "MAC "+t.mac)
		}
		if t.when != "" {
			detail = append(detail, t.when)
		}
		for _, g := range [][2]string{{"droid volume", t.vol}, {"droid file", t.file}, {"birth volume", t.bvol}, {"birth file", t.bfile}} {
			row.Children = append(row.Children, obj.Part{Label: g[0], Detail: "{" + g[1] + "}"})
		}
	case 0xa0000004:
		cp := le.Uint32(blk[8:])
		p.codepage = cp
		v := strconv.FormatUint(uint64(cp), 10)
		p.add("sb.lnk.codepage", v, "", loc)
		row.Path, row.Value = "sb.lnk.codepage", v
		detail = append(detail, "code page "+v)
	case 0xa0000005:
		id, o := le.Uint32(blk[8:]), le.Uint32(blk[12:])
		v := specialFolders[id]
		if v == "" {
			v = fmt.Sprintf("CSIDL %#x", id)
		}
		p.add("sb.lnk.special_folder", v, "", loc)
		row.Path, row.Value = "sb.lnk.special_folder", v
		detail = append(detail, v, fmt.Sprintf("at ID list offset %#x", o))
	case 0xa000000b:
		g, o := guid(blk[8:24]), le.Uint32(blk[24:])
		v := knownFolders[g]
		if v == "" {
			v = "{" + g + "}"
		}
		p.add("sb.lnk.known_folder", v, "", loc)
		row.Path, row.Value = "sb.lnk.known_folder", v
		detail = append(detail, v, fmt.Sprintf("at ID list offset %#x", o))
	case 0xa0000008:
		v, _ := utf16z(blk[8:])
		p.text("sb.lnk.shim_layer", v, loc)
		row.Path, row.Value = "sb.lnk.shim_layer", clip(v)
		detail = append(detail, v)
	case 0xa0000009:
		row.Children = p.propertyStore(off+8, off+int64(len(blk)))
		detail = append(detail, plural(len(row.Children), "property", "properties"))
	case 0xa000000c:
		rows, path, _ := p.items(off+8, off+int64(len(blk)), "vista_id_list", false)
		row.Children = rows
		detail = append(detail, plural(len(rows), "item", "items"))
		if path != "" {
			detail = append(detail, path)
		}
	}
	row.Detail = strings.Join(detail, " · ")
}

// console reads a ConsoleDataBlock: the window, the buffer and the font.
func (p *parser) console(off int64, blk []byte) []string {
	fill := le.Uint16(blk[8:])
	face, _ := utf16z(blk[44:108])
	detail := []string{
		fmt.Sprintf("window %d×%d", le.Uint16(blk[16:]), le.Uint16(blk[18:])),
		fmt.Sprintf("buffer %d×%d", le.Uint16(blk[12:]), le.Uint16(blk[14:])),
	}
	if face != "" {
		p.text("sb.lnk.console.face_name", face, obj.L(off+44, 64, "face name"))
		detail = append(detail, fmt.Sprintf("font %s %d", face, le.Uint32(blk[32:])>>16))
	}
	detail = append(detail, fmt.Sprintf("colours %#02x", fill&0xff))
	if fill&0x0f == fill>>4&0x0f {
		p.f.Anomaly("console-text-hidden", off+8, "the console's text colour is its background colour (%#02x): what runs in it cannot be read", fill&0xff)
	}
	return detail
}

type tracker struct {
	off  int64
	data []byte // the block after its signature
}

type trackerInfo struct {
	version                uint32
	machine                string
	vol, file, bvol, bfile string
	mac, bmac, when, bwhen string
	ok                     bool
}

// decodeTracker reads a TrackerDataBlock's data as YARA-X does: the
// length and version, a 16-byte NetBIOS name, two droid ID pairs.
func decodeTracker(d []byte) trackerInfo {
	var t trackerInfo
	if len(d) < 88 {
		return t
	}
	t.ok = true
	t.version = le.Uint32(d[4:])
	t.machine = cstr(d[8:24])
	t.vol, t.file, t.bvol, t.bfile = guid(d[24:40]), guid(d[40:56]), guid(d[56:72]), guid(d[72:88])
	t.mac, t.when = uuid1(d[40:56])
	t.bmac, t.bwhen = uuid1(d[72:88])
	return t
}

// uuid1 reads a version 1 UUID (in its mixed-endian layout): the node
// (a MAC address) and the time it was made.
func uuid1(g []byte) (mac, when string) {
	hi := le.Uint16(g[6:])
	if hi>>12 != 1 {
		return "", ""
	}
	ts := uint64(hi&0x0fff)<<48 | uint64(le.Uint16(g[4:]))<<32 | uint64(le.Uint32(g))
	mac = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", g[10], g[11], g[12], g[13], g[14], g[15])
	sec := int64(ts/10_000_000) - 12219292800 //nolint:gosec // 60 bits of 100 ns
	if sec > 0 {
		when = evidence.StampTime(time.Unix(sec, int64(ts%10_000_000)*100)) //nolint:gosec // under 1e9
	}
	return mac, when
}

// emitTrackers records the tracker blocks' features. YARA-X keeps the
// last block's, so only that one is mirrored.
func (p *parser) emitTrackers() {
	for i, tr := range p.trackers {
		t := decodeTracker(tr.data)
		if !t.ok {
			p.f.Anomaly("tracker-truncated", tr.off, "the tracker block is too short for its fields")
			continue
		}
		loc := obj.L(tr.off, int64(len(tr.data))+8, "tracker")
		last := i == len(p.trackers)-1
		add := func(field, v string) {
			if last {
				p.mirrorText("tracker_data."+field, v, loc)
			} else {
				p.text("sb.lnk.tracker_data."+field, v, loc)
			}
		}
		add("version", strconv.FormatUint(uint64(t.version), 10))
		add("machine_id", t.machine)
		add("droid_volume_id", t.vol)
		add("droid_file_id", t.file)
		add("droid_birth_volume_id", t.bvol)
		add("droid_birth_file_id", t.bfile)
		p.add("sb.lnk.tracker.mac", t.mac, "", loc)
		p.add("sb.lnk.tracker.mac", t.bmac, "", loc)
	}
}

// propertyStore reads the serialized property storages in [off, end)
// ([MS-PROPSTORE] 2.2) and returns a row per property.
func (p *parser) propertyStore(off, end int64) []obj.Part {
	var rows []obj.Part
	for off+4 <= end {
		ssz := int64(le.Uint32(p.d[off:]))
		if ssz == 0 {
			break
		}
		if ssz < 24 || ssz > end-off {
			p.f.Anomaly("property-store-size", off, "a property storage of %d bytes does not fit its block", ssz)
			break
		}
		if v := le.Uint32(p.d[off+4:]); v != 0x53505331 {
			p.f.Anomaly("property-store-version", off+4, "a property storage's version is %#08x, not SPS1", v)
			break
		}
		fmtid := guid(p.d[off+8 : off+24])
		named := fmtid == "d5cdd505-2e9c-101b-9397-08002b2cf9ae"
		v, stop := off+24, off+ssz
		for v+4 <= stop {
			vsz := int64(le.Uint32(p.d[v:]))
			if vsz == 0 {
				break
			}
			if vsz < 9 || vsz > stop-v {
				p.f.Anomaly("property-value-size", v, "a property value of %d bytes does not fit its storage", vsz)
				break
			}
			val := p.d[v : v+vsz]
			var name string
			typed := int64(9)
			if named {
				ns := int64(le.Uint32(val[4:]))
				if ns > vsz-9 {
					p.f.Anomaly("property-value-size", v, "a property name of %d bytes does not fit its value", ns)
					break
				}
				name, _ = utf16z(val[9 : 9+ns])
				typed += ns
			} else {
				id := le.Uint32(val[4:])
				k := fmtid + "/" + strconv.FormatUint(uint64(id), 10)
				name = cmp.Or(propertyKeys[k], moreProperties[k])
				if name == "" {
					name = fmt.Sprintf("{%s}/%d", fmtid, id)
				}
			}
			value := typedValue(val[typed:])
			if len(rows) < maxRows {
				rows = append(rows, obj.Part{Label: name, Detail: value, Range: obj.Range{Offset: v, Length: vsz},
					Path: "sb.lnk.properties", Value: clip(name + "=" + value)})
			}
			p.text("sb.lnk.properties", name+"="+value, obj.L(v, vsz, name))
			v += vsz
		}
		off += ssz
	}
	return rows
}

// typedValue formats a TypedPropertyValue ([MS-OLEPS] 2.15).
func typedValue(b []byte) string {
	if len(b) < 4 {
		return "(no value)"
	}
	t := le.Uint16(b)
	d := b[4:]
	need := func(n int) bool { return len(d) >= n }
	switch t {
	case 0x0000:
		return "(empty)"
	case 0x001f: // VT_LPWSTR: a count of characters, the NUL included
		if need(4) {
			n := min(int64(le.Uint32(d))*2, int64(len(d)-4))
			s, _ := utf16z(d[4 : 4+n])
			return s
		}
	case 0x0008: // VT_BSTR: a byte count
		if need(4) {
			n := min(int64(le.Uint32(d)), int64(len(d)-4))
			s, _ := utf16z(d[4 : 4+n])
			return s
		}
	case 0x001e: // VT_LPSTR
		if need(4) {
			n := min(int64(le.Uint32(d)), int64(len(d)-4))
			return cstr(d[4 : 4+n])
		}
	case 0x0002:
		if need(2) {
			return strconv.Itoa(int(int16(le.Uint16(d)))) //nolint:gosec // a VT_I2
		}
	case 0x0012:
		if need(2) {
			return strconv.Itoa(int(le.Uint16(d)))
		}
	case 0x0003, 0x0016:
		if need(4) {
			return strconv.Itoa(int(int32(le.Uint32(d)))) //nolint:gosec // a VT_I4
		}
	case 0x0013, 0x0017:
		if need(4) {
			return strconv.FormatUint(uint64(le.Uint32(d)), 10)
		}
	case 0x0010, 0x0011:
		if need(1) {
			return strconv.Itoa(int(d[0]))
		}
	case 0x0014:
		if need(8) {
			return strconv.FormatInt(int64(le.Uint64(d)), 10) //nolint:gosec // a VT_I8
		}
	case 0x0015:
		if need(8) {
			return strconv.FormatUint(le.Uint64(d), 10)
		}
	case 0x000b:
		if need(2) {
			return strconv.FormatBool(le.Uint16(d) != 0)
		}
	case 0x0040: // VT_FILETIME
		if need(8) {
			if _, ok := unixTime(le.Uint64(d)); ok {
				return fileTimeText(le.Uint64(d))
			}
			return "(no time)"
		}
	case 0x0048: // VT_CLSID
		if need(16) {
			return "{" + guid(d) + "}"
		}
	case 0x0041: // VT_BLOB
		if need(4) {
			return fmt.Sprintf("%d bytes", le.Uint32(d))
		}
	default:
		return fmt.Sprintf("type %#04x, %d bytes", t, len(d))
	}
	return fmt.Sprintf("type %#04x, cut off", t)
}

// overlay records what follows the terminal block (terminal false:
// what follows the last block when there is none).
func (p *parser) overlay(at int64, terminal bool) {
	n := p.size - at
	p.overlayAt, p.overlayN = at, n
	loc := obj.L(at, n, "overlay")
	if terminal {
		p.mirrored("overlay_size", strconv.FormatInt(n, 10), loc)
	} else {
		p.add("sb.lnk.overlay_size", strconv.FormatInt(n, 10), "", loc)
	}
	if n <= 0 {
		return
	}
	p.f.AddRegion("overlay", "overlay", at, n)
	p.add("sb.lnk.overlay.offset", strconv.FormatInt(at, 10), "", loc)
	detail := sizeText(n) + " after the terminal block"
	if !terminal {
		detail = sizeText(n) + " after the last block, with no terminal block"
	}
	if fi := format.Sniff(p.d[at:]); fi.Format != format.Unknown {
		p.add("sb.lnk.overlay.format", fi.Format, "", loc)
		detail += " · starts as " + fi.Format
	}
	p.f.Parts = append(p.f.Parts, obj.Part{Label: "overlay", Cells: []string{hexOff(at), sizeText(n)}, Detail: detail, Range: obj.Range{Offset: at, Length: n}})
}
