package lnk

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
)

// idList reads the LinkTargetIDList at off ([MS-SHLLINK] 2.2). It
// returns where the LinkInfo starts, and false when the list runs past
// the end of the file (nothing after it can be found then).
func (p *parser) idList(off int64) (int64, bool) {
	n, ok := p.u16(off)
	if !ok {
		p.f.Anomaly("id-list-past-eof", off, "the target ID list's size is past the end")
		return off, false
	}
	end := off + 2 + int64(n)
	ok = end <= p.size
	if !ok {
		p.f.Anomaly("id-list-past-eof", off, "the target ID list (%d bytes) runs past the end", n)
		end = p.size
	}
	rows, path, terminated := p.items(off+2, end, "target_id_list", true)
	if !terminated && ok {
		p.f.Anomaly("id-list-unterminated", end-1, "the target ID list has no terminal ID")
	}
	p.idPath = path
	pt := obj.Part{Label: fmt.Sprintf("target ID list (%d items)", len(rows)), Cells: []string{hexOff(off), sizeText(end - off)},
		Detail: path, Range: obj.Range{Offset: off, Length: end - off}, Open: true, Children: rows}
	if path != "" {
		p.text("sb.lnk.target_path", path, obj.L(off, end-off, "target ID list"))
		pt.Path, pt.Value = "sb.lnk.target_path", clip(path)
	}
	p.f.Parts = append(p.f.Parts, pt)
	return end, ok
}

func clip(s string) string { v, _ := obj.Clip(s, maxText); return v }

// items reads the shell items in [start, end): their rows, the path
// they make, and whether a terminal ID ended them. The target ID list's
// are mirrored (YARA-X reports them); a Vista block's are not.
func (p *parser) items(start, end int64, prefix string, mirror bool) (rows []obj.Part, path string, terminated bool) {
	i := start
	for i+2 <= end {
		sz := int64(le.Uint16(p.d[i:]))
		if sz == 0 {
			return rows, path, true
		}
		n := max(sz-2, 0)
		if i+2+n > end {
			p.f.Anomaly("id-item-past-end", i, "a shell item of %d bytes runs past its list", sz)
			n = end - (i + 2)
		}
		if n > 0 {
			row, comp := p.item(i, p.d[i+2:i+2+n], prefix, mirror)
			if len(rows) < maxRows {
				rows = append(rows, row)
			}
			path = join(path, comp)
		}
		i += 2 + n
	}
	return rows, path, false
}

func join(path, comp string) string {
	switch {
	case comp == "":
		return path
	case path == "", strings.HasSuffix(path, `\`):
		return path + comp
	}
	return path + `\` + comp
}

// item decodes one shell item (data starts at its class byte; at is its
// size field). It returns its row and its part of the path.
func (p *parser) item(at int64, data []byte, prefix string, mirror bool) (obj.Part, string) {
	class := data[0]
	loc := obj.L(at, int64(len(data))+2, "shell item")
	sb := "sb.lnk." + prefix + "."
	yr := func(field, value string) {
		if !mirror {
			return
		}
		if utf8.ValidString(value) {
			p.add(sb+field, value, "lnk.target_id_list."+field, loc)
		} else {
			p.text(sb+field, value, loc)
		}
	}
	yr("item_type", yrItemType(class))
	if len(data) > 1 {
		yr("data", hex.EncodeToString(data[1:]))
	}
	row := obj.Part{Cells: []string{hexOff(at), sizeText(int64(len(data)) + 2)}, Range: obj.Range{Offset: at, Length: int64(len(data)) + 2}}
	var comp string
	var detail []string
	setName := func(field, v string) {
		row.Path, row.Value = sb+field, clip(v)
	}
	switch {
	case class == 0x1e || class == 0x1f:
		row.Label = "root folder"
		if g := guid(get(data, 2, 18)); g != "" {
			yr("root_folder_id", g)
			name := folderName(g)
			detail = append(detail, strings.TrimSpace(name+" {"+g+"}"))
			if name != "" {
				p.add(sb+"folder", name, "", loc)
			}
			if g != "20d04fe0-3aea-1069-a2d8-08002b30309d" { // My Computer: the drive follows
				comp = "::{" + strings.ToUpper(g) + "}"
			}
			row.Path, row.Value = sb+"root_folder_id", g
			if !mirror {
				row.Path, row.Value = "", ""
			}
		}
	case class == 0x00:
		row.Label = "control panel CPL file"
		if len(data) > 10 {
			var cpl string
			if data[10] == 0 {
				if len(data) >= 22 {
					cpl, _ = utf16z(data[22:])
				}
			} else {
				cpl = cstr(data[10:])
			}
			yr("cpl_file_path", cpl)
			detail = append(detail, cpl)
			comp = cpl
		}
	case class&0x70 == 0x20:
		row.Label = "volume"
		if class&0x01 != 0 {
			if b := get(data, 1, 21); b != nil {
				name := cstr(b)
				yr("volume_name", name)
				detail = append(detail, name)
				comp = name
				if mirror {
					setName("volume_name", name)
				}
			}
		} else if g := guid(get(data, 2, 18)); g != "" {
			yr("volume_id", g)
			detail = append(detail, "{"+g+"}")
		}
	case class&0x70 == 0x30:
		fe := fileEntry(data)
		yr("file_entry_name", fe.short)
		row.Label = "file"
		if fe.dir {
			row.Label = "directory"
		}
		name := fe.short
		if fe.long != "" {
			name = fe.long
		}
		comp = name
		detail = append(detail, name)
		if fe.long != "" && fe.long != fe.short {
			detail = append(detail, "8.3 name "+fe.short)
		}
		if name != "" {
			p.text(sb+"name", name, loc)
			setName("name", name)
		}
		if !fe.dir {
			detail = append(detail, fmt.Sprintf("%d bytes", fe.size))
		}
		for _, t := range []struct{ what, v string }{{"modified", fe.modified}, {"created", fe.created}, {"accessed", fe.accessed}} {
			if t.v != "" {
				detail = append(detail, t.what+" "+t.v)
			}
		}
		if fe.mft != 0 {
			detail = append(detail, fmt.Sprintf("MFT entry %d, sequence %d", fe.mft&(1<<48-1), fe.mft>>48))
		}
	case class&0x70 == 0x40:
		row.Label = "network location"
		if len(data) >= 3 {
			loc := cstr(data[3:])
			yr("network_location", loc)
			detail = append(detail, loc)
			comp = loc
			if !mirror {
				p.text(sb+"network_location", loc, obj.L(at, int64(len(data))+2, "shell item"))
			}
		}
	case class == 0x70 || class == 0x71:
		row.Label = "control panel item"
		if g := guid(get(data, 12, 28)); g != "" {
			detail = append(detail, "{"+g+"}")
		}
	default:
		row.Label = itemKind(class)
	}
	p.add(sb+"kind", row.Label, "", loc)
	detail = append(detail, fmt.Sprintf("class %#02x", class))
	row.Detail = strings.Join(detail, " · ")
	return row, comp
}

func itemKind(class byte) string {
	switch class {
	case 0x01:
		return "control panel category"
	case 0x52:
		return "compressed folder"
	case 0x61:
		return "URI"
	case 0x72:
		return "printers"
	case 0x73:
		return "common places folder"
	case 0x74:
		return "users files folder"
	}
	return "shell item"
}

// get is b[i:j], or nil when b is shorter than j.
func get(b []byte, i, j int) []byte {
	if j > len(b) || i > j {
		return nil
	}
	return b[i:j]
}

type entry struct {
	dir                         bool
	size                        uint32
	short, long                 string
	modified, created, accessed string
	mft                         uint64
}

// fileEntry decodes a file entry shell item (libfwsi 3.4) and its
// 0xBEEF0004 extension block.
func fileEntry(data []byte) entry {
	var e entry
	class := data[0]
	e.dir = class&0x01 != 0
	if b := get(data, 2, 12); b != nil {
		e.size = le.Uint32(b)
		e.modified = fatTime(le.Uint32(b[4:]))
		if le.Uint16(b[8:])&0x10 != 0 {
			e.dir = true
		}
	}
	if len(data) <= 12 {
		return e
	}
	rest := data[12:]
	end := 12
	if class&0x04 != 0 {
		e.short, _ = utf16z(rest)
		end += 2*len([]rune(e.short)) + 2
	} else {
		e.short = cstr(rest)
		end += len(e.short) + 1
	}
	// The extension block follows the name, on an even offset: find its
	// signature.
	for x := end; x+8 <= len(data); x++ {
		if le.Uint32(data[x+4:]) != 0xbeef0004 {
			continue
		}
		esz := int(le.Uint16(data[x:]))
		ver := le.Uint16(data[x+2:])
		blk := get(data, x, x+esz)
		if blk == nil || esz < 18 {
			break
		}
		e.created = fatTime(le.Uint32(blk[8:]))
		e.accessed = fatTime(le.Uint32(blk[12:]))
		name := -1
		switch {
		case ver >= 7 && esz >= 38:
			e.mft = le.Uint64(blk[20:])
			name = 38
			if ver >= 9 {
				name += 4
			}
			if ver >= 8 {
				name += 4
			}
		case ver >= 3 && esz >= 20:
			name = 20
		}
		if name >= 0 && name < esz-2 {
			e.long, _ = utf16z(blk[name : esz-2])
		}
		break
	}
	return e
}

// fatTime is a shell item's FAT date (low word) and time (high word),
// "" when it is zero or not a date.
func fatTime(v uint32) string {
	if v == 0 {
		return ""
	}
	d, t := v&0xffff, v>>16
	y, mo, da := int(d>>9)+1980, int(d>>5&15), int(d&31)
	h, mi, s := int(t>>11), int(t>>5&63), int(t&31)*2
	if mo < 1 || mo > 12 || da < 1 || h > 23 || mi > 59 || s > 59 {
		return fmt.Sprintf("%#08x (not a FAT time)", v)
	}
	return evidence.StampWall(time.Date(y, time.Month(mo), da, h, mi, s, 0, time.UTC))
}
