package pe

import (
	"staticbench/internal/parsers/obj"
)

// Version information (RT_VERSION resources), read as YARA-X reads it
// (parser.rs parse_version_info, parse_info; checked against 1.25.0), so
// sb.pe.version_info finds the pairs pe.version_info holds and gives each
// its bytes:
//
//   - every resource whose type is the ID 16 is read, from its data to the
//     end of the file (its Size is not used). Of two resources with their
//     data at one offset the first is read and the second is not (1.25.0;
//     1.23.0 read both, so the block's values were the last ones again);
//   - a node is WORD length, WORD value length, WORD type, a UTF-16 key
//     and padding to 4 bytes. Its length is rounded up to 4 and must fit;
//   - the root's key is "VS_VERSION_INFO" and its value 13 DWORDs; then a
//     "VarFileInfo" may come, then one "StringFileInfo" (a second one, or
//     one before a second VarFileInfo, is not read);
//   - a StringFileInfo is one or more tables, a table one or more strings.
//     A string's value is read to its NUL or its node's end whatever its
//     value length says, unless that is 0: then it is empty;
//   - pe.version_info is a map: of two values under one key the last one
//     read is the value.
const (
	rtVersion = 16
	// maxVersionResources and maxVersionStrings cap the work on a hostile
	// tree (16,384 resources, each a version block of 8,000 strings).
	// YARA-X's cap is 16,384 strings (MAX_PE_VERSION_INFO_STRINGS, 1.25.0;
	// 1.23.0 had none), and pe.version_info is its last value of a key:
	// pairs read up to this cap mirror nothing (d3575025…, an updater
	// with a version block for each of its 100 languages).
	maxVersionResources = 1024
	maxVersionStrings   = 4096
)

// vnode is one node of a version block, in file offsets.
type vnode struct {
	key      string
	keyAt    int64 // the key's first byte
	keyLen   int64 // its bytes, without the NUL
	body     int64 // the value and the children
	end      int64 // the node's end, its length rounded up to 4
	valueLen uint16
}

func round4(n int64) int64 { return (n + 3) &^ 3 }

// wstr scans UTF-16 units from at to a NUL or to end. n is the bytes
// before the NUL and next the first byte after it. A single byte left
// over is YARA-X's failure.
func (p *parser) wstr(at, end int64) (n, next int64, ok bool) {
	pos := at
	for pos+2 <= end && (p.data[pos] != 0 || p.data[pos+1] != 0) {
		pos += 2
	}
	switch end - pos {
	case 0:
		return pos - at, pos, true
	case 1:
		return 0, 0, false
	}
	return pos - at, pos + 2, true
}

// vsNode reads the node at at, which must end by limit.
func (p *parser) vsNode(at, limit int64) (vnode, bool) {
	if at < 0 || limit > p.size || limit-at < 6 {
		return vnode{}, false
	}
	length := round4(int64(le.Uint16(p.data[at:])))
	if length < 6 || length > limit-at {
		return vnode{}, false
	}
	n := vnode{keyAt: at + 6, end: at + length, valueLen: le.Uint16(p.data[at+2:])}
	keyLen, next, ok := p.wstr(n.keyAt, n.end)
	if !ok {
		return vnode{}, false
	}
	n.keyLen = keyLen
	n.body = at + round4(next-at)
	if n.body > n.end {
		return vnode{}, false
	}
	n.key = obj.UTF16(p.data[n.keyAt : n.keyAt+keyLen])
	return n, true
}

// versionString is one pair of a version block.
type versionString struct {
	key, value string
	keyLoc     obj.Loc
	valueLoc   obj.Loc
}

// versionBlock reads the version block at off and appends its strings.
func (p *parser) versionBlock(off int64, out []versionString) []versionString {
	root, ok := p.vsNode(off, p.size)
	if !ok || root.key != "VS_VERSION_INFO" {
		return out
	}
	cur := root.body
	if root.valueLen > 0 && root.end-cur >= 52 { // VS_FIXEDFILEINFO
		cur += 52
	}
	if v, ok := p.vsNode(cur, root.end); ok && v.key == "VarFileInfo" {
		cur = v.end
	}
	sfi, ok := p.vsNode(cur, root.end)
	if !ok || sfi.key != "StringFileInfo" {
		return out
	}
	for t := sfi.body; ; {
		table, ok := p.vsNode(t, sfi.end)
		if !ok {
			break
		}
		n := 0
		for s := table.body; len(out) < maxVersionStrings && !p.f.Tick(); n++ {
			str, ok := p.vsNode(s, table.end)
			if !ok {
				break
			}
			vs := versionString{key: str.key, keyLoc: obj.L(str.keyAt, str.keyLen, "key")}
			if str.valueLen > 0 {
				if vlen, _, ok := p.wstr(str.body, str.end); ok {
					vs.value = obj.UTF16(p.data[str.body : str.body+vlen])
					vs.valueLoc = obj.L(str.body, vlen, "value")
				}
			}
			out = append(out, vs)
			s = str.end
		}
		if n == 0 { // a table with no string is none, and ends the tables
			break
		}
		t = table.end
	}
	return out
}

// versionInfo emits sb.pe.version_info ("<key>=<value>", the form the
// features adapter gives pe.version_info's entries) for the version
// blocks of res, each at its value and its key. With mirror set the
// blocks are read where YARA-X reads them (resource.yoff) and the pairs
// mirror pe.version_info; a block the file has somewhere else, and every
// block when mirror is not set, gives the parser's own pairs (no mirror),
// those the mirrored ones do not already say.
func (p *parser) versionInfo(res []resource, mirror bool) {
	said := map[string]bool{}
	emit := func(m string, at func(resource) int64) {
		var all []versionString
		blocks, capped := 0, false
		seen := map[int64]bool{}
		for _, r := range res {
			if r.typStr != 0 || r.typUnk || r.typ32 != rtVersion || !r.yr {
				continue
			}
			off := at(r)
			if off < 0 {
				continue
			}
			if m != "" { // YARA-X reads the data at one offset once
				if seen[off] {
					continue
				}
				seen[off] = true
			}
			if blocks++; blocks > maxVersionResources || len(all) >= maxVersionStrings || p.f.Tick() {
				capped = true
				break
			}
			all = p.versionBlock(off, all)
		}
		if capped {
			m = ""
		}
		last := make(map[string]int, len(all))
		for i, v := range all {
			last[v.key] = i
		}
		for i, v := range all {
			if kv := v.key + "=" + v.value; last[v.key] == i && !said[kv] {
				said[kv] = true
				p.f.Add("sb.pe.version_info", kv, m, v.valueLoc, v.keyLoc)
			}
		}
	}
	if mirror {
		emit("pe.version_info", func(r resource) int64 { return r.yoff })
	}
	emit("", func(r resource) int64 {
		if mirror && r.yoff == r.off {
			return -1
		}
		return r.off
	})
}
