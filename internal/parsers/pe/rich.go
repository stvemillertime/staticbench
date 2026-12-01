package pe

import (
	"crypto/md5" //nolint:gosec // the Rich hash is md5 by convention
	"encoding/hex"
	"math/bits"
	"strconv"

	"staticbench/internal/parsers/obj"
)

const (
	richMagic = 0x68636952 // "Rich"
	dansMagic = 0x536e6144 // "DanS"
)

// RichTool is one decoded Rich header entry.
type RichTool struct {
	ID, Build uint16
	Count     uint32
}

// RichKey is the Rich header checksum for a header whose "DanS" sits at
// len(stub): len(stub), plus each stub byte rotated left by its index
// (e_lfanew skipped), plus each comp ID rotated left by its count. A key
// that does not match marks a header that was edited after linking.
func RichKey(stub []byte, tools []RichTool) uint32 {
	key := uint32(len(stub)) //nolint:gosec // stub is below e_lfanew
	for i, b := range stub {
		if i >= 0x3c && i < 0x40 {
			continue
		}
		key += bits.RotateLeft32(uint32(b), i%32)
	}
	for _, t := range tools {
		key += bits.RotateLeft32(uint32(t.ID)<<16|uint32(t.Build), int(t.Count%32))
	}
	return key
}

// rich finds the Rich header between the DOS header and e_lfanew. Its
// features: sb.pe.rich_signature.key (the YARA-X field), and sb-only
// sb.pe.rich.tool ("<id>:<build>", span on the entry, count in the label),
// sb.pe.rich.hash (md5 of the decoded bytes from "DanS" to the last entry,
// YARA-X's clear_data) and sb.pe.rich.checksum_valid.
//
// What the sb-only ones are for, beside YARA-X's pe.rich_signature.*:
// the hash is the header as one short value
// (YARA-X's clear_data and raw_data blobs are not listed as evidence);
// a tool keeps an id with its build, which YARA-X's separate toolid and
// version rows lose; checksum_valid says the header was edited after
// linking, which YARA-X does not. The hash and a tool go in a rule as
// conditions on YARA-X's fields (cart.richCondition).
func (p *parser) rich() {
	end := p.lfanew &^ 3
	richAt := int64(-1)
	for o := end - 8; o >= 0x40; o -= 4 {
		if le.Uint32(p.data[o:]) == richMagic {
			richAt = o
			break
		}
	}
	if richAt < 0 {
		return
	}
	key := le.Uint32(p.data[richAt+4:])
	dans := int64(-1)
	for o := richAt - 4; o >= 0x40; o -= 4 {
		if le.Uint32(p.data[o:])^key == dansMagic {
			dans = o
			break
		}
	}
	if dans < 0 || (richAt-dans-16)%8 != 0 || richAt-dans < 16 {
		return
	}
	clear := make([]byte, richAt-dans)
	for i := int64(0); i < int64(len(clear)); i += 4 {
		le.PutUint32(clear[i:], le.Uint32(p.data[dans+i:])^key)
	}
	f := p.f
	var tools []RichTool
	var locs []obj.Loc
	for o := int64(16); o < int64(len(clear)); o += 8 {
		comp, count := le.Uint32(clear[o:]), le.Uint32(clear[o+4:])
		tools = append(tools, RichTool{ID: uint16(comp >> 16), Build: uint16(comp & 0xffff), Count: count}) //nolint:gosec // the two halves of comp
		locs = append(locs, obj.L(dans+o, 8, "count "+strconv.FormatUint(uint64(count), 10)))
	}
	n := richAt + 8 - dans
	f.AddRegion("rich", "Rich header", dans, n)
	f.Add("sb.pe.rich_signature.key", strconv.FormatUint(uint64(key), 10), "pe.rich_signature.key", obj.L(richAt+4, 4, "key"))
	// YARA-X's own rows for the header, each at its bytes (which the
	// key masks on disk), so a click on one goes there as a click on the
	// sb.pe.rich.* rows does.
	f.Add("sb.pe.rich_signature.length", strconv.Itoa(len(clear)), "pe.rich_signature.length", obj.L(dans, int64(len(clear)), "DanS to Rich"))
	for i, t := range tools {
		f.Add("sb.pe.rich.tool", strconv.Itoa(int(t.ID))+":"+strconv.Itoa(int(t.Build)), "", locs[i])
		at := locs[i].Offset
		f.Add("sb.pe.rich_signature.tools.toolid", strconv.Itoa(int(t.ID)), "pe.rich_signature.tools.toolid", obj.L(at+2, 2, "tool id (masked)"))
		f.Add("sb.pe.rich_signature.tools.version", strconv.Itoa(int(t.Build)), "pe.rich_signature.tools.version", obj.L(at, 2, "build (masked)"))
		f.Add("sb.pe.rich_signature.tools.times", strconv.FormatUint(uint64(t.Count), 10), "pe.rich_signature.tools.times", obj.L(at+4, 4, "count (masked)"))
	}
	sum := md5.Sum(clear) //nolint:gosec // convention
	f.Add("sb.pe.rich.hash", hex.EncodeToString(sum[:]), "", obj.L(dans, n, "Rich header"))
	valid := RichKey(p.data[:dans], tools) == key
	f.Add("sb.pe.rich.checksum_valid", strconv.FormatBool(valid), "", obj.L(richAt+4, 4, "key"))
}
