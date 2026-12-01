package transform

import (
	"encoding/binary"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The document transforms: a whole stream of an OLE compound file, and
// the hex data of an RTF object read past the tricks that hide it. Both read the
// container's bytes and never run anything in it.

func registerDoc() {
	register(
		Spec{
			Name: "olestream", Help: "one whole stream of an OLE compound file, its sector chain followed through the FAT or the mini FAT (for a stream stored in pieces)",
			Params: []Param{
				{Name: "entry", Kind: Int, Help: "the stream's directory entry, from 0"},
				{Name: "path", Kind: Bytes, Help: `the stream's path, storages joined by / ("Macros/VBA/Module1"), instead of its entry`},
			},
			Fn: oleStreamFn,
		},
		Spec{Name: "rtf_hex", Help: "an RTF object's \\objdata hex, read past what hides it from a plain hex decoder: whitespace, control words, {\\* } groups, \\bin bytes and stray bytes skipped", Fn: rtfHexFn},
	)
}

// --- OLE compound files ([MS-CFB]) ---

const (
	cfbMaxReg     = 0xfffffffa // the highest regular sector number
	cfbEnd        = 0xfffffffe
	cfbNone       = 0xffffffff
	cfbMiniCutoff = 4096
	cfbMini       = 64
)

// cfb is a compound file read only as far as a stream needs: the FAT's
// sectors, then chains through it. Every chain marks each sector it
// visits, so a cycle is an error and no output is longer than the file.
// It reads the header, the FAT and the DIFAT as the OLE parser does
// (internal/parsers/ole), which cannot be imported here.
type cfb struct {
	d   []byte
	ss  int64
	fat []uint32 // the FAT's sector numbers, in order
}

var errCFB = inputErr("olestream: not a compound file")

func openCFB(d []byte) (*cfb, error) {
	le := binary.LittleEndian
	if len(d) < 512 || le.Uint32(d) != 0xe011cfd0 || le.Uint32(d[4:]) != 0xe11ab1a1 || le.Uint16(d[0x1c:]) != 0xfffe {
		return nil, errCFB
	}
	shift := le.Uint16(d[0x1e:])
	if shift != 9 && shift != 12 {
		return nil, errCFB
	}
	c := &cfb{d: d, ss: 1 << shift}
	nsec := (int64(len(d)) + c.ss - 1) / c.ss
	want := min(int64(le.Uint32(d[0x2c:])), nsec)
	add := func(sec uint32) bool {
		if int64(len(c.fat)) >= want {
			return false
		}
		if off, ok := c.sector(sec); !ok || off+c.ss > int64(len(d)) {
			return false
		}
		c.fat = append(c.fat, sec)
		return true
	}
	for k := range 109 {
		sec := le.Uint32(d[0x4c+4*k:])
		if sec > cfbMaxReg || !add(sec) {
			break
		}
	}
	dif := le.Uint32(d[0x44:])
difat:
	for hops := int64(0); dif <= cfbMaxReg && int64(len(c.fat)) < want; hops++ {
		off, ok := c.sector(dif)
		if !ok || off+c.ss > int64(len(d)) || hops > nsec {
			break
		}
		for k := int64(0); k < c.ss/4-1; k++ {
			if sec := le.Uint32(d[off+4*k:]); sec <= cfbMaxReg && !add(sec) {
				break difat
			}
		}
		dif = le.Uint32(d[off+c.ss-4:])
	}
	return c, nil
}

func (c *cfb) sector(n uint32) (int64, bool) {
	off := (int64(n) + 1) * c.ss
	return off, n <= cfbMaxReg && off < int64(len(c.d))
}

// chain reads the regular chain from start: want bytes, or to its end
// mark when want is negative. On an error it also returns what it read
// before it: the directory, the mini stream and the mini FAT are used
// as far as they go, as the OLE parser uses them.
func (c *cfb) chain(start uint32, want int64) ([]byte, error) {
	per := c.ss / 4
	seen := make([]bool, (int64(len(c.d))+c.ss-1)/c.ss)
	var out []byte
	if want > 0 {
		out = make([]byte, 0, want)
	}
	for n := start; want < 0 || int64(len(out)) < want; {
		if n == cfbEnd && want < 0 {
			break
		}
		off, ok := c.sector(n)
		if !ok {
			return out, inputErr("olestream: the chain reaches sector %#x, which is not in the file, after %d bytes", n, len(out))
		}
		if seen[n] {
			return out, inputErr("olestream: the chain loops at sector %d", n)
		}
		seen[n] = true
		ln := min(c.ss, int64(len(c.d))-off)
		if want >= 0 {
			ln = min(ln, want-int64(len(out)))
		}
		out = append(out, c.d[off:off+ln]...)
		if want >= 0 && int64(len(out)) >= want {
			break
		}
		i := int64(n) / per
		if i >= int64(len(c.fat)) {
			return out, inputErr("olestream: sector %d has no FAT entry", n)
		}
		n = binary.LittleEndian.Uint32(c.d[(int64(c.fat[i])+1)*c.ss+int64(n)%per*4:])
	}
	return out, nil
}

// cfbEntry is what reading a stream needs of a directory entry.
type cfbEntry struct {
	name               string
	typ                byte
	left, right, child uint32
	start              uint32
	size               int64
}

func (c *cfb) directory() []cfbEntry {
	b, _ := c.chain(binary.LittleEndian.Uint32(c.d[0x30:]), -1)
	le := binary.LittleEndian
	out := make([]cfbEntry, len(b)/128)
	for i := range out {
		e := b[128*i : 128*(i+1)]
		out[i] = cfbEntry{typ: e[0x42], left: le.Uint32(e[0x44:]), right: le.Uint32(e[0x48:]), child: le.Uint32(e[0x4c:]),
			start: le.Uint32(e[0x74:]), size: int64(le.Uint64(e[0x78:]) & (1<<62 - 1))} //nolint:gosec // masked
		if c.ss == 512 { // version 3 writers may leave garbage in the high half
			out[i].size = int64(le.Uint32(e[0x78:]))
		}
		nl := min(max(int(le.Uint16(e[0x40:]))&^1, 2), 64)
		u := make([]uint16, (nl-2)/2)
		for k := range u {
			u[k] = le.Uint16(e[2*k:])
		}
		out[i].name = strings.TrimRight(string(utf16.Decode(u)), "\x00")
	}
	return out
}

// lookup finds the entry at path: each name compared without case among
// the children of the storage before it.
func lookup(dir []cfbEntry, path string) (int, bool) {
	if len(dir) == 0 {
		return 0, false
	}
	cur := 0
	for _, name := range strings.Split(strings.Trim(path, "/"), "/") {
		found := -1
		seen := make(map[uint32]bool)
		stack := []uint32{dir[cur].child}
		for len(stack) > 0 && found < 0 {
			k := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if k == cfbNone || int64(k) >= int64(len(dir)) || seen[k] {
				continue
			}
			seen[k] = true
			if strings.EqualFold(dir[k].name, name) {
				found = int(k)
			}
			stack = append(stack, dir[k].left, dir[k].right)
		}
		if found < 0 {
			return 0, false
		}
		cur = found
	}
	return cur, cur != 0
}

func oleStreamFn(in []byte, p Params) ([]byte, error) {
	i := p.num("entry", -1)
	v, byPath := p["path"]
	if _, byEntry := p["entry"]; byPath && byEntry {
		return nil, paramErr("give entry or path, not both")
	}
	if !byPath && i < 0 {
		return nil, paramErr("olestream needs entry (from 0) or path")
	}
	c, err := openCFB(in)
	if err != nil {
		return nil, err
	}
	dir := c.directory()
	if byPath {
		k, found := lookup(dir, string(v.B))
		if !found {
			return nil, inputErr("olestream: no entry at %q", v.B)
		}
		i = int64(k)
	}
	if i >= int64(len(dir)) {
		return nil, inputErr("olestream: entry %d is not among the directory's %d", i, len(dir))
	}
	e := dir[i]
	switch {
	case e.typ != 2:
		return nil, inputErr("olestream: entry %d (%q) is not a stream", i, e.name)
	case e.size > int64(MaxOutput):
		return nil, ErrTooLarge
	case e.size > int64(len(in)):
		return nil, inputErr("olestream: entry %d says %d bytes, more than the file", i, e.size)
	case e.size == 0:
		return []byte{}, nil
	case e.size >= cfbMiniCutoff:
		out, err := c.chain(e.start, e.size)
		if err != nil {
			return nil, err
		}
		return out, nil
	}
	// A small stream lives in the mini stream (the root entry's chain),
	// in 64-byte sectors the mini FAT chains.
	if dir[0].size > int64(len(in)) {
		return nil, inputErr("olestream: the mini stream says %d bytes, more than the file", dir[0].size)
	}
	mini, _ := c.chain(dir[0].start, dir[0].size)
	mfat, _ := c.chain(binary.LittleEndian.Uint32(in[0x3c:]), -1)
	seen := make([]bool, len(mini)/cfbMini+1)
	out := make([]byte, 0, e.size)
	for n := e.start; ; {
		at := int64(n) * cfbMini
		ln := min(cfbMini, e.size-int64(len(out)))
		if n > cfbMaxReg || at+ln > int64(len(mini)) {
			return nil, inputErr("olestream: the mini chain reaches mini sector %#x, past the mini stream, after %d bytes", n, len(out))
		}
		if seen[n] {
			return nil, inputErr("olestream: the mini chain loops at mini sector %d", n)
		}
		seen[n] = true
		out = append(out, mini[at:at+ln]...)
		if int64(len(out)) >= e.size {
			return out, nil
		}
		if int64(n)*4+4 > int64(len(mfat)) {
			return nil, inputErr("olestream: mini sector %d has no mini FAT entry", n)
		}
		n = binary.LittleEndian.Uint32(mfat[int64(n)*4:])
	}
}

// --- RTF \objdata ---

// RTFHex decodes the data of an RTF \objdata group (the bytes after its
// control word, up to the group's closing brace), tolerantly. Hex
// digits are the data; whitespace, other bytes, control words and
// symbols (\'hh among them) are skipped, and so is a group that starts
// {\* (an ignorable destination) with all it holds. The digits of any
// other group are data, its braces not. The N raw bytes after a \binN
// are skipped, as the RTF parser's tokenizer has always stepped over
// them (and as oletools' rtfobj does). A brace with no group open ends the data, and a last
// digit without its pair is dropped. These are the known ways an
// exploit document hides its object from a plain hex decoder.
//
// It returns the first keep bytes and how many bytes the whole data
// decodes to. The RTF parser reads an object's header with it, and the
// rtf_hex step decodes the object with it, so the two agree.
func RTFHex(in []byte, keep int) (head []byte, total int64) {
	emit := func(c byte) {
		total++
		if len(head) < keep {
			head = append(head, c)
		}
	}
	nib, depth, skip := -1, 0, -1 // skip: the depth of the {\* group being skipped, or -1
	for i := 0; i < len(in); {
		c := in[i]
		switch c {
		case '{':
			depth++
			i++
			if skip < 0 && i+1 < len(in) && in[i] == '\\' && in[i+1] == '*' {
				skip = depth
			}
		case '}':
			if depth == 0 {
				return head, total
			}
			if depth == skip {
				skip = -1
			}
			depth--
			i++
		case '\\':
			word, param, next := rtfControl(in, i)
			if word == "bin" {
				n, _ := strconv.Atoi(param)
				n = max(0, min(n, len(in)-next))
				next += n
			}
			i = next
		default:
			i++
			if skip >= 0 {
				continue
			}
			if v, ok := unhex(c); ok {
				if nib < 0 {
					nib = int(v)
				} else {
					emit(byte(nib<<4) | v) //nolint:gosec // a nibble
					nib = -1
				}
			}
		}
	}
	return head, total
}

// rtfControl reads the control word or symbol at in[i], a backslash: its
// word ("" for a symbol), its numeric parameter, and the offset after it
// and the space that ends it, as the RTF parser's tokenizer reads it.
func rtfControl(in []byte, i int) (word, param string, next int) {
	alpha := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	if i+1 >= len(in) {
		return "", "", len(in)
	}
	if !alpha(in[i+1]) {
		if in[i+1] == '\'' && i+3 < len(in) {
			return "", "", i + 4
		}
		return "", "", i + 2
	}
	j := i + 1
	for j < len(in) && alpha(in[j]) && j-i <= 32 {
		j++
	}
	k := j
	if k < len(in) && in[k] == '-' {
		k++
	}
	for k < len(in) && in[k] >= '0' && in[k] <= '9' && k-j <= 10 {
		k++
	}
	param = string(in[j:k])
	if k < len(in) && in[k] == ' ' {
		k++
	}
	return string(in[i+1 : j]), param, k
}

func rtfHexFn(in []byte, _ Params) ([]byte, error) {
	out, total := RTFHex(in, min(len(in), MaxOutput)+1)
	switch {
	case total > int64(MaxOutput):
		return nil, ErrTooLarge
	case total == 0:
		return nil, inputErr("rtf_hex: no hex digits")
	}
	return out, nil
}
