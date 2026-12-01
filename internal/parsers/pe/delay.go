package pe

import (
	"math"
	"strconv"
	"unicode/utf8"

	"staticbench/internal/parsers/obj"
)

const (
	dirDelay      = 13
	delayDescSize = 32 // IMAGE_DELAYLOAD_DESCRIPTOR
)

// delayedImports emits sb.pe.delayed_import_details.* at the bytes that
// hold them: a DLL's name at its text, a function's name at its text,
// and an import by ordinal (the ordinal, and the name YARA-X gives it)
// at the low word of its thunk. It reads the delay-load directory as
// YARA-X reads it (parser.rs parse_delayed_imports and parse_import_impl,
// checked against 1.25.0), so the values are its values:
//
//   - descriptors are read inside the directory's size, until one with
//     no name or with neither table, at most maxImports of them;
//   - a descriptor whose attributes' low bit is 0 holds virtual
//     addresses (Visual C++ 6), and so do its thunks: the image base is
//     taken off, and a base over 32 bits skips the descriptor;
//   - the thunks are the name table's, or the address table's when the
//     name table is 0 or maps nowhere; a thunk above the largest ordinal
//     import is skipped, and one whose name is not a name is no import;
//   - a DLL with no import is not listed, and the walk ends once
//     maxImports functions are listed.
//
// A delayed import is no symbol and no part of the import hash.
func (p *parser) delayedImports() {
	p.apart = false
	d := p.dirs[dirDelay]
	if d.rva == 0 {
		return
	}
	start, ok := p.rva(d.rva)
	if !ok {
		return
	}
	f := p.f
	end := min(p.size, start+int64(d.size))
	tsize, ordFlag := int64(4), uint64(1)<<31
	if p.is64 {
		tsize, ordFlag = 8, 1<<63
	}
	type fn struct {
		name string
		ord  int // -1: by name
		loc  obj.Loc
	}
	nfunc, nfeat := 0, 0
	for at, n := start, 0; at+delayDescSize <= end && n < maxImports; at, n = at+delayDescSize, n+1 {
		if f.Tick() { // the interrupt
			return
		}
		e := p.data[at : at+delayDescSize]
		attrs, name, iat, nt := le.Uint32(e), le.Uint32(e[4:]), le.Uint32(e[12:]), le.Uint32(e[16:])
		if name == 0 || iat == 0 && nt == 0 {
			break
		}
		va := attrs&1 == 0
		if va {
			if p.base > math.MaxUint32 {
				continue
			}
			b := uint32(p.base)
			name, iat, nt = satSub(name, b), satSub(iat, b), satSub(nt, b)
		}
		lib, libOff, ok := p.strAt(name, maxNameLen)
		if !ok || !dllName(lib) {
			continue
		}
		list := int64(-1)
		if nt > 0 {
			if o, ok := p.rva(nt); ok && o <= p.size {
				list = o
			}
		}
		if list < 0 {
			o, ok := p.rva(iat)
			if !ok || o > p.size {
				continue
			}
			list = o
		}
		var funcs []fn
		for j := range int64(maxImports) {
			toff := list + j*tsize
			if f.Tick() || toff+tsize > p.size {
				break
			}
			var v uint64
			if p.is64 {
				v = le.Uint64(p.data[toff:])
			} else {
				v = uint64(le.Uint32(p.data[toff:]))
			}
			if v == 0 {
				break
			}
			switch {
			case v > ordFlag|0xffff:
			case v&ordFlag != 0:
				ord := uint16(v) //nolint:gosec // the low word
				funcs = append(funcs, fn{importOrdName(lib, ord), int(ord), obj.L(toff, 2, "ordinal")})
			default:
				if va {
					v -= min(v, p.base)
				}
				if v > math.MaxUint32 {
					continue
				}
				if s, off, ok := p.importByName(uint32(v)); ok {
					funcs = append(funcs, fn{s, -1, obj.L(off, int64(len(s)), "name")})
				}
			}
		}
		if len(funcs) == 0 {
			continue
		}
		nfunc += len(funcs)
		if nfeat <= obj.MaxFeatures {
			f.Add("sb.pe.delayed_import_details.library_name", lib, p.mirror("pe.delayed_import_details.library_name"), obj.L(libOff, int64(len(lib)), "name"))
		}
		for _, fn := range funcs {
			if nfeat >= obj.MaxFeatures {
				if nfeat == obj.MaxFeatures {
					nfeat++
					f.Capped = append(f.Capped, "sb.pe.delayed_import_details")
				}
				break
			}
			nfeat++
			f.Add("sb.pe.delayed_import_details.functions.name", fn.name, p.mirror("pe.delayed_import_details.functions.name"), fn.loc)
			if fn.ord >= 0 {
				f.Add("sb.pe.delayed_import_details.functions.ordinal", strconv.Itoa(fn.ord), p.mirror("pe.delayed_import_details.functions.ordinal"), fn.loc)
			}
		}
		if nfunc >= maxImports {
			break
		}
	}
}

// satSub is a-b, or 0 when b is the larger (Rust's saturating_sub).
func satSub(a, b uint32) uint32 { return a - min(a, b) }

// bytesAt is the bytes at rva up to a NUL, the end of the file or limit.
// No NUL is asked for.
func (p *parser) bytesAt(rva uint32, limit int) (string, int64, bool) {
	off, ok := p.rva(rva)
	if !ok || off > p.size {
		return "", -1, false
	}
	s, _ := obj.CString(p.data, obj.U64(off), limit)
	return s, off, true
}

// strAt is YARA-X's str_at_rva: bytesAt, which must be UTF-8.
func (p *parser) strAt(rva uint32, limit int) (string, int64, bool) {
	s, off, ok := p.bytesAt(rva, limit)
	return s, off, ok && utf8.ValidString(s)
}

// importByName is YARA-X's parse_import_by_name at rva: a hint of two
// bytes, then a name of 1 to maxFuncName bytes, every one printable
// ASCII and not a space. The name ends at a NUL, at the end of the file
// or at maxFuncName bytes. It returns the name and its file offset.
func (p *parser) importByName(rva uint32) (string, int64, bool) {
	off, ok := p.rva(rva)
	if !ok || off+2 > p.size {
		return "", -1, false
	}
	s, _ := obj.CString(p.data, obj.U64(off+2), maxFuncName)
	if s == "" {
		return "", -1, false
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return "", -1, false
		}
	}
	return s, off + 2, true
}
