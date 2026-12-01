// Package raw reads a buffer no format claims (shellcode, a decoded
// blob, a dump) into the document model of internal/parsers/obj: an
// entropy map of the bytes, and the sb.raw.* features:
// GetPC sequences, API-hash constants, and
// executable images embedded in the buffer.
//
// It matches byte patterns and nothing more: no instruction is decoded
// and nothing is executed. It reads at most MaxScan bytes.
package raw

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	// MaxScan bounds what is read; a longer buffer is capped (File.Capped
	// names sb.raw).
	MaxScan = 16 << 20
	// maxWindows is how many entropy windows the buffer is cut into.
	maxWindows = 256
	minWindow  = 256
	maxSpans   = 16
	maxHits    = 4096
	// near: API hashes with no instruction in front of them count when
	// three sit within this many bytes (a table of them).
	near = 64
)

// Parse reads data as a raw buffer. It has no malformed input: err is
// only a *buffer.FaultError from a truncated mapping.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	var f *obj.File
	if gerr := buffer.Guard(func() { f = parse(data, obj.Stop(ctx)); f.Finish() }); gerr != nil {
		return nil, gerr
	}
	return f, nil
}

func parse(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	f.Format, f.Title = format.Unknown, "raw data"
	d := data
	if len(d) > MaxScan {
		d = d[:MaxScan]
		f.Capped = append(f.Capped, "sb.raw")
	}
	if len(d) == 0 {
		return f
	}
	entropyMap(f, d)
	p := &finder{f: f, d: d, idx: map[string]int{}}
	p.getPC()
	p.apiHashes()
	p.embedded()
	return f
}

// --- the entropy map ---

type window struct {
	class   string
	off, n  int64
	entropy float64 // summed over its windows, weighted by bytes
}

func entropyMap(f *obj.File, d []byte) {
	w := max(minWindow, 1<<bits.Len(uint(len(d)-1)/maxWindows))
	var runs []window
	share := map[string]int64{}
	for off := 0; off < len(d); off += w {
		b := d[off:min(off+w, len(d))]
		class, h := classify(b)
		share[class] += int64(len(b))
		if k := len(runs) - 1; k >= 0 && runs[k].class == class {
			runs[k].n += int64(len(b))
			runs[k].entropy += h * float64(len(b))
			continue
		}
		runs = append(runs, window{class: class, off: int64(off), n: int64(len(b)), entropy: h * float64(len(b))})
	}
	m := obj.Part{Label: fmt.Sprintf("entropy map (%d runs)", len(runs)), Detail: fmt.Sprintf("%s windows", size(int64(w))), Open: true}
	for _, r := range runs {
		m.Children = append(m.Children, obj.Part{Label: fmt.Sprintf("%#x %s", r.off, r.class),
			Detail: fmt.Sprintf("ent %.1f %s", r.entropy/float64(r.n), size(r.n)), Range: obj.Range{Offset: r.off, Length: r.n}})
	}
	f.Parts = append(f.Parts, m)
	// The profile: the class most of the buffer is.
	classes := make([]string, 0, len(share))
	for c := range share {
		classes = append(classes, c)
	}
	sort.Slice(classes, func(i, j int) bool {
		if share[classes[i]] != share[classes[j]] {
			return share[classes[i]] > share[classes[j]]
		}
		return classes[i] < classes[j]
	})
	f.Add("sb.raw.profile", classes[0], "")
	f.Title = "raw data · mostly " + classes[0]
}

// classify names one window: fill (one byte value), text, packed (dense
// enough to be compressed or encrypted), or data.
func classify(b []byte) (string, float64) {
	var hist [256]int
	text := 0
	for _, c := range b {
		hist[c]++
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			text++
		}
	}
	h, total := 0.0, float64(len(b))
	for _, k := range hist {
		if k > 0 {
			q := float64(k) / total
			h -= q * math.Log2(q)
		}
	}
	// A window's entropy cannot pass log2 of its length, and random
	// bytes fall about a bit short of that in a small window (256 of
	// them measure 7.2): the bar comes down with the window.
	dense := min(7.2, math.Log2(total)-1.1)
	switch {
	case h == 0:
		return "fill", h
	case text*10 >= len(b)*9:
		return "text", h
	case h >= dense && len(b) >= 64:
		return "packed", h
	}
	return "data", h
}

// --- patterns ---

type finder struct {
	f   *obj.File
	d   []byte
	idx map[string]int
}

func (p *finder) add(path, value string, loc obj.Loc) {
	k := path + "\x00" + value
	if i, ok := p.idx[k]; ok {
		if ft := &p.f.Features[i]; len(ft.Spans) < maxSpans {
			ft.Spans = append(ft.Spans, loc)
		}
		return
	}
	p.idx[k] = len(p.f.Features)
	p.f.Add(path, value, "", loc)
}

// getPC finds the sequences position-independent code uses to learn its
// own address.
func (p *finder) getPC() {
	d := p.d
	n := len(d)
	le := binary.LittleEndian
	var hits []obj.Part
	hit := func(i, ln int, name string) {
		p.add("sb.raw.getpc", name, obj.L(int64(i), int64(ln), name))
		if len(hits) < 64 {
			hits = append(hits, obj.Part{Label: fmt.Sprintf("%#x %s", i, name), Range: obj.Range{Offset: int64(i), Length: int64(ln)},
				Path: "sb.raw.getpc", Value: name})
		}
	}
	for i := 0; i+6 <= n; i++ {
		switch d[i] {
		case 0xe8:
			switch rel := le.Uint32(d[i+1:]); {
			case rel == 0 && d[i+5] >= 0x58 && d[i+5] <= 0x5f:
				hit(i, 6, "call-pop") // call $+5; pop reg
			case rel == 0xffffffff && (d[i+5] >= 0xc0 && d[i+5] <= 0xc3 || d[i+5] == 0xff):
				hit(i, 6, "call-self") // call $+4: the next bytes run from inside the call
			}
		case 0xeb:
			// jmp short to a call that comes back to a pop.
			t := i + 2 + int(d[i+1])
			if d[i+1] < 0x80 && t+5 <= n && d[t] == 0xe8 && d[i+2] >= 0x58 && d[i+2] <= 0x5f {
				if rel := int32(le.Uint32(d[t+1:])); rel < 0 && t+5+int(rel) == i+2 { //nolint:gosec // a signed displacement
					hit(i, 3, "jmp-call-pop")
				}
			}
		case 0xd9:
			if d[i+1] == 0x74 && d[i+2] == 0x24 && d[i+3] == 0xf4 {
				hit(i, 4, "fnstenv") // fnstenv [esp-0xc]
			}
		case 0x48, 0x4c:
			// lea reg, [rip-7]: the instruction's own address.
			if i+7 <= n && d[i+1] == 0x8d && d[i+2]&0xc7 == 0x05 && le.Uint32(d[i+3:]) == 0xfffffff9 {
				hit(i, 7, "lea-rip")
			}
		}
	}
	if len(hits) > 0 {
		p.f.Parts = append(p.f.Parts, obj.Part{Label: fmt.Sprintf("GetPC sequences (%d)", len(hits)), Open: true, Children: hits})
	}
}

// apiHashes finds 32-bit constants that are the hash of a Windows API
// name under the two schemes shellcode has used for twenty years.
func (p *finder) apiHashes() {
	d := p.d
	le := binary.LittleEndian
	type cand struct {
		off  int
		name string
		code bool // an instruction that loads or compares a constant is in front
	}
	var cands []cand
	for i := 0; i+4 <= len(d) && len(cands) < maxHits; i++ {
		v := le.Uint32(d[i:])
		if hashBits[v&0xffff>>6]&(1<<(v&63)) == 0 {
			continue
		}
		name, ok := hashes[v]
		if !ok {
			continue
		}
		code := false
		if i >= 1 {
			c := d[i-1]
			code = c == 0x68 || c >= 0xb8 && c <= 0xbf || c == 0x3d
		}
		if !code && i >= 2 {
			code = d[i-2] == 0x81 && d[i-1] >= 0xf8 || d[i-2] == 0x41 && d[i-1] >= 0xb8 && d[i-1] <= 0xbf
		}
		cands = append(cands, cand{i, name, code})
	}
	var rows []obj.Part
	for k, c := range cands {
		ok := c.code
		if !ok { // a table: two more within reach
			around := 0
			for j := k - 1; j >= 0 && c.off-cands[j].off <= near; j-- {
				around++
			}
			for j := k + 1; j < len(cands) && cands[j].off-c.off <= near; j++ {
				around++
			}
			ok = around >= 2
		}
		if !ok {
			continue
		}
		p.add("sb.raw.api_hashes", c.name, obj.L(int64(c.off), 4, c.name))
		if len(rows) < 256 {
			rows = append(rows, obj.Part{Label: fmt.Sprintf("%#x %s", c.off, c.name), Detail: fmt.Sprintf("%#08x", le.Uint32(d[c.off:])),
				Range: obj.Range{Offset: int64(c.off), Length: 4}, Path: "sb.raw.api_hashes", Value: c.name})
		}
	}
	if len(rows) > 0 {
		p.f.Parts = append(p.f.Parts, obj.Part{Label: fmt.Sprintf("API hashes (%d)", len(rows)), Open: true, Children: rows})
	}
}

// embedded finds executable images by their headers, as format.Sniff
// reads them. (The carver lists them with lengths; this is the fact for
// the index: a blob that holds a PE.)
func (p *finder) embedded() {
	d := p.d
	found := 0
	for _, m := range []struct {
		magic []byte
		kind  string
	}{{[]byte("MZ"), format.PE}, {[]byte("\x7fELF"), format.ELF}, {[]byte{0xcf, 0xfa, 0xed, 0xfe}, format.MachO}, {[]byte{0xce, 0xfa, 0xed, 0xfe}, format.MachO}} {
		for at := 1; at < len(d) && found < maxHits; {
			i := bytes.Index(d[at:], m.magic)
			if i < 0 {
				break
			}
			k := at + i
			at = k + 1
			fi := format.Sniff(d[k:])
			if fi.Format != m.kind || m.kind == format.ELF && (fi.Bits == 0 || fi.Endian == "" || len(d)-k < 52) ||
				m.kind == format.MachO && (fi.Arch == "" || len(d)-k < 32) {
				continue
			}
			found++
			v := fi.Format
			if fi.Arch != "" {
				v += " " + fi.Arch
			}
			p.add("sb.raw.embedded", v, obj.L(int64(k), int64(min(len(d)-k, 0x40)), "header"))
		}
	}
}

// --- the hash table ---

// apis are the functions shellcode resolves by hash, by module.
var apis = map[string][]string{
	"kernel32.dll": {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "GetProcAddress", "VirtualAlloc", "VirtualAllocEx",
		"VirtualProtect", "VirtualFree", "CreateProcessA", "CreateProcessW", "WinExec", "ExitProcess", "ExitThread", "CreateThread",
		"CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory", "OpenProcess", "CreateFileA", "CreateFileW", "WriteFile",
		"ReadFile", "CloseHandle", "GetTempPathA", "WaitForSingleObject", "Sleep", "GetModuleHandleA", "GetModuleFileNameA",
		"SetUnhandledExceptionFilter", "GetLastError", "TerminateProcess", "CreateFileMappingA", "MapViewOfFile", "DeleteFileA",
		"GetSystemDirectoryA", "GetTickCount", "lstrcatA", "lstrlenA", "HeapAlloc", "GetProcessHeap", "IsDebuggerPresent",
		"CreateToolhelp32Snapshot", "Process32First", "Process32Next", "ResumeThread", "SetThreadContext", "GetThreadContext"},
	"ntdll.dll": {"RtlExitUserThread", "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
		"RtlMoveMemory", "LdrLoadDll", "LdrGetProcedureAddress", "NtUnmapViewOfSection", "RtlDecompressBuffer"},
	"ws2_32.dll": {"WSAStartup", "WSASocketA", "socket", "connect", "bind", "listen", "accept", "recv", "send", "closesocket",
		"gethostbyname", "ioctlsocket", "select", "WSAGetLastError"},
	"wininet.dll": {"InternetOpenA", "InternetConnectA", "HttpOpenRequestA", "HttpSendRequestA", "InternetReadFile",
		"InternetOpenUrlA", "InternetSetOptionA", "InternetCloseHandle", "HttpQueryInfoA", "InternetErrorDlg"},
	"winhttp.dll":  {"WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData"},
	"urlmon.dll":   {"URLDownloadToFileA", "URLDownloadToFileW"},
	"shell32.dll":  {"ShellExecuteA", "ShellExecuteW", "ShellExecuteExA"},
	"user32.dll":   {"MessageBoxA", "GetDesktopWindow"},
	"advapi32.dll": {"RegOpenKeyExA", "RegSetValueExA", "CryptAcquireContextA", "CryptDecrypt", "RevertToSelf", "OpenProcessToken"},
	"msvcrt.dll":   {"system", "malloc", "memcpy"},
}

var (
	hashes   = map[uint32]string{}
	hashBits [1024]uint64 // which low 16 bits a known hash has
)

func init() {
	for mod, fns := range apis {
		m := moduleHash(mod)
		for _, fn := range fns {
			for v, name := range map[uint32]string{Ror13(fn): "ror13:" + fn, m + ror13z(fn): "ror13-module:" + mod + "!" + fn} {
				if v == 0 {
					continue
				}
				if _, dup := hashes[v]; !dup {
					hashes[v] = name
					hashBits[v&0xffff>>6] |= 1 << (v & 63)
				}
			}
		}
	}
}

// Ror13 is the classic hash of an API name: for each character, rotate
// right 13 and add.
func Ror13(name string) uint32 {
	var h uint32
	for i := 0; i < len(name); i++ {
		h = bits.RotateLeft32(h, -13) + uint32(name[i])
	}
	return h
}

// ror13z is Ror13 over the name and its terminating NUL, as the
// module-qualified scheme hashes a function name.
func ror13z(name string) uint32 { return bits.RotateLeft32(Ror13(name), -13) }

// moduleHash is the module half of the module-qualified scheme
// (Metasploit's block_api): the UTF-16 name as the loader stores it,
// upper-cased, with its terminator, a byte at a time.
func moduleHash(mod string) uint32 {
	var h uint32
	for _, c := range []byte(strings.ToUpper(mod) + "\x00") {
		h = bits.RotateLeft32(h, -13) + uint32(c)
		h = bits.RotateLeft32(h, -13) // the high byte of the UTF-16 unit
	}
	return h
}

// ModuleRor13 is the module-qualified hash of mod!fn.
func ModuleRor13(mod, fn string) uint32 { return moduleHash(mod) + ror13z(fn) }

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return strconv.FormatInt(n, 10) + " B"
}
