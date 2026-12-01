package gen

import "encoding/binary"

// HoodInfo says where HoodPE put things, as VAs.
type HoodInfo struct {
	Base                     uint64
	Text, Rdata, Data        uint64
	Loader, Dull, Thunk, Cfg uint64 // the functions (.pdata), in address order
	URL, Agent, DLL          uint64 // "http://gate.example/x.php", "Mozilla/4.0 (sbgen)", "kernel32.dll"
	Table                    uint64 // a strings table of Cfg1, Cfg2, Cfg3
	Cfg1, Cfg2, Cfg3         uint64 // "cfg_alpha_1", "cfg_beta_22", "cfg_gamma_333"
	Const                    uint64 // the VA of Loader's mov eax, 0x7b3c19a5
	ConstValue               uint32
	// Slots are the IAT slots by name.
	Slots map[string]uint64
}

// HoodPE builds an inert PE32+ x64 for string neighborhoods:
// Loader references two rare strings, InternetOpenA and
// VirtualAllocEx, a constant and a strings table; Dull references
// "kernel32.dll" and GetModuleHandleA; Thunk is an import thunk through
// GetProcAddress; Cfg references the third table string directly and
// calls the thunk. Every pointer in .rdata is relocated. The code is only
// decoded and scanned, never run.
//
// Layout: .text 0x1000, .rdata 0x2000, .data 0x3000, then .pdata,
// .xdata, .idata and .reloc.
func HoodPE() ([]byte, HoodInfo) {
	build := func(slots map[string]uint64) ([]byte, HoodInfo) {
		base := peImageBase(true, false)
		in := HoodInfo{Base: base, Text: base + 0x1000, Rdata: base + 0x2000, Data: base + 0x3000, Slots: slots}
		in.Loader, in.Dull, in.Thunk, in.Cfg = in.Text, in.Text+0x60, in.Text+0xa0, in.Text+0xc0
		in.URL, in.Agent, in.DLL = in.Rdata, in.Rdata+0x20, in.Rdata+0x40
		in.Cfg1, in.Cfg2, in.Cfg3 = in.Rdata+0x50, in.Rdata+0x60, in.Rdata+0x70
		in.Table = in.Rdata + 0x80
		in.ConstValue = 0x7b3c19a5
		le := binary.LittleEndian
		text := make([]byte, 0x100)
		for i := range text {
			text[i] = 0xcc
		}
		slot := func(n string) uint64 {
			if s, ok := slots[n]; ok {
				return s
			}
			return in.Data // the first pass: any loaded address
		}
		at := uint64(0)
		emit := func(fn uint64, b ...byte) uint64 {
			if fn != 0 {
				at = fn
			}
			va := at
			copy(text[at-in.Text:], b)
			at += uint64(len(b))
			return va
		}
		rip := func(va uint64, n int, to uint64) { // the disp32 ends n bytes before the next instruction
			next := va + uint64(n)                                                    //nolint:gosec // small
			le.PutUint32(text[next-4-in.Text:], uint32(int32(int64(to)-int64(next)))) //nolint:gosec // small
		}
		rel := func(va, to uint64) { le.PutUint32(text[va+1-in.Text:], uint32(int32(int64(to)-int64(va+5)))) } //nolint:gosec // small

		// Loader.
		rip(emit(in.Loader, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.URL)   // lea rcx, [rip+URL]
		rip(emit(0, 0x48, 0x8d, 0x15, 0, 0, 0, 0), 7, in.Agent)         // lea rdx, [rip+Agent]
		rip(emit(0, 0xff, 0x15, 0, 0, 0, 0), 6, slot("InternetOpenA"))  // call [rip+InternetOpenA]
		rip(emit(0, 0xff, 0x15, 0, 0, 0, 0), 6, slot("VirtualAllocEx")) // call [rip+VirtualAllocEx]
		in.Const = emit(0, 0xb8, 0, 0, 0, 0)                            // mov eax, ConstValue
		le.PutUint32(text[in.Const+1-in.Text:], in.ConstValue)
		emit(0, 0x48, 0x83, 0xec, 0x28)                         // sub rsp, 0x28
		rip(emit(0, 0x4c, 0x8d, 0x05, 0, 0, 0, 0), 7, in.Table) // lea r8, [rip+Table]
		emit(0, 0xc3)                                           // ret
		// Dull.
		rip(emit(in.Dull, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.DLL)       // lea rcx, [rip+DLL]
		rip(emit(0, 0xff, 0x15, 0, 0, 0, 0), 6, slot("GetModuleHandleA")) // call [rip+GetModuleHandleA]
		emit(0, 0xc3)
		// Thunk.
		rip(emit(in.Thunk, 0xff, 0x25, 0, 0, 0, 0), 6, slot("GetProcAddress")) // jmp [rip+GetProcAddress]
		// Cfg.
		rip(emit(in.Cfg, 0x48, 0x8d, 0x0d, 0, 0, 0, 0), 7, in.Cfg3) // lea rcx, [rip+Cfg3]
		rel(emit(0, 0xe8, 0, 0, 0, 0), in.Thunk)                    // call Thunk
		emit(0, 0xc3)

		rdata := make([]byte, 0xa0)
		copy(rdata, "http://gate.example/x.php\x00")
		copy(rdata[0x20:], "Mozilla/4.0 (sbgen)\x00")
		copy(rdata[0x40:], "kernel32.dll\x00")
		copy(rdata[0x50:], "cfg_alpha_1\x00")
		copy(rdata[0x60:], "cfg_beta_22\x00")
		copy(rdata[0x70:], "cfg_gamma_333\x00")
		var relocs []uint32
		for i, to := range []uint64{in.Cfg1, in.Cfg2, in.Cfg3} {
			p := in.Table + uint64(8*i) //nolint:gosec // i < 3
			le.PutUint64(rdata[p-in.Rdata:], to)
			relocs = append(relocs, uint32(p-base)) //nolint:gosec // inside the image
		}
		data := make([]byte, 0x40)
		opts := []Option{Section(".text", text), Section(".rdata", rdata), Section(".data", data),
			Imports("WININET.dll", "InternetOpenA"),
			Imports("KERNEL32.dll", "VirtualAllocEx", "GetModuleHandleA", "GetProcAddress"),
			Relocs(relocs...),
			Functions(Func{Off: 0, Size: 0x40}, Func{Off: 0x60, Size: 0x20}, Func{Off: 0xa0, Size: 0x8}, Func{Off: 0xc0, Size: 0x20})}
		return PE(opts...), in
	}
	imps := []importDLL{
		{dll: "WININET.dll", funcs: []string{"InternetOpenA"}},
		{dll: "KERNEL32.dll", funcs: []string{"VirtualAllocEx", "GetModuleHandleA", "GetProcAddress"}},
	}
	_, _, iat := buildIdata(0x6000, true, imps) // .idata after .pdata and .xdata, as in XrefPE
	slots := map[string]uint64{}
	va := peImageBase(true, false) + uint64(iat.VirtualAddress)
	for _, d := range imps {
		for _, fn := range d.funcs {
			slots[fn] = va
			va += 8
		}
		va += 8 // the DLL's null thunk
	}
	return build(slots)
}
