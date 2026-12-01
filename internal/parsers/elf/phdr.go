package elf

import (
	"encoding/binary"

	"staticbench/internal/parsers/obj"
)

const ptGNUEHFrame = 0x6474e550

// GNUEHFrame returns the virtual address of the PT_GNU_EH_FRAME segment
// (.eh_frame_hdr) of the ELF file in data, re-reading only the program
// headers Parse already checked. The function maps use it to find
// .eh_frame when the section headers are gone.
func GNUEHFrame(data []byte) (vaddr uint64, ok bool) {
	if len(data) < 52 || string(data[:4]) != "\x7fELF" {
		return 0, false
	}
	var o binary.ByteOrder = binary.LittleEndian
	if data[5] == 2 {
		o = binary.BigEndian
	}
	is64 := data[4] == 2
	var phoff, phentsize, phnum uint64
	if is64 {
		if len(data) < 64 {
			return 0, false
		}
		phoff, phentsize, phnum = o.Uint64(data[32:]), uint64(o.Uint16(data[54:])), uint64(o.Uint16(data[56:]))
		if phentsize < 56 {
			return 0, false
		}
	} else {
		phoff, phentsize, phnum = uint64(o.Uint32(data[28:])), uint64(o.Uint16(data[42:])), uint64(o.Uint16(data[44:]))
		if phentsize < 32 {
			return 0, false
		}
	}
	if phoff > uint64(len(data)) {
		return 0, false
	}
	for i := range phnum {
		h, ok := obj.Bytes(data, phoff+i*phentsize, phentsize)
		if !ok {
			return 0, false
		}
		if o.Uint32(h) != ptGNUEHFrame {
			continue
		}
		if is64 {
			return o.Uint64(h[16:]), true
		}
		return uint64(o.Uint32(h[8:])), true
	}
	return 0, false
}
