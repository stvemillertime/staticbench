package similarity

import (
	"bytes"
	"encoding/binary"

	"staticbench/internal/parsers/obj"
)

// The Go build ID (sb.go.build_id) is what the Go linker stamps on a
// binary: four hashes joined by "/" (the action and content IDs of the
// main package and of the binary). It is in the file's first pages, so
// it survives a packer that leaves the headers alone and anything
// appended to the file, and equal IDs mean one build.
//
// The linker writes it in two ways and `go tool buildid` reads both: an
// ELF note named "Go" of type 4, and for the other formats the text
// `\xff Go build ID: "…"\n \xff` at the start of the code. Both are
// looked for in the first 64 KiB, by content, so a binary with its
// section headers stripped still has one.

const goBuildIDWindow = 64 << 10

var (
	goIDPrefix = []byte("\xff Go build ID: \"")
	goIDSuffix = []byte("\"\n \xff")
)

// GoBuildID finds the build ID in data and where its text is.
func GoBuildID(data []byte) (id string, at int64, ok bool) {
	head := data[:min(len(data), goBuildIDWindow)]
	if i := bytes.Index(head, goIDPrefix); i >= 0 {
		rest := head[i+len(goIDPrefix):]
		if j := bytes.Index(rest, goIDSuffix); j > 0 && j <= 512 && goIDText(rest[:j]) {
			return string(rest[:j]), int64(i + len(goIDPrefix)), true
		}
	}
	// The ELF note: namesz 4, descsz, type 4, "Go\0\0", then the ID.
	for _, bo := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		var pat [4]byte
		bo.PutUint32(pat[:], 4)
		name := append(append([]byte(nil), pat[:]...), "Go\x00\x00"...)
		for from := 0; ; {
			i := bytes.Index(head[from:], name)
			if i < 0 {
				break
			}
			i += from // the type field
			from = i + 1
			if i < 8 || bo.Uint32(head[i-8:]) != 4 {
				continue
			}
			n := bo.Uint32(head[i-4:])
			desc, okd := obj.Bytes(head, uint64(i)+8, uint64(n))
			if n == 0 || n > 512 || !okd || !goIDText(desc) {
				continue
			}
			return string(desc), int64(i) + 8, true
		}
	}
	return "", 0, false
}

// goIDText: printable ASCII with no quote, which is what the linker's
// base64 hashes and their separators are.
func goIDText(b []byte) bool {
	for _, c := range b {
		if c <= ' ' || c >= 0x7f || c == '"' {
			return false
		}
	}
	return len(b) > 0
}

func (b *builder) goBuildID() {
	if id, at, ok := GoBuildID(b.data); ok {
		b.add("sb.go.build_id", id, "", obj.L(at, int64(len(id)), "Go build ID"))
	}
}
