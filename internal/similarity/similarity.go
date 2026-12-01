// Package similarity computes the hashes that tie one file to another:
// section sha256 and TLSH, the PE
// authentihash and icon dHash, the ELF telfhash, the .NET MVID and
// typelib GUID, the Go build ID and, when it is turned on, ssdeep. Each
// is an sb.* feature with the file span it was computed from, so the
// features adapter turns it into feature Evidence with prevalence, a
// pivot and jump-to like any other.
//
// They are computed here and not in the parsers because they hash the
// file's bytes a second time: parsers.Parse is what the Structure view
// and the code model wait for, and it stays a walk over headers.
//
// The whole file's TLSH is not a feature: it is in the sample row
// (buffer.ComputeDigests), and its pivot is the Neighbors panel, which
// asks for the nearest digests instead of an equal one. The Rich header
// hash and the imphash come from the PE parser (sb.pe.rich.hash,
// sb.pe.imphash).
package similarity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/glaslos/tlsh"

	"staticbench/internal/buffer"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
)

// Options choose the optional hashes.
type Options struct {
	// SSDeep adds sb.file.ssdeep. It is off unless config.toml's
	// [similarity] ssdeep says otherwise: it is one more pass over every
	// file for a hash nothing here compares, kept for looking a sample
	// up in feeds that publish it.
	SSDeep bool
}

// MaxSections caps the sections hashed in one file; a file with more
// names "sb.<fmt>.sections" in Result.Capped.
const MaxSections = 256

// tlshMin is TLSH's minimum input.
const tlshMin = 50

// Result is what Features found.
type Result struct {
	Features []obj.Feature
	Capped   []string
}

// Features computes the hashes for data, whose object-file parse is f
// (nil for a document or a raw buffer, which get only the whole-file
// hashes). It reads data under buffer.Guard, so a truncated mapping is
// the returned fault, and stops between hashes when ctx is done.
func Features(ctx context.Context, data []byte, f *obj.File, o Options) (Result, error) {
	b := &builder{ctx: ctx, data: data}
	err := buffer.Guard(func() { b.run(f, o) })
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	return Result{Features: b.out, Capped: b.capped}, nil
}

type builder struct {
	ctx    context.Context
	data   []byte
	out    []obj.Feature
	capped []string
}

func (b *builder) add(path, value, mirror string, spans ...obj.Loc) {
	kept := spans[:0:0]
	for _, s := range spans {
		if s.Length > 0 && s.Offset >= 0 && s.End() <= int64(len(b.data)) {
			kept = append(kept, s)
		}
	}
	b.out = append(b.out, obj.Feature{Path: path, Value: value, Mirror: mirror, Spans: kept})
}

func (b *builder) done() bool { return b.ctx.Err() != nil }

func (b *builder) run(f *obj.File, o Options) {
	if o.SSDeep && len(b.data) > 0 {
		b.add("sb.file.ssdeep", SSDeep(b.data), "")
	}
	if f == nil || f.Document() || b.done() {
		return
	}
	mod := "sb." + strings.TrimSuffix(f.Format, "-fat")
	if f.Slices != nil {
		n := 0
		for _, s := range f.Slices {
			n = b.sections(mod, s.Sections, n)
		}
	} else {
		b.sections(mod, f.Sections, 0)
	}
	if b.done() {
		return
	}
	switch f.Format {
	case format.PE:
		b.authentihash()
		b.icon(f)
		b.dotnet(f)
	case format.ELF:
		b.telfhash(f)
	}
	if !b.done() {
		b.goBuildID()
	}
}

// sections adds the sha256 and the TLSH of each section's bytes in the
// file. n is how many were hashed before (a fat binary's earlier
// slices); the new count is returned.
func (b *builder) sections(mod string, secs []obj.Section, n int) int {
	for _, s := range secs {
		raw, ok := obj.Bytes(b.data, obj.U64(s.Offset), obj.U64(s.Size))
		if s.Size <= 0 || s.Offset < 0 || !ok {
			continue
		}
		if n == MaxSections {
			b.capped = append(b.capped, mod+".sections")
			return n + 1
		}
		if n > MaxSections || b.done() {
			return n
		}
		n++
		name := s.Name
		if s.Segment != "" {
			name = s.Segment + "," + s.Name
		}
		loc := obj.L(s.Offset, s.Size, name)
		sum := sha256.Sum256(raw)
		b.add(mod+".sections.sha256", hex.EncodeToString(sum[:]), "", loc)
		if t := TLSH(raw); t != "" {
			b.add(mod+".sections.tlsh", t, "", loc)
		}
	}
	return n
}

// TLSH is data's digest in the "T1" form (70 upper-case hex digits after
// the prefix), or "" when data is under 50 bytes or too uniform to have
// one. The caller guards the read.
func TLSH(data []byte) string {
	if len(data) < tlshMin {
		return ""
	}
	h, err := tlsh.HashBytes(data)
	if err != nil { // under 50 bytes, or buckets too empty to rank
		return ""
	}
	return "T1" + strings.ToUpper(h.String())
}

// authentihash adds sb.pe.authentihash: the sha256 Authenticode would
// sign, for every PE and not only a signed one, so that a copy with its
// signature stripped has the value of the signed file it came from. The
// span is the certificate table, when there is one.
func (b *builder) authentihash() {
	h := sha256.New()
	cert, ok := pe.Authentihash(b.data, h)
	if !ok {
		return
	}
	b.add("sb.pe.authentihash", hex.EncodeToString(h.Sum(nil)), "", obj.L(cert.Offset, cert.Length, "certificate table"))
}
