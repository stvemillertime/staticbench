package adapters

import (
	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers/dotnet"
	"staticbench/internal/parsers/pe"
)

// StringUS is the Meta type of a .NET user string: an entry of the #US
// heap, the literals the code loads (ldstr), each where its UTF-16 is.
const StringUS = "us"

// clrDirectory is the PE data directory of the CLR header.
const clrDirectory = 14

// userStrings is the #US heap of a .NET PE as string Evidence: one per
// text, a span per entry, Meta type "us" and encoding utf-16le, keyed as
// strx keys a wide string of that text, so the two are one string. Every
// entry is one, however short, whatever its characters (the empty ones
// skipped). Any other buffer, or a fault reading the mapping, gives none:
// the strx strings stand on their own.
func userStrings(buf *evidence.Buffer, source string) []evidence.Evidence {
	data := buf.Data
	if format.Sniff(data).Format != format.PE {
		return nil
	}
	rva, size, ok := pe.Directory(data, clrDirectory)
	if !ok {
		return nil
	}
	var out []evidence.Evidence
	_ = buffer.Guard(func() {
		f, _ := pe.Parse(data)
		if f == nil {
			return
		}
		us := dotnet.UserStrings(f, data, rva, size)
		meta := map[string]string{"type": StringUS, "encoding": evidence.EncUTF16LE}
		idx := map[string]int{}
		for _, s := range us {
			if s.Text == "" {
				continue
			}
			i, seen := idx[s.Text]
			if !seen {
				i = len(out)
				idx[s.Text] = i
				e := evidence.New(evidence.StringValueKey(evidence.EncUTF16LE, s.Text), source, s.Text)
				e.Meta = meta
				out = append(out, e)
			}
			if len(out[i].Spans) < MaxSpansPerString {
				out[i].Spans = append(out[i].Spans, evidence.Span{BufferID: buf.ID, Offset: s.At.Offset, Length: s.At.Length, Label: evidence.EncUTF16LE})
			}
		}
	})
	return out
}
