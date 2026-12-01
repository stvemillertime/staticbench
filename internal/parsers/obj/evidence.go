package obj

import (
	"cmp"
	"strconv"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
)

// Evidence converts f's features to KindFeature evidence on buffer id: one
// Evidence per distinct key, in first-seen order, with the spans of every
// occurrence. Values are normalized with the rule for the mirrored YARA-X
// path when there is one, so sb.pe.imports normalizes like pe.imports.
// Features whose key is invalid (a value over 4096 bytes) are skipped and
// counted.
func (f *File) Evidence(id evidence.BufferID) (out []evidence.Evidence, skipped int) {
	idx := map[string]int{}
	for _, ft := range f.Features {
		norm := evidence.NormalizeFeatureValue(cmp.Or(ft.Mirror, ft.Path), ft.Value)
		k, err := evidence.FeatureKey(ft.Path, norm)
		if err != nil {
			skipped++
			continue
		}
		key := k.String()
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			e := evidence.New(k, source(ft.Path), ft.Value)
			e.Meta = map[string]string{"path": ft.Path}
			if ft.Mirror != "" {
				e.Meta["mirror"] = ft.Mirror
			}
			if ft.Len > 0 {
				e.Meta["length"] = strconv.Itoa(ft.Len)
			}
			out = append(out, e)
		}
		for _, s := range ft.Spans {
			out[i].Spans = append(out[i].Spans, evidence.Span{BufferID: id, Offset: s.Offset, Length: s.Length, Label: s.Label})
		}
	}
	return out, skipped
}

// RegionEvidence returns one KindRegion Evidence per region of f, keyed by
// the sha256 of its bytes in data, with identical regions merged. It hashes
// under buffer.Guard, so a truncated mapping returns the fault.
func (f *File) RegionEvidence(id evidence.BufferID, data []byte) (out []evidence.Evidence, err error) {
	err = buffer.Guard(func() {
		idx := map[string]int{}
		// A hostile resource tree points thousands of entries at the same
		// bytes: each range is hashed once.
		type kr struct {
			kind string
			r    Range
		}
		keys := map[kr]evidence.Key{}
		for _, r := range f.Regions {
			k, seen := keys[kr{r.Kind, r.Range}]
			if !seen {
				b, ok := Bytes(data, U64(r.Offset), U64(r.Length))
				if !ok {
					continue
				}
				var kerr error
				if k, kerr = evidence.RegionKey(r.Kind, b); kerr != nil {
					continue
				}
				keys[kr{r.Kind, r.Range}] = k
			}
			key := k.String()
			i, seen := idx[key]
			if !seen {
				i = len(out)
				idx[key] = i
				e := evidence.New(k, "sb."+strings.TrimSuffix(f.Format, "-fat"), r.Name)
				out = append(out, e)
			}
			out[i].Spans = append(out[i].Spans, evidence.Span{BufferID: id, Offset: r.Offset, Length: r.Length, Label: r.Name})
		}
	})
	return out, err
}

// source is the pseudo-module: the first two path segments ("sb.pe").
func source(path string) string {
	if i := strings.IndexByte(path, '.'); i >= 0 {
		if j := strings.IndexByte(path[i+1:], '.'); j >= 0 {
			return path[:i+1+j]
		}
	}
	return path
}
