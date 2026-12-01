package samplediff

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
)

// The summary: before the lists, what the two samples
// are to each other. Two builds of one project say so by what they
// share (a PDB path) and by what moved (the compile time, the size, the
// functions, the imports); the lists under it are the detail.

// feature is the raw value of f's feature at path, "" when it has none.
func feature(f *obj.File, path string) string {
	if f == nil {
		return ""
	}
	for i := range f.Features {
		if f.Features[i].Path == path {
			return f.Features[i].Value
		}
	}
	return ""
}

// commas writes n with thousands separators.
func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// apart says how far apart two build times are.
func apart(d time.Duration) string {
	days := int(d.Hours() / 24)
	switch {
	case days >= 730:
		return fmt.Sprintf("%d years", days/365)
	case days >= 60:
		return fmt.Sprintf("%d months", days/30)
	case days >= 2:
		return fmt.Sprintf("%d days", days)
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d minutes", max(int(d.Minutes()), 1))
}

func peTime(f *obj.File) (time.Time, bool) {
	n, err := strconv.ParseUint(feature(f, "sb.pe.timestamp"), 10, 32)
	if err != nil || n == 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(n), 0).UTC(), true //nolint:gosec // 32 bits
}

func (r *Result) summarize(a, b *Input) {
	add := func(label, format string, args ...any) {
		r.Summary = append(r.Summary, Fact{label, fmt.Sprintf(format, args...)})
	}
	// What names the project: the same on both sides, or changed.
	var counts [NumGroups][NumWhere]int
	imphash := ""
	for i := range r.Rows {
		x := &r.Rows[i]
		counts[x.Group][x.Where]++
		path, val := x.Text, ""
		if x.Where != Changed {
			k, err := evidence.ParseKey(x.Key)
			if err != nil || k.Kind != evidence.KindFeature {
				continue
			}
			path, val = k.Path, k.Value
		}
		switch path {
		case "pe.pdb_path":
			switch x.Where {
			case Both:
				add("same project", "both were built with the PDB path %s", val)
			case Changed:
				add("PDB path", "A %s · B %s", x.ValA, x.ValB)
			}
		case "pe.imphash":
			switch x.Where {
			case Both:
				imphash = "the import hash is the same"
			case Changed:
				imphash = "the import hash differs"
			}
		}
	}
	ta, oka := peTime(a.File)
	tb, okb := peTime(b.File)
	if oka && okb {
		switch {
		case ta.Equal(tb):
			add("compiled", "both %s, by their PE timestamps", evidence.StampTime(ta))
		case tb.After(ta):
			add("compiled", "A %s · B %s: B is %s newer, by their PE timestamps", evidence.StampTime(ta), evidence.StampTime(tb), apart(tb.Sub(ta)))
		default:
			add("compiled", "A %s · B %s: A is %s newer, by their PE timestamps", evidence.StampTime(ta), evidence.StampTime(tb), apart(ta.Sub(tb)))
		}
	}
	na, nb := int64(len(a.Data)), int64(len(b.Data))
	switch {
	case na == nb:
		add("size", "both %s bytes", commas(na))
	case nb > na:
		add("size", "A %s bytes · B %s: B is %s larger", commas(na), commas(nb), commas(nb-na))
	default:
		add("size", "A %s bytes · B %s: B is %s smaller", commas(na), commas(nb), commas(na-nb))
	}
	for i := range r.Sections {
		s := &r.Sections[i]
		if !s.Insts {
			continue
		}
		changed, onlyA, onlyB := s.FuncMix()
		moved, _ := Mix(s.Ops)
		// Only what there is: a line of zeros says nothing.
		var parts []string
		part := func(n int, format string) {
			if n > 0 {
				parts = append(parts, fmt.Sprintf(format, commas(int64(n))))
			}
		}
		if changed > 0 {
			t := functions(changed) + " changed"
			frames := 0
			for k := range s.Funcs {
				if _, other := s.Funcs[k].FrameMix(); s.Funcs[k].Where == Changed && other == 0 {
					frames++
				}
			}
			if frames > 0 {
				t += fmt.Sprintf(" (%s only in the size of the frame)", commas(int64(frames)))
			}
			parts = append(parts, t)
		}
		part(onlyA, "%s only in A")
		part(onlyB, "%s only in B")
		part(s.FuncsSame, "%s the same")
		t := strings.Join(parts, ", ")
		if t == "" {
			t = "no function's code changed"
		}
		if moved > 0 {
			t += fmt.Sprintf("; %s addresses moved", commas(int64(moved)))
		}
		add("code", "%s: %s", s.Name, t)
	}
	if im := counts[GroupImport]; im[OnlyA]+im[OnlyB]+im[Both] > 0 {
		t := fmt.Sprintf("%s only in A, %s only in B, %s in both", commas(int64(im[OnlyA])), commas(int64(im[OnlyB])), commas(int64(im[Both])))
		if imphash != "" {
			t += "; " + imphash
		}
		add("imports", "%s", t)
	}
	if st := counts[GroupString]; st[OnlyA]+st[OnlyB]+st[Both] > 0 {
		add("strings", "%s only in A, %s only in B, %s in both", commas(int64(st[OnlyA])), commas(int64(st[OnlyB])), commas(int64(st[Both])))
	}
}

func functions(n int) string {
	if n == 1 {
		return "1 function"
	}
	return commas(int64(n)) + " functions"
}
