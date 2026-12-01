package obj

import "fmt"

// MaxPartDepth bounds how deep a document's Parts nest; MaxParts how
// many one parse keeps (a parser that stops there says so in Capped).
const (
	MaxPartDepth = 16
	MaxParts     = 4096
)

// Validate checks that every location in f (and its slices) lies inside a
// buffer of size bytes. The parsers guarantee it for any input; the fuzzers
// assert it.
func (f *File) Validate(size int64) error {
	in := func(what string, off, n int64) error {
		if off < 0 || n < 0 || off > size || n > size-off {
			return fmt.Errorf("%s [%d,+%d) outside %d bytes", what, off, n, size)
		}
		return nil
	}
	if f.EntryOffset < -1 || f.EntryOffset >= size && f.EntryOffset != -1 {
		return fmt.Errorf("entry offset %d outside %d bytes", f.EntryOffset, size)
	}
	for _, s := range f.Sections {
		if s.Size > 0 {
			if err := in("section "+s.Name, s.Offset, s.Size); err != nil {
				return err
			}
		}
	}
	for _, m := range f.Mappings {
		if err := in("mapping", m.Offset, m.Size); err != nil {
			return err
		}
	}
	for _, s := range f.Symbols {
		if s.Offset < -1 || s.Offset >= size && s.Offset != -1 {
			return fmt.Errorf("symbol %q offset %d outside %d bytes", s.Name, s.Offset, size)
		}
		if s.Entry.Length > 0 {
			if err := in("symbol entry "+s.Name, s.Entry.Offset, s.Entry.Length); err != nil {
				return err
			}
		}
	}
	for _, r := range f.Regions {
		if r.Length <= 0 {
			return fmt.Errorf("region %s/%s is empty", r.Kind, r.Name)
		}
		if err := in("region "+r.Kind, r.Offset, r.Length); err != nil {
			return err
		}
	}
	for _, ft := range f.Features {
		for _, l := range ft.Spans {
			if l.Length <= 0 {
				return fmt.Errorf("feature %s=%q has an empty span", ft.Path, ft.Value)
			}
			if err := in("feature "+ft.Path, l.Offset, l.Length); err != nil {
				return err
			}
		}
	}
	var parts func(ps []Part, depth int) error
	parts = func(ps []Part, depth int) error {
		if depth > MaxPartDepth {
			return fmt.Errorf("parts nested deeper than %d", MaxPartDepth)
		}
		for _, p := range ps {
			if p.Length != 0 || p.Offset != 0 {
				if err := in("part "+p.Label, p.Offset, p.Length); err != nil {
					return err
				}
			}
			if err := parts(p.Children, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := parts(f.Parts, 0); err != nil {
		return err
	}
	libs := map[string]bool{}
	for _, l := range f.Libraries {
		if f.Slices != nil && libs[l] {
			return fmt.Errorf("library %q twice in a fat file", l)
		}
		libs[l] = true
	}
	for _, sl := range f.Slices {
		if err := sl.Validate(size); err != nil {
			return fmt.Errorf("slice %s: %w", sl.Arch, err)
		}
		// A slice's own rows (the Structures view's branch for it) lie
		// in it.
		r := sl.SliceRange
		inSlice := func(what string, off, n int64) error {
			if off < r.Offset || off+n > r.End() {
				return fmt.Errorf("slice %s: %s [%d,+%d) outside the slice [%d,+%d)", sl.Arch, what, off, n, r.Offset, r.Length)
			}
			return nil
		}
		if sl.EntryOffset >= 0 {
			if err := inSlice("entry", sl.EntryOffset, 1); err != nil {
				return err
			}
		}
		for _, s := range sl.Sections {
			if s.Size > 0 {
				if err := inSlice("section "+s.Name, s.Offset, s.Size); err != nil {
					return err
				}
			}
		}
		for _, rg := range sl.Regions {
			if err := inSlice("region "+rg.Kind, rg.Offset, rg.Length); err != nil {
				return err
			}
		}
	}
	return nil
}
