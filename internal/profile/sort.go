package profile

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// SortKey is one sort key: a field and a direction.
type SortKey struct {
	Field string
	Desc  bool
}

func (k SortKey) String() string {
	if k.Desc {
		return k.Field + " desc"
	}
	return k.Field + " asc"
}

// Sort is an ordered list of keys; ties fall through to the next key,
// and entries equal on every key keep their input order.
type Sort []SortKey

// SortFields are the sort keys.
var SortFields = []string{"good", "mal", "mal%", "good%", "matches", "offset", "name"}

// DefaultSort is "most diagnostic first": good asc, mal asc.
var DefaultSort = Sort{{"good", false}, {"mal", false}}

// ParseSort reads keys written as "good asc", "mal desc" or "mal" (asc).
func ParseSort(specs []string) (Sort, error) {
	out := make(Sort, 0, len(specs))
	for _, s := range specs {
		parts := strings.Fields(s)
		if len(parts) == 0 || len(parts) > 2 {
			return nil, fmt.Errorf("sort key %q: want \"<field> asc\" or \"<field> desc\"", s)
		}
		f := strings.ToLower(parts[0])
		if goneFields[f] {
			continue
		}
		if !slices.Contains(SortFields, f) {
			return nil, fmt.Errorf("sort key %q: unknown field %q (%s)", s, parts[0], strings.Join(SortFields, ", "))
		}
		k := SortKey{Field: f}
		if len(parts) == 2 {
			switch strings.ToLower(parts[1]) {
			case "asc":
			case "desc":
				k.Desc = true
			default:
				return nil, fmt.Errorf("sort key %q: direction must be asc or desc", s)
			}
		}
		out = append(out, k)
	}
	return out, nil
}

// Strings is the sort as profile TOML writes it.
func (s Sort) Strings() []string {
	out := make([]string, len(s))
	for i, k := range s {
		out[i] = k.String()
	}
	return out
}

// sortVal is one key's value for one entry; ok false sorts last in either
// direction (a string has no goodware count, a file-level rule no offset).
type sortVal struct {
	num float64
	str string
	ok  bool
}

func (s Sort) value(k SortKey, e *session.Entry, env *Env) sortVal {
	switch k.Field {
	case "offset":
		if o, ok := firstOffset(&e.Evidence, buf(env)); ok {
			return sortVal{num: float64(o), ok: true}
		}
		return sortVal{}
	case "name":
		if e.Kind == evidence.KindFeature {
			return sortVal{str: strings.TrimPrefix(e.Key, "feature:"), ok: true}
		}
		return sortVal{str: e.Value, ok: true}
	}
	f := fieldTab[k.Field]
	v, ok := f.num(e, env)
	return sortVal{num: v, ok: ok}
}

func firstOffset(e *evidence.Evidence, b evidence.BufferID) (int64, bool) {
	best, found := int64(0), false
	for i := range e.Spans {
		if sp := e.Spans[i]; b == (evidence.BufferID{}) || sp.BufferID == b {
			if !found || sp.Offset < best {
				best, found = sp.Offset, true
			}
		}
	}
	for i := range e.Children {
		if o, ok := firstOffset(&e.Children[i], b); ok && (!found || o < best) {
			best, found = o, true
		}
	}
	return best, found
}

// Apply returns ents sorted by s, stable (input order breaks ties). Each
// key is read once per entry into a flat table, then the indices are
// sorted with the input position as the last key, which is stable without
// the cost of a stable sort.
func (s Sort) Apply(ents []*session.Entry, env *Env) []*session.Entry {
	out := slices.Clone(ents)
	if len(s) == 0 || len(ents) < 2 {
		return out
	}
	nk := len(s)
	getters := make([]func(*session.Entry) sortVal, nk)
	for j, k := range s {
		switch k.Field {
		case "offset", "name":
			k := k
			getters[j] = func(e *session.Entry) sortVal { return s.value(k, e, env) }
		default:
			f := fieldTab[k.Field].num
			getters[j] = func(e *session.Entry) sortVal { v, ok := f(e, env); return sortVal{num: v, ok: ok} }
		}
	}
	idx := make([]int32, len(ents))
	for i := range idx {
		idx[i] = int32(i) //nolint:gosec // a store holds far fewer than 2^31 entries
	}
	if !slices.ContainsFunc(s, func(k SortKey) bool { return k.Field == "name" }) {
		// Numeric keys only: one float per key, the direction folded in and
		// a missing value as +Inf (last either way), so the comparator is a
		// few float compares.
		keys := make([]float64, len(ents)*nk)
		for i, e := range ents {
			for j, k := range s {
				v := getters[j](e)
				switch {
				case !v.ok || math.IsNaN(v.num):
					keys[i*nk+j] = math.Inf(1)
				case k.Desc:
					keys[i*nk+j] = -v.num
				default:
					keys[i*nk+j] = v.num
				}
			}
		}
		slices.SortFunc(idx, func(a, b int32) int {
			x, y := keys[int(a)*nk:int(a)*nk+nk], keys[int(b)*nk:int(b)*nk+nk]
			for j := range x {
				if x[j] < y[j] {
					return -1
				}
				if x[j] > y[j] {
					return 1
				}
			}
			return int(a - b)
		})
		for i, j := range idx {
			out[i] = ents[j]
		}
		return out
	}
	vals := make([]sortVal, len(ents)*nk)
	for i, e := range ents {
		for j := range nk {
			vals[i*nk+j] = getters[j](e)
		}
	}
	slices.SortFunc(idx, func(a, b int32) int {
		x, y := vals[int(a)*nk:int(a)*nk+nk], vals[int(b)*nk:int(b)*nk+nk]
		for j, k := range s {
			xa, yb := x[j], y[j]
			switch {
			case !xa.ok && !yb.ok:
				continue
			case !xa.ok:
				return 1
			case !yb.ok:
				return -1
			}
			var c int
			if k.Field == "name" {
				c = cmp.Compare(xa.str, yb.str)
			} else {
				c = cmp.Compare(xa.num, yb.num)
			}
			if k.Desc {
				c = -c
			}
			if c != 0 {
				return c
			}
		}
		return cmp.Compare(a, b)
	})
	for i, j := range idx {
		out[i] = ents[j]
	}
	return out
}

// Compare orders a and b as Apply does, 0 when they tie on every key
// (Apply then keeps their input order).
func (s Sort) Compare(a, b *session.Entry, env *Env) int {
	for _, k := range s {
		x, y := s.value(k, a, env), s.value(k, b, env)
		if x.ok && math.IsNaN(x.num) {
			x.ok = false
		}
		if y.ok && math.IsNaN(y.num) {
			y.ok = false
		}
		switch {
		case !x.ok && !y.ok:
			continue
		case !x.ok:
			return 1
		case !y.ok:
			return -1
		}
		var c int
		if k.Field == "name" {
			c = cmp.Compare(x.str, y.str)
		} else {
			c = cmp.Compare(x.num, y.num)
		}
		if k.Desc {
			c = -c
		}
		if c != 0 {
			return c
		}
	}
	return 0
}
