package hood

import (
	"fmt"
	"slices"
	"strings"
)

// Loc is where one of a rule's items comes from: its evidence key (a
// string or an import) and, for bytes, its VA.
type Loc struct {
	Key   string
	VA    uint64
	HasVA bool
}

// Cohesion is the answer for a rule's items: whether they come from
// one function's neighborhood or are scattered.
type Cohesion struct {
	Items    int // items given
	Placed   int // items some function references (or holds)
	Unplaced int
	// Funcs are the functions that cover the placed items, fewest first
	// found (greedy); one when a single function references them all.
	Funcs []int
	// Groups is how many of those are unrelated: functions that
	// reference each other's start count as one.
	Groups int
}

// One is set when a single function covers every placed item.
func (c Cohesion) One() bool { return c.Placed >= 2 && len(c.Funcs) == 1 }

// Weak is set when the placed items are scattered across unrelated
// functions.
func (c Cohesion) Weak() bool { return c.Placed >= 2 && c.Groups > 1 }

// Text is the wizard's line, "" when there is nothing to say (fewer than
// two placed items).
func (c Cohesion) Text(s *Set) string {
	if s == nil || c.Placed < 2 {
		return ""
	}
	var t string
	switch {
	case c.One():
		t = fmt.Sprintf("one function: the %d items come from %s's neighborhood", c.Placed, s.Hoods[c.Funcs[0]].Label())
	case !c.Weak():
		t = fmt.Sprintf("related functions: the %d items come from %s, which reference each other", c.Placed, s.labels(c.Funcs))
	default:
		t = fmt.Sprintf("scattered: the %d items come from %d unrelated functions (%s): a weaker rule", c.Placed, c.Groups, s.labels(c.Funcs))
	}
	if c.Unplaced > 0 {
		t += fmt.Sprintf("; %d not referenced by any function", c.Unplaced)
	}
	return t
}

func (s *Set) labels(fs []int) string {
	var names []string
	for i, f := range fs {
		if i == 3 {
			names = append(names, fmt.Sprintf("+%d", len(fs)-3))
			break
		}
		names = append(names, s.Hoods[f].Label())
	}
	return strings.Join(names, ", ")
}

// Cohesion places each item in the functions that reference it (by key,
// or the object holding its VA) or hold it (code), and covers them with
// as few functions as it can (greedy set cover).
func (s *Set) Cohesion(items []Loc) Cohesion {
	c := Cohesion{Items: len(items)}
	if s == nil {
		return c
	}
	var cands [][]int
	for _, it := range items {
		var hs []int
		for _, o := range s.ByKey(it.Key) {
			for _, h := range s.byObj[o] {
				hs = append(hs, int(h))
			}
		}
		if it.HasVA {
			if h, ok := s.Containing(it.VA); ok {
				hs = append(hs, h)
			} else if o, ok := s.ObjContaining(it.VA); ok {
				for _, h := range s.byObj[o] {
					hs = append(hs, int(h))
				}
			}
		}
		slices.Sort(hs)
		hs = slices.Compact(hs)
		if len(hs) == 0 {
			c.Unplaced++
			continue
		}
		cands = append(cands, hs)
	}
	c.Placed = len(cands)
	left := make([]bool, len(cands))
	for i := range left {
		left[i] = true
	}
	for n := len(cands); n > 0; {
		count := map[int]int{}
		best, bestN := -1, 0
		for i, hs := range cands {
			if !left[i] {
				continue
			}
			for _, h := range hs {
				count[h]++
				if k := count[h]; k > bestN || (k == bestN && h < best) {
					best, bestN = h, k
				}
			}
		}
		c.Funcs = append(c.Funcs, best)
		for i, hs := range cands {
			if left[i] && slices.Contains(hs, best) {
				left[i] = false
				n--
			}
		}
	}
	c.Groups = s.groups(c.Funcs)
	return c
}

// groups counts fs's connected components, two functions being related
// when one references the other's start.
func (s *Set) groups(fs []int) int {
	parent := make([]int, len(fs))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i, a := range fs {
		for _, u := range s.Hoods[a].Members {
			o := &s.Objs[u.Obj]
			if o.Kind != KCode {
				continue
			}
			for j, b := range fs {
				if j != i && s.Hoods[b].Func.Start == o.VA {
					parent[find(i)] = find(j)
				}
			}
		}
	}
	n := 0
	for i := range parent {
		if find(i) == i {
			n++
		}
	}
	return n
}
