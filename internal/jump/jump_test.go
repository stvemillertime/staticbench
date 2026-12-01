package jump

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func names(ix *Index, f *Filter) []string {
	var out []string
	for _, h := range f.Hits {
		e := ix.At(h.I)
		out = append(out, e.Kind.String()+" "+e.Name)
	}
	return out
}

func testIndex() *Index {
	return NewIndex([]Entry{
		{Kind: String, Name: "GetProcAddress"},
		{Kind: Section, Name: ".text"},
		{Kind: Function, Name: "DllRegisterServer"},
		{Kind: Symbol, Name: "kernel32.dll!GetProcAddress"},
		{Kind: Rule, Name: "Qak_Loader_A"},
		{Kind: File, Name: "invoice.exe"},
		{Kind: Evidence, Name: "yara:prod/Qak_Loader_A"},
		{Kind: String, Name: "http://203.0.113.7/gate.php"},
		{Kind: Section, Name: ".rdata"},
	}, 2)
}

func TestRanking(t *testing.T) {
	ix := testIndex()
	var f Filter
	f.Run(ix, Parse("getproc").Text, 0, true)
	got := names(ix, &f)
	// The whole name first; the symbol's match is mid-name.
	if want := []string{"str GetProcAddress", "sym kernel32.dll!GetProcAddress"}; !slices.Equal(got, want) {
		t.Errorf("getproc: %q, want %q", got, want)
	}
	f.Run(ix, Parse("qak").Text, 0, true)
	if got := names(ix, &f); len(got) != 2 || got[0] != "ev yara:prod/Qak_Loader_A" && got[0] != "rule Qak_Loader_A" {
		t.Errorf("qak: %q", got)
	}
	// The rule's name starts with it: the prefix bonus puts it first.
	if got := names(ix, &f); got[0] != "rule Qak_Loader_A" {
		t.Errorf("qak: %q, want the rule first", got)
	}
	// Empty: everything, in kind order.
	f.Run(ix, "", 0, true)
	if got := names(ix, &f); len(got) != 9 || got[0] != "sec .text" || got[len(got)-1] != "str http://203.0.113.7/gate.php" {
		t.Errorf("empty: %q", got)
	}
	// A kind alone.
	f.Run(ix, "", Section, false)
	if got := names(ix, &f); !slices.Equal(got, []string{"sec .text", "sec .rdata"}) || f.Total != 2 || f.Counts[String] != 2 {
		t.Errorf("sections: %q total %d counts %v", got, f.Total, f.Counts)
	}
	// Words: each must match.
	f.Run(ix, Parse("kernel addr").Text, 0, true)
	if got := names(ix, &f); !slices.Equal(got, []string{"sym kernel32.dll!GetProcAddress"}) {
		t.Errorf("two words: %q", got)
	}
	// A subsequence with no long gap matches; one with a long gap does not.
	f.Run(ix, Parse("dllrs").Text, 0, true)
	if got := names(ix, &f); len(got) != 2 || got[0] != "fn DllRegisterServer" {
		t.Errorf("dllrs: %q", got)
	}
	f.Run(ix, Parse("hp").Text, 0, true) // h…p in the URL: "http" holds it with no gap
	if f.Total != 1 {
		t.Errorf("hp: %q", names(ix, &f))
	}
	f.Run(ix, Parse("xgate").Text, 0, true)
	if f.Total != 0 {
		t.Errorf("xgate: %q", names(ix, &f))
	}
}

func TestParse(t *testing.T) {
	for _, c := range []struct {
		in   string
		kind string
		text string
	}{
		{"  Get  Proc ", "all", "get proc"},
		{"str: kernel32", "str", "kernel32"},
		{"FN:main", "fn", "main"},
		{"http://x", "all", "http://x"}, // not a kind
		{"sec:", "sec", ""},
	} {
		q := Parse(c.in)
		k := "all"
		if q.HasKind {
			k = q.Kind.String()
		}
		if k != c.kind || q.Text != c.text {
			t.Errorf("Parse(%q) = %s %q, want %s %q", c.in, k, q.Text, c.kind, c.text)
		}
	}
}

// TestNarrowing: typing a query a character at a time, and Backspace,
// give the same hits as running each query on a fresh filter.
func TestNarrowing(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	alpha := "abcdeghiklmnoprstu.:_ "
	var es []Entry
	for i := range 3000 {
		var b strings.Builder
		for range 4 + rng.IntN(30) {
			b.WriteByte(alpha[rng.IntN(len(alpha))])
		}
		es = append(es, Entry{Kind: Kind(i % int(NumKinds)), Name: b.String()})
	}
	ix := NewIndex(es, 0)
	var inc Filter
	typed := ""
	for step := range 400 {
		switch r := rng.IntN(10); {
		case r < 6 || typed == "":
			typed += string(alpha[rng.IntN(len(alpha))])
		case r < 9:
			typed = typed[:len(typed)-1]
		default:
			typed = ""
		}
		q := Parse(typed).Text
		inc.Run(ix, q, 0, true)
		var fresh Filter
		fresh.Run(ix, q, 0, true)
		if !slices.Equal(inc.Hits, fresh.Hits) || inc.Total != fresh.Total || inc.Counts != fresh.Counts {
			t.Fatalf("step %d, query %q: narrowed %d hits (%d), fresh %d (%d)", step, q, len(inc.Hits), inc.Total, len(fresh.Hits), fresh.Total)
		}
	}
}

// TestCap: past Cap matches the hits are the Cap best, in order, and the
// rest are counted.
func TestCap(t *testing.T) {
	var es []Entry
	for i := range 3 * Cap {
		es = append(es, Entry{Kind: String, Name: fmt.Sprintf("s%0*d", 1+i%7, i)})
	}
	ix := NewIndex(es, len(es))
	var f Filter
	f.Run(ix, "s", 0, true)
	if len(f.Hits) != Cap || f.Total != 3*Cap {
		t.Fatalf("%d hits, total %d", len(f.Hits), f.Total)
	}
	for i := 1; i < len(f.Hits); i++ {
		if better(ix, f.Hits[i], f.Hits[i-1], true) {
			t.Fatalf("hit %d ranks over hit %d", i, i-1)
		}
	}
	// Nothing left out ranks over the last hit kept.
	kept := map[int32]bool{}
	for _, h := range f.Hits {
		kept[h.I] = true
	}
	last := f.Hits[Cap-1]
	for i := range int32(ix.Len()) {
		sc, _ := Score([]string{"s"}, ix.At(i).lower)
		if h := (Hit{I: i, Score: sc}); !kept[i] && better(ix, h, last, true) {
			t.Fatalf("entry %d (%q) was left out but ranks over the last hit", i, ix.At(i).Name)
		}
	}
}

// FuzzScore: hostile names and queries never panic, and the narrowing
// property holds: a query that matches, cut by its last character,
// matches too.
func FuzzScore(f *testing.F) {
	f.Add("getproc", "kernel32.dll!GetProcAddress")
	f.Add("\u202e", "a\u202eb\x1b[2J")
	f.Add("\xff\xfe", "\xff\xfe\x00")
	f.Fuzz(func(t *testing.T, q, hay string) {
		words := strings.Fields(strings.ToLower(q))
		h := lowerHay(hay)
		if _, ok := Score(words, h); ok && len(words) > 0 {
			last := words[len(words)-1]
			if len(last) > 1 {
				cut := slices.Clone(words)
				cut[len(cut)-1] = strings.ToValidUTF8(last[:len(last)-1], "")
				if cut[len(cut)-1] != "" && strings.HasPrefix(last, cut[len(cut)-1]) {
					if _, ok := Score(cut, h); !ok {
						t.Errorf("%q matches %q but %q does not", words, h, cut)
					}
				}
			}
		}
		ix := NewIndex([]Entry{{Kind: String, Name: hay}}, 1)
		var fl Filter
		fl.Run(ix, Parse(q).Text, 0, true)
	})
}

// TestParallel: a scan cut into parts finds and ranks what one pass over
// every entry does.
func TestParallel(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	var es []Entry
	for i := range 5 * parMin {
		es = append(es, Entry{Kind: Kind(rng.IntN(int(NumKinds))), Name: fmt.Sprintf("n%x_%d", rng.Uint32(), i%97)})
	}
	ix := NewIndex(es, 0)
	for _, q := range []string{"", "a", "n1", "n1 _4", "ff"} {
		var f Filter
		f.Run(ix, q, String, q == "a")
		var want []Hit
		var counts [NumKinds]int
		for i := range int32(ix.Len()) {
			e := ix.At(i)
			sc, ok := Score(strings.Fields(q), e.lower)
			if !ok {
				continue
			}
			counts[e.Kind]++
			if q == "a" || e.Kind == String {
				want = append(want, Hit{I: i, Score: sc})
			}
		}
		total := len(want)
		slices.SortFunc(want, func(a, b Hit) int {
			if better(ix, a, b, q != "") {
				return -1
			}
			return 1
		})
		want = want[:min(len(want), Cap)]
		if f.Total != total || f.Counts != counts || !slices.Equal(f.Hits, want) {
			t.Errorf("%q: %d found (%d hits), want %d (%d)", q, f.Total, len(f.Hits), total, len(want))
		}
	}
}
