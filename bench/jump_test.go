package bench

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/jump"
)

// The jump prompt filters its index on the UI goroutine, on
// every key: a sample with tens of thousands of strings (and the index's
// cap, 200,000) is narrowed inside the keystroke budget with room left
// for the frame. jumpFilterBudget is one Filter.Run, the worst kind: the
// first letter over the whole index, then each letter after it, then
// Backspace back to it.
const jumpFilterBudget = 6 * time.Millisecond

// jumpEntries are n strings like a sample's (API names, paths, URLs,
// registry keys, random runs) and a sample's worth of every other kind.
func jumpEntries(n int) []jump.Entry {
	rng := rand.New(rand.NewPCG(3, 4))
	words := []string{"Get", "Proc", "Address", "Virtual", "Alloc", "Load", "Library", "kernel32", "dll", "http", "Software",
		"Microsoft", "Windows", "CurrentVersion", "Run", "cmd", "exe", "powershell", "Create", "Remote", "Thread", "Reg", "Open",
		"Key", "Ex", "W", "A", "system32", "temp", "gate", "php", "user", "agent", "Mozilla", "config", "update"}
	seps := []string{"", "", "", ".", "\\", "/", "_", " ", ":"}
	var es []jump.Entry
	for i := range n {
		var b strings.Builder
		for range 1 + rng.IntN(6) {
			b.WriteString(words[rng.IntN(len(words))])
			b.WriteString(seps[rng.IntN(len(seps))])
		}
		if i%5 == 0 {
			for range 4 + rng.IntN(20) {
				b.WriteByte(byte(' ' + rng.IntN(95)))
			}
		}
		es = append(es, jump.Entry{Kind: jump.String, Name: b.String(), Off: int64(i * 16)})
	}
	for i := range 8000 {
		es = append(es, jump.Entry{Kind: jump.Function, Name: fmt.Sprintf("sub_%x", 0x401000+i*0x40), VA: uint64(0x401000 + i*0x40)})
	}
	for i := range 3000 {
		es = append(es, jump.Entry{Kind: jump.Symbol, Name: "kernel32.dll!" + words[i%len(words)] + fmt.Sprint(i)})
		es = append(es, jump.Entry{Kind: jump.Evidence, Name: fmt.Sprintf("pe.imports=kernel32.dll!Fn%05d", i)})
	}
	for i := range 2000 {
		es = append(es, jump.Entry{Kind: jump.Rule, Name: fmt.Sprintf("Strain_%03d_Loader_%d", i%300, i)})
	}
	return es
}

func TestBudgetJumpFilter(t *testing.T) {
	budgetTest(t)
	ix := jump.NewIndex(jumpEntries(200_000), 200_000)
	queries := []string{"getprocaddr", "kernel32 alloc", "http gate", "sub_40a", "zq"}
	var f jump.Filter
	var ds []time.Duration
	for range 6 {
		for _, q := range queries {
			f.Run(ix, "", 0, true)
			for n := 1; n <= len(q); n++ { // typed a letter at a time
				start := time.Now()
				f.Run(ix, jump.Parse(q[:n]).Text, 0, true)
				ds = append(ds, time.Since(start))
			}
			for n := len(q) - 1; n >= 1; n-- { // and Backspace
				start := time.Now()
				f.Run(ix, jump.Parse(q[:n]).Text, 0, true)
				ds = append(ds, time.Since(start))
			}
			start := time.Now()
			f.Run(ix, jump.Parse(q).Text, jump.String, false) // Tab to one kind
			ds = append(ds, time.Since(start))
		}
	}
	// The first letter over a fresh filter: the whole index scanned.
	var first []time.Duration
	for _, c := range "aegkst" {
		var g jump.Filter
		start := time.Now()
		g.Run(ix, string(c), 0, true)
		first = append(first, time.Since(start))
	}
	assertBudget(t, "JumpFilterKeystroke", percentile95(ds), jumpFilterBudget)
	assertBudget(t, "JumpFilterFirstLetter", slicesMax(first), jumpFilterBudget)
	f.Run(ix, jump.Parse("getprocaddr").Text, 0, true)
	if f.Total == 0 {
		t.Fatal("getprocaddr matched nothing")
	}
}

func slicesMax(ds []time.Duration) time.Duration {
	m := ds[0]
	for _, d := range ds {
		m = max(m, d)
	}
	return m
}

var (
	keyCtrlK = key('k', "", tea.ModCtrl)
	keyBack  = key(tea.KeyBackspace, "", 0)
)

// TestBudgetJumpKeystroke: in the app, on a 2 MB PE fully loaded, a key
// typed in the open prompt (the filter and the frame) is inside the
// keystroke budget.
func TestBudgetJumpKeystroke(t *testing.T) {
	budgetTest(t)
	s := openedApp(t)
	_, cmd := s.App.Update(keyCtrlK)
	runCmds(s.App, cmd)
	_ = s.App.View()
	if _, ok := s.App.JumpFound(); !ok {
		t.Fatal("ctrl+k: no index")
	}
	q := "getprocaddress"
	i := 0
	got := p95(t, 400, func() error {
		k := keyBack
		if n := i % (2 * len(q)); n < len(q) {
			k = key(rune(q[n]), q[n:n+1], 0)
		}
		i++
		s.App.Update(k)
		_ = s.App.View()
		return nil
	})
	n, _ := s.App.JumpFound()
	t.Logf("%d found for the last query", n)
	assertBudget(t, "JumpKeystroke", got, keystrokeBudget)
}
