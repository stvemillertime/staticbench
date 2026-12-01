// Package brute is the XOR brute force: it
// tries every single-byte key and, for key lengths 2 to 16, the keys that
// frequency analysis on null and space bytes proposes, scores each
// decoded output and keeps the best ten. Scan (scan.go) is the whole-file
// mode that looks for XOR-encoded PE headers.
//
// Everything here only computes over bytes it is handed: nothing is
// written to the input (it may be a sample's read-only mapping), and
// nothing is run or emulated.
package brute

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"slices"
)

const (
	// SampleMax is how much of a span is decoded and scored for each key.
	// The key a candidate names applies to the whole span.
	SampleMax = 256 << 10
	// Top is how many candidates a list keeps.
	Top = 10
	// MinKeyLen and MaxKeyLen bound the multi-byte key lengths tried.
	MinKeyLen = 2
	MaxKeyLen = 16
	// PreviewLen is how many decoded bytes a candidate keeps to show.
	PreviewLen = 64
)

// The score's weights. A candidate's score is
//
//	wText·text·(0.4+0.6·B) + wBigram·B + wWord·[word] + wMagic·[magic] +
//	wKnown·min(known, maxKnown) + wNull·(1−B)·null +
//	wRule·min(rules, maxRules)
//
// B is the English bigram share scaled to 1 at bigramFull. text is the
// mean of the printable share and the printable share of the bytes other
// than the commonest one: the second half is what keeps a key that turns
// a run of padding into one printable letter from passing for text, and
// text counts for less without bigrams for the same reason. word is set
// when nearly every byte is a letter, a digit, white space or one of
// "+/=-_.,": Base64, hex digits and identifiers have no bigrams to speak
// of, but only the right key leaves nothing else. null is the binary
// counterpart: the share of 0x00 in the output when that is its
// commonest byte (most of a PE or a config blob is zero bytes, and under
// any other key that padding is a run of some other byte). It fades as
// the output reads as text, where the same key would only be the one
// that swaps upper and lower case.
const (
	wText      = 25.0
	wBigram    = 25.0
	wWord      = 15.0
	wMagic     = 40.0
	wKnown     = 10.0
	maxKnown   = 3
	wNull      = 40.0
	wRule      = 10.0
	maxRules   = 2
	bigramFull = 0.15
	// nullMin is the share the commonest byte needs before it says
	// anything.
	nullMin = 0.05
	// wordMin is the share of word bytes that sets word, and wordLen the
	// fewest bytes it is believed on.
	wordMin = 0.98
	wordLen = 8
)

// Candidate is one key and what its output scored.
type Candidate struct {
	Key   []byte
	Score float64
	// Printable is the share of printable ASCII in the decoded sample and
	// Bigram the share of adjacent pairs that are common English bigrams.
	Printable float64
	Bigram    float64
	// Magic names the file magic the output starts with ("" = none).
	Magic string
	// Known are the known strings found in the output.
	Known []string
	// Rules are the YARA-X rules that match the output; the caller scans
	// and sets them with AddRules.
	Rules []string
	// Preview is the start of the decoded output.
	Preview []byte
}

// Step is the candidate as a recipe step: "xor(key=0x5a)".
func (c *Candidate) Step() string { return Step(c.Key) }

// Step is key as an xor recipe step.
func Step(key []byte) string { return "xor(key=0x" + hex.EncodeToString(key) + ")" }

// AddRules records the rules that matched c's output and adds them to
// its score.
func (c *Candidate) AddRules(rules []string) {
	c.Score -= wRule * float64(min(len(c.Rules), maxRules))
	c.Rules = rules
	c.Score += wRule * float64(min(len(c.Rules), maxRules))
}

// Result is one brute-force run: the best single-byte keys and the best
// keys of 2 to 16 bytes, each list best first.
type Result struct {
	Single []Candidate
	Multi  []Candidate
	// Sampled is how many bytes of the span were scored.
	Sampled int
}

// All merges both lists, best first, cut to Top.
func (r *Result) All() []Candidate {
	out := slices.Concat(r.Single, r.Multi)
	Sort(out)
	return out[:min(len(out), Top)]
}

// Sort orders candidates best first: by score, then the shorter key,
// then the key's bytes.
func Sort(cs []Candidate) {
	slices.SortStableFunc(cs, func(a, b Candidate) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(len(a.Key), len(b.Key)), bytes.Compare(a.Key, b.Key))
	})
}

// Run brute-forces data: every single-byte key and the proposed keys of
// 2 to 16 bytes. It reads at most SampleMax bytes, and stops between its
// two passes when ctx ends (with ctx's error).
func Run(ctx context.Context, data []byte) (*Result, error) {
	data = data[:min(len(data), SampleMax)]
	r := &Result{Single: Single(data), Sampled: len(data)}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.Multi = Multi(data)
	return r, ctx.Err()
}

// Decode is data XORed with the repeating key, into a new slice.
func Decode(data, key []byte) []byte {
	out := make([]byte, len(data))
	if len(key) == 0 {
		copy(out, data)
		return out
	}
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out
}

// topN is Top; a test raises it to see every key.
var topN = Top

// --- scoring ---

// magics are the file magics a decoded output is checked for at offset 0.
var magics = []struct {
	name string
	sig  []byte
}{
	{"MZ", []byte("MZ")},
	{"PK", []byte("PK\x03\x04")},
	{"%PDF", []byte("%PDF")},
	{"ELF", []byte("\x7fELF")},
}

// knownStrings are looked for in every output: strings that say a key is
// right when they appear. They are matched as written (case and all).
var knownStrings = [][]byte{
	[]byte("This program cannot be run in DOS mode"),
	[]byte("This program must be run under Win32"),
	[]byte("kernel32"), []byte("KERNEL32"), []byte("ntdll"), []byte("advapi32"), []byte("ADVAPI32"),
	[]byte("user32"), []byte("USER32"), []byte("wininet"), []byte("WININET"), []byte("ws2_32"), []byte("WS2_32"),
	[]byte("urlmon"), []byte("shell32"), []byte("SHELL32"), []byte("msvcrt"),
	[]byte("LoadLibrary"), []byte("GetProcAddress"), []byte("VirtualAlloc"), []byte("VirtualProtect"),
	[]byte("CreateProcess"), []byte("CreateThread"), []byte("WriteProcessMemory"), []byte("CreateFile"),
	[]byte("WinExec"), []byte("ShellExecute"), []byte("InternetOpen"), []byte("HttpSendRequest"),
	[]byte("RegOpenKey"), []byte("WSAStartup"),
	[]byte("http://"), []byte("https://"), []byte("User-Agent"), []byte("Mozilla/"), []byte("Content-Type"),
	[]byte("cmd.exe"), []byte("powershell"), []byte("rundll32"), []byte(".dll"), []byte(".exe"),
	[]byte("Software\\Microsoft"), []byte("SOFTWARE\\"), []byte("CurrentVersion"), []byte("HKEY_"),
	[]byte("/bin/sh"), []byte("/bin/bash"), []byte("/etc/passwd"), []byte("/tmp/"),
	[]byte("<?xml"), []byte("<html"), []byte("BEGIN "),
}

// bigrams are the commonest English letter pairs (lower case); a pair in
// the output counts in any mix of case. No doubled letter is listed
// ("ll"): a run of one byte would decode to nothing but that bigram under
// the key that makes the byte that letter.
var bigrams = []string{
	"th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed", "is", "it",
	"al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri",
	"ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "be", "ma", "si", "om", "ur", "ca",
}

// bigramIdx[a<<8|b] is 1 + the index of the bigram the byte pair (a, b)
// spells in some mix of case, or 0 when it is none. bigramPairs lists the
// pairs that have one.
var bigramIdx, bigramPairs = func() (*[1 << 16]uint8, []int) {
	var t [1 << 16]uint8
	var pairs []int
	for i, bg := range bigrams {
		for _, a := range []byte{bg[0], bg[0] - 0x20} {
			for _, b := range []byte{bg[1], bg[1] - 0x20} {
				p := int(a)<<8 | int(b)
				t[p] = uint8(i + 1) //nolint:gosec // about 50 bigrams
				pairs = append(pairs, p)
			}
		}
	}
	return &t, pairs
}()

// bigramCap is the most one byte pair may add to the bigram count of n
// pairs: 2% of them. The commonest English bigram is a little over that,
// and a short pattern repeated (padding under the wrong key) that happens
// to spell one is held to it.
func bigramCap(n int) int { return max((n+49)/50, 1) }

func printable(c int) bool { return c >= 0x20 && c < 0x7f || c == '\t' || c == '\n' || c == '\r' }

// features are what the score is made of.
type features struct {
	printable float64
	// rest is the printable share of the bytes other than the commonest
	// value (every value that ties for it); printable when nothing is left.
	rest   float64
	bigram float64
	null   float64 // the share of 0x00 in the output, when that is its commonest byte
	word   bool    // nearly every byte is a letter, a digit, white space or one of "+/=-_.,"
	magic  string
	known  []string
}

func (f *features) score() float64 {
	b := min(f.bigram/bigramFull, 1)
	s := wText*(f.printable+f.rest)/2*(0.4+0.6*b) + wBigram*b + wKnown*float64(min(len(f.known), maxKnown))
	if f.magic != "" {
		s += wMagic
	}
	if f.word {
		s += wWord
	}
	return s + wNull*(1-b)*f.null
}

func (f *features) candidate(key, preview []byte) Candidate {
	return Candidate{Key: key, Score: f.score(), Printable: f.printable, Bigram: f.bigram, Magic: f.magic, Known: f.known, Preview: preview}
}

func magicOf(out []byte) string {
	for _, m := range magics {
		if bytes.HasPrefix(out, m.sig) {
			return m.name
		}
	}
	return ""
}

// measure scores a decoded output directly. Single computes the same
// numbers for all 255 keys from two histograms of the input.
func measure(out []byte) features {
	var f features
	if len(out) == 0 {
		return f
	}
	var hist [256]int
	seen := map[int]int{} // byte pairs that spell a bigram
	for i, c := range out {
		hist[c]++
		if i > 0 {
			if p := int(out[i-1])<<8 | int(c); bigramIdx[p] != 0 {
				seen[p]++
			}
		}
	}
	pairs, limit := 0, bigramCap(len(out)-1)
	for _, k := range seen {
		pairs += min(k, limit)
	}
	text, words, top := 0, 0, 0
	for c, k := range hist {
		if printable(c) {
			text += k
		}
		if wordy(c) {
			words += k
		}
		if k > hist[top] {
			top = c
		}
	}
	n := float64(len(out))
	f.printable = float64(text) / n
	f.word = isWord(words, len(out))
	f.rest = restShare(&hist, hist[top], 0, text, len(out))
	if len(out) > 1 {
		f.bigram = float64(pairs) / float64(len(out)-1)
	}
	if top == 0 {
		f.null = nullShare(hist[0], len(out))
	}
	f.magic = magicOf(out)
	for _, s := range knownStrings {
		if bytes.Contains(out, s) {
			f.known = append(f.known, string(s))
		}
	}
	return f
}

// nullShare is features.null when zero of the n decoded bytes are 0x00
// and no value is commoner.
func nullShare(zero, n int) float64 {
	share := float64(zero) / float64(n)
	if share < nullMin {
		return 0
	}
	return share
}

// wordy reports whether c is a letter, a digit, white space or one of
// "+/=-_.,".
func wordy(c int) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	}
	switch c {
	case ' ', '\t', '\n', '\r', '+', '/', '=', '-', '_', '.', ',':
		return true
	}
	return false
}

// isWord is features.word for n bytes of which words are wordy.
func isWord(words, n int) bool { return n >= wordLen && float64(words) >= wordMin*float64(n) }

// restShare is features.rest for the bytes hist counts, decoded with
// the one-byte key k: text of the n decoded bytes are printable, and
// most is the commonest value's count.
func restShare(hist *[256]int, most, k, text, n int) float64 {
	restText, rest := text, n
	for c, cnt := range hist {
		if cnt == most {
			rest -= cnt
			if printable(c ^ k) {
				restText -= cnt
			}
		}
	}
	if rest == 0 {
		return float64(text) / float64(n)
	}
	return float64(restText) / float64(rest)
}

// --- single byte ---

// Single tries the 255 single-byte keys over data (at most SampleMax
// bytes) and returns the best Top. The outputs are never materialized:
// the printable share and the commonest byte come from the input's byte
// histogram, the bigrams from its pair histogram, and the known strings
// from one search each over the input's XOR differences (b[i]^b[i+1]
// does not depend on a one-byte key).
func Single(data []byte) []Candidate {
	data = data[:min(len(data), SampleMax)]
	if len(data) == 0 {
		return nil
	}
	var hist [256]int
	for _, c := range data {
		hist[c]++
	}
	pairs := make([]uint32, 1<<16)
	for i := 1; i < len(data); i++ {
		pairs[int(data[i-1])<<8|int(data[i])]++
	}
	top := 0
	for c, k := range hist {
		if k > hist[top] {
			top = c
		}
	}
	known := singleKnown(data)
	limit := uint32(bigramCap(len(data) - 1)) //nolint:gosec // at least 1
	n := float64(len(data))
	head := data[:min(len(data), 4)]
	var dec [4]byte
	out := make([]Candidate, 0, 255)
	for k := 1; k < 256; k++ {
		var f features
		text, words := 0, 0
		for c, cnt := range hist {
			if cnt > 0 && printable(c^k) {
				text += cnt
			}
			if cnt > 0 && wordy(c^k) {
				words += cnt
			}
		}
		f.printable = float64(text) / n
		f.word = isWord(words, len(data))
		f.rest = restShare(&hist, hist[top], k, text, len(data))
		if len(data) > 1 {
			kk := k<<8 | k
			var cnt uint32
			for _, p := range bigramPairs {
				cnt += min(pairs[p^kk], limit)
			}
			f.bigram = float64(cnt) / float64(len(data)-1)
		}
		if hist[k] == hist[top] {
			f.null = nullShare(hist[k], len(data))
		}
		for i, c := range head {
			dec[i] = c ^ byte(k) //nolint:gosec // k is 1 to 255
		}
		f.magic = magicOf(dec[:len(head)])
		f.known = known[k]
		out = append(out, f.candidate([]byte{byte(k)}, nil)) //nolint:gosec // k is 1 to 255
	}
	return finish(out, data)
}

// singleKnown finds, for every one-byte key, the known strings in data
// decoded with it, in knownStrings order.
func singleKnown(data []byte) [256][]string {
	var found [256][]string
	if len(data) < 2 {
		return found
	}
	delta := make([]byte, len(data)-1)
	for i, next := range data[1:] {
		delta[i] = data[i] ^ next
	}
	var seen [256]bool
	for _, s := range knownStrings {
		if len(s) < 2 || len(s) > len(data) {
			continue
		}
		needle := make([]byte, len(s)-1)
		for i := range needle {
			needle[i] = s[i] ^ s[i+1]
		}
		clear(seen[:])
		for at := 0; ; {
			i := bytes.Index(delta[at:], needle)
			if i < 0 {
				break
			}
			at += i
			if k := data[at] ^ s[0]; !seen[k] {
				seen[k] = true
				found[k] = append(found[k], string(s))
			}
			at++
		}
	}
	return found
}

// finish sorts candidates, keeps the best Top and gives each its
// preview.
func finish(cs []Candidate, data []byte) []Candidate {
	Sort(cs)
	cs = slices.Clip(cs[:min(len(cs), topN)])
	for i := range cs {
		if cs[i].Preview == nil {
			cs[i].Preview = Decode(data[:min(len(data), PreviewLen)], cs[i].Key)
		}
	}
	return cs
}

// --- 2 to 16 bytes ---

// Multi tries key lengths 2 to 16 over data (at most SampleMax bytes).
// For each length it proposes two keys by frequency analysis: the one
// that turns the commonest byte of every key position into 0x00 (binary
// data) and the one that turns a common byte of every position into a
// space (text). Each proposal is decoded and scored; a key that is a
// shorter key repeated is listed under the shorter one, and one that is
// a single byte repeated is left to Single.
func Multi(data []byte) []Candidate {
	data = data[:min(len(data), SampleMax)]
	seen := map[string]bool{}
	var out []Candidate
	for n := MinKeyLen; n <= MaxKeyLen && n*2 <= len(data); n++ {
		null, space := proposeKeys(data, n)
		for _, key := range [][]byte{null, space} {
			key = Reduce(key)
			if len(key) < MinKeyLen || seen[string(key)] {
				continue
			}
			seen[string(key)] = true
			dec := Decode(data, key)
			f := measure(dec)
			out = append(out, f.candidate(key, slices.Clone(dec[:min(len(dec), PreviewLen)])))
		}
	}
	return finish(out, data)
}

// spaceTries is how many of a key position's commonest bytes are tried
// as the space.
const spaceTries = 4

// proposeKeys is the two n-byte keys frequency analysis proposes. null
// takes the commonest byte at each key position (the lowest value on a
// tie) for 0x00. space takes one of the spaceTries commonest for a
// space: the one that leaves the most printable bytes at that position,
// since in a short text a letter can be commoner than the space at one
// position or another.
func proposeKeys(data []byte, n int) (null, space []byte) {
	hist := make([][256]int, n)
	for i, c := range data {
		hist[i%n][c]++
	}
	null, space = make([]byte, n), make([]byte, n)
	for i := range hist {
		h := &hist[i]
		order := make([]int, 256)
		for c := range order {
			order[c] = c
		}
		slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(h[b], h[a]) })
		null[i] = byte(order[0]) //nolint:gosec // a byte value
		best, bestText := order[0]^0x20, -1
		for _, c := range order[:spaceTries] {
			if h[c] == 0 {
				break
			}
			k, text := c^0x20, 0
			for v, cnt := range h {
				if cnt > 0 && printable(v^k) {
					text += cnt
				}
			}
			if text > bestText {
				best, bestText = k, text
			}
		}
		space[i] = byte(best) //nolint:gosec // a byte value
	}
	return null, space
}

// Reduce is key cut to its shortest period: "abab" is "ab". A key and
// its reduction decode alike.
func Reduce(key []byte) []byte {
	for p := 1; p <= len(key)/2; p++ {
		if len(key)%p != 0 {
			continue
		}
		same := true
		for i := p; i < len(key) && same; i++ {
			same = key[i] == key[i-p]
		}
		if same {
			return key[:p]
		}
	}
	return key
}
