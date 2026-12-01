package brute

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"

	"staticbench/internal/deadline"
)

// The scan for XOR-encoded network addresses: IPv4
// addresses, domain names and URLs a file holds under an XOR key, the
// usual places a C2 is kept. Like Scan it decodes nothing but what it
// reports and runs nothing.
//
// Two searches:
//
//   - One-byte keys, in one pass. Every byte is taken for a '.' and for
//     the ':' of "://" in turn: that fixes the key, and its neighbours
//     must decode with it to what stands beside a dot (or to "//"). About
//     one offset in sixteen gets as far as the rules below.
//   - Keys of 2 to 5 bytes, URLs only: "http://" and "https://" by the
//     differences b[i]^b[i+n], as Scan finds the DOS stub. A bare address
//     or name has no fixed text to find a longer key by.
//
// What a hit must be was settled on goodware (about 400 MB of system and
// Go binaries, and random bytes), where a loose reading finds 20 to 80
// "domains" a megabyte:
//
//   - A URL has a scheme of urlSchemes and a host that is an address or a
//     name of a known TLD. Nothing more: no false URL was seen.
//   - A name is longer than 8 characters, in one case of letter, with
//     four different characters before its TLD, which is on the list. A TLD of two
//     letters counts only before a NUL (most of the junk ends in two
//     letters: 95% of it went with them), and when the bytes in the file
//     are small numbers (under 0x20, a table that a key that is a letter
//     turns into a word) only before a NUL that was encoded with it.
//   - An address is 9 characters or longer, has three different numbers
//     and ends in a NUL or a port.
//   - A 0x00 in the file ends the text: it is a NUL that was not
//     encoded. Read as text it is the key itself, and runs of zero bytes
//     under a key that is a letter were most of the junk left
//     ("meeefeeeeeeeeeeena.de" under 'e').
//   - A name has no five characters in a row that count up or down (a
//     table of bytes under a key; seen in a real sample of the store).
//   - When the bytes in the file are text already (words under key 0x01
//     turn '/' into '.', under 0x0e a space), a name or address counts
//     only before a NUL that was encoded with it.
//
// A NUL is the byte after the text: 0x00 (the string was encoded, its
// terminator was not) or the key (both were).
//
// Not found: UTF-16 text, keys that change as they go, a name or address
// under a key of two bytes or more, and a name of 8 characters or fewer.

// The kinds of a C2Hit.
const (
	C2IP     = "ip"
	C2Domain = "domain"
	C2URL    = "url"
)

const (
	// MaxC2 caps what ScanC2 returns.
	MaxC2 = 256
	// c2MaxKey is the longest key a URL is found under.
	c2MaxKey = 5
	// c2MinName: a name is longer than this.
	c2MinName = 8
	// c2MaxURL is how far a URL is read.
	c2MaxURL = 2048
	// c2MinIP: an address is at least this long ("3.0.5.28" is what a
	// table of small numbers decodes to).
	c2MinIP = 9
	// c2Variety is how many different characters a name needs before its
	// TLD, and
	// c2Octets how many different numbers an address.
	c2Variety = 4
	c2Octets  = 3
)

// C2Hit is one encoded address: [Offset, Offset+Length) decodes with Key
// (which starts at Offset) to Text.
type C2Hit struct {
	Offset int64
	Length int64
	Key    []byte
	Kind   string
	Text   string
}

// urlSchemes are the schemes a URL is believed with.
var urlSchemes = []string{"http", "https", "ftp", "ftps", "tcp", "udp", "ws", "wss", "ssl", "tls", "smb", "ldap", "ldaps", "socks5"}

// longTLDs are the TLDs of three letters or more a name is believed
// with: the old generic ones and the new ones that malware is seen on.
// It is short on purpose: every one is a few more chance hits, and one
// that is a letter repeated ("ooo") is what a run of one byte decodes to.
var longTLDs = strings.Fields(`com net org info biz edu gov top xyz club online site live app dev cloud
	shop link click space store tech pro onion bit icu vip win fun work life world today host website press
	mobi name asia cyou buzz monster`)

// ccTLDs are the country codes a name is believed with, and only before
// a NUL: the ones addresses of malware are seen on, not all 250 (with
// every code listed, a Go binary of 50 MB had a dozen chance names).
var ccTLDs = strings.Fields(`ru su cn io me cc tk pw ws in uk de fr nl eu us ca br jp kr ir ua pl it es co
	tv to ch se no at be cz kz by ml ga cf gq hk tw vn tr ro`)

var c2TLD = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range slices.Concat(longTLDs, ccTLDs) {
		m[t] = true
	}
	return m
}()

// Byte classes, by table: the pass asks of every byte.
var c2Label, c2URLChar, c2Texty [256]bool

func init() {
	for c := range 256 {
		letter := c|0x20 >= 'a' && c|0x20 <= 'z'
		digit := c >= '0' && c <= '9'
		c2Label[c] = letter || digit || c == '-'
		c2URLChar[c] = c > 0x20 && c < 0x7f && c != '"' && c != '<' && c != '>'
		c2Texty[c] = letter || digit || c == 0 || c == ' ' || c == '_' || c == ',' || c == '/' || c == '.' || c == '-'
	}
}

// ScanC2 looks through data for XOR-encoded IPv4 addresses, domain names
// and URLs. Hits are in offset order, at most MaxC2; a name or address
// inside a URL that was found is not listed again. It reads all of data,
// so it stops when ctx ends: the hits found by then and ctx's error.
func ScanC2(ctx context.Context, data []byte) ([]C2Hit, error) {
	tk := deadline.New(ctx)
	var hits []C2Hit
	n := len(data)
	for i := 1; i+2 < n && len(hits) < 4*MaxC2; i++ {
		if i&0xffff == 0 && tk.Now() { // every 64 KiB
			break
		}
		b := data[i]
		if k := b ^ '.'; k != 0 && c2Label[data[i-1]^k] && c2Label[data[i+1]^k] {
			if h, ok := hostAt(data, i, k); ok {
				hits = append(hits, h)
			}
		}
		if k := b ^ ':'; k != 0 && data[i+1]^k == '/' && data[i+2]^k == '/' {
			if h, ok := urlAt(data, i, k); ok {
				hits = append(hits, h)
			}
		}
	}
	if !tk.Now() {
		hits = append(hits, longKeyURLs(tk, data)...)
	}
	slices.SortStableFunc(hits, func(a, b C2Hit) int {
		// A URL before the name at the same place inside it.
		return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(b.Length, a.Length))
	})
	out := hits[:0]
	var end int64 // of the last URL kept
	var key []byte
	for _, h := range hits {
		if h.Offset+h.Length <= end && bytes.Equal(h.Key, key) {
			continue // a part of that URL
		}
		if len(out) > 0 && out[len(out)-1].Offset == h.Offset && out[len(out)-1].Length == h.Length {
			continue // found twice (a key and its repeat)
		}
		if h.Kind == C2URL {
			end, key = h.Offset+h.Length, h.Key
		}
		out = append(out, h)
	}
	return out[:min(len(out), MaxC2)], tk.Err()
}

// hostAt reads the address or name whose first dot is data[dot] under
// the one-byte key k. A 0x00 in the file ends the text on either side:
// it is a NUL that was not encoded, and read as text it would be the key
// itself (a letter, for the keys that are letters).
func hostAt(data []byte, dot int, k byte) (C2Hit, bool) {
	label := func(i int) bool { return data[i] != 0 && c2Label[data[i]^k] }
	digit := func(i int) bool { return data[i]^k >= '0' && data[i]^k <= '9' }
	hi := dot + 1
	for hi < len(data) && hi-dot <= 253 && (label(hi) || data[hi]^k == '.') {
		hi++
	}
	for hi > dot+1 && data[hi-1]^k == '.' {
		hi-- // the dot that ends a sentence, or a root
	}
	// What follows: a NUL (encoded or not), the end, or a port or path.
	nul, encNul, port := hi == len(data), false, false
	if hi < len(data) {
		switch c := data[hi] ^ k; {
		case c == 0:
			nul, encNul = true, true
		case data[hi] == 0:
			nul = true
		case c == ':' && hi+1 < len(data) && digit(hi+1):
			port = true
			// The NUL that counts is the one after the port's digits.
			p := hi + 1
			for p < len(data) && p-hi <= 5 && digit(p) {
				p++
			}
			encNul = p < len(data) && data[p] == k
		case c == '/' || !c2URLChar[c]:
		default:
			return C2Hit{}, false // the text goes on
		}
	}
	hit := func(lo int, kind string) (C2Hit, bool) {
		if texty(data[lo:hi]) && !encNul {
			return C2Hit{}, false
		}
		return C2Hit{Offset: int64(lo), Length: int64(hi - lo), Key: []byte{k}, Kind: kind, Text: decode1(data[lo:hi], k)}, true
	}
	// An address: the digits before the dot, whatever is before them (a
	// length, the byte of another field).
	lo := dot
	for lo > 0 && dot-lo < 3 && data[lo-1] != 0 && digit(lo-1) {
		lo--
	}
	if s := decode1(data[lo:hi], k); validIP(s) && len(s) >= c2MinIP && (nul || port) && !(lo > 0 && data[lo-1]^k == '.') {
		return hit(lo, C2IP)
	}
	// A name: its first label.
	lo = dot
	for lo > 0 && dot-lo <= 63 && label(lo-1) {
		lo--
	}
	if lo > 0 && data[lo-1]^k == '.' {
		return C2Hit{}, false // not its first dot
	}
	s := decode1(data[lo:hi], k)
	if !validName(s) || len(s) <= c2MinName || !oneCase(s) || counting(s) {
		return C2Hit{}, false
	}
	if tld := s[strings.LastIndexByte(s, '.')+1:]; len(tld) == 2 && (!nul || !encNul && small(data[lo:hi])) {
		return C2Hit{}, false
	}
	return hit(lo, C2Domain)
}

// urlAt reads the URL whose "://" starts at data[colon] under the
// one-byte key k.
func urlAt(data []byte, colon int, k byte) (C2Hit, bool) {
	lo := colon
	for lo > 0 && colon-lo < 8 {
		c := data[lo-1] ^ k
		if !(c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9') {
			break
		}
		lo--
	}
	hi := colon + 3
	for hi < len(data) && hi-colon < c2MaxURL && data[hi] != 0 && c2URLChar[data[hi]^k] {
		hi++
	}
	s := decode1(data[lo:hi], k)
	if !validURL(s) {
		return C2Hit{}, false
	}
	return C2Hit{Offset: int64(lo), Length: int64(hi - lo), Key: []byte{k}, Kind: C2URL, Text: s}, true
}

// longKeyURLs finds "http://" and "https://" under a repeating key of 2
// to c2MaxKey bytes, by the differences that do not depend on the key.
func longKeyURLs(tk *deadline.Ticker, data []byte) []C2Hit {
	var hits []C2Hit
	buf := make([]byte, scanChunk)
	for _, a := range []string{"http://", "https://"} {
		for n := 2; n <= c2MaxKey && len(a)-n >= 3; n++ {
			needle := make([]byte, len(a)-n)
			for i := range needle {
				needle[i] = a[i] ^ a[i+n]
			}
			eachMatch(tk, data, n, needle, buf, func(p int) bool {
				if p+len(a) > len(data) {
					return true
				}
				key := make([]byte, n)
				for j := range key {
					key[j] = data[p+j] ^ a[j]
				}
				if len(Reduce(key)) != n {
					return true // plain text, a one-byte key (the pass has it) or a shorter one
				}
				hi := p
				for hi < len(data) && hi-p < c2MaxURL && data[hi] != 0 && c2URLChar[data[hi]^key[(hi-p)%n]] {
					hi++
				}
				if s := string(Decode(data[p:hi], key)); validURL(s) {
					hits = append(hits, C2Hit{Offset: int64(p), Length: int64(hi - p), Key: key, Kind: C2URL, Text: s})
				}
				return len(hits) < MaxC2
			})
		}
	}
	return hits
}

func decode1(b []byte, k byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ k
	}
	return string(out)
}

// texty reports whether b, as the file holds it, reads as text already:
// four bytes in five are letters, digits or what stands between words
// (a NUL too: under key 0x2e a list of short C strings is a name).
func texty(b []byte) bool {
	n := 0
	for _, c := range b {
		if c2Texty[c] {
			n++
		}
	}
	return n*5 >= len(b)*4
}

// small reports whether b, as the file holds it, is a table of small
// numbers: four bytes in five are under 0x20. Under a key that is a
// letter such a table is a word, and the 0x00 after it a NUL.
func small(b []byte) bool {
	n := 0
	for _, c := range b {
		if c < 0x20 {
			n++
		}
	}
	return n*5 >= len(b)*4
}

// counting reports whether s has five characters in a row that count up
// or down by one ("CDEFGHICA2.NO" is a table of bytes under a key).
func counting(s string) bool {
	up, down := 1, 1
	for i := 1; i < len(s); i++ {
		up, down = step(up, s[i] == s[i-1]+1), step(down, s[i] == s[i-1]-1)
		if up >= 5 || down >= 5 {
			return true
		}
	}
	return false
}

func step(run int, on bool) int {
	if on {
		return run + 1
	}
	return 1
}

func oneCase(s string) bool { return s == strings.ToLower(s) || s == strings.ToUpper(s) }

// distinct is how many different bytes s has, case and dots apart.
func distinct(s string) int {
	var seen [256]bool
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if s[i] != '.' && !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

// validIP reports whether s is a dotted IPv4 address worth a row: four
// numbers to 255 with no leading zero, the first not 0, and c2Octets
// different ones (not 1.1.1.1, not the 59.59.59.5 a table decodes to).
func validIP(s string) bool {
	var octs []int
	for p := range strings.SplitSeq(s, ".") {
		if len(p) == 0 || len(p) > 3 || len(p) > 1 && p[0] == '0' {
			return false
		}
		v := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			v = v*10 + int(p[i]-'0')
		}
		if v > 255 || len(octs) == 4 {
			return false
		}
		octs = append(octs, v)
	}
	if len(octs) != 4 || octs[0] == 0 {
		return false
	}
	sorted := slices.Clone(octs)
	slices.Sort(sorted)
	return len(slices.Compact(sorted)) >= c2Octets
}

// validName reports whether s is a host name of a listed TLD: labels of
// 1 to 63 letters, digits and hyphens with no hyphen at an end, one of
// them (not the TLD) with three letters, a letter in the one before the
// TLD, and c2Variety different characters before it ("google" has four).
func validName(s string) bool {
	if len(s) > 253 {
		return false
	}
	last := strings.LastIndexByte(s, '.')
	if last <= 0 || !c2TLD[strings.ToLower(s[last+1:])] {
		return false
	}
	worded, letters := false, 0
	for l := range strings.SplitSeq(s[:last], ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		letters = 0
		for i := 0; i < len(l); i++ {
			if !c2Label[l[i]] {
				return false
			}
			if l[i]|0x20 >= 'a' && l[i]|0x20 <= 'z' {
				letters++
			}
		}
		worded = worded || letters >= 3
	}
	// letters is now the last label's, the one that is registered.
	return worded && letters > 0 && distinct(s[:last]) >= c2Variety
}

// validURL reports whether s is "scheme://host…" with a scheme of
// urlSchemes in one case and a host (user and port apart) that is an
// address or a name.
func validURL(s string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || !oneCase(scheme) || !slices.Contains(urlSchemes, strings.ToLower(scheme)) {
		return false
	}
	host := rest
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return validIP(host) || validName(host)
}
