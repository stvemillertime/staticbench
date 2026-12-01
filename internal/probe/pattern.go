// Package probe is the background prevalence probes:
// every string, hex pattern and byte blob
// in the detection cart that no indexed key covers gets a probe rule, and
// one carousel scanner measures all of them over the corpora at once, in
// the background, shard by shard.
//
// A probe is keyed by the sha256 of its normalized pattern text, and a
// finished one is stored in index.db (probe, probe_hit), so the same
// pattern carted in a later case is answered at once. Probe hits never
// become postings or prevalence.
//
// Samples are only mapped read-only and scanned by YARA-X; nothing is
// executed.
package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
)

// BlobWindow is the length of a byte blob's probe: its most distinctive
// window ("Byte blob over 256 bytes: its most distinctive 64-byte
// window").
const BlobWindow = 64

// MaxBlobScan bounds how much of a blob Window looks at.
const MaxBlobScan = 1 << 20

// Spec is a probe to measure: its pattern lines and the item that asked.
type Spec struct {
	Hash    [32]byte
	Pattern string // "$p = ..." lines, newline-separated, normalized
	Item    string // first cart item that asked, "<sha256 prefix>/F-0007"
}

// RuleName is the probe's rule name in the carousel's rule set.
func (s Spec) RuleName() string { return "probe_" + hex.EncodeToString(s.Hash[:8]) }

// Rule is the probe's YARA-X rule.
func (s Spec) Rule() string {
	var b strings.Builder
	b.WriteString("rule ")
	b.WriteString(s.RuleName())
	b.WriteString(" {\n  strings:\n")
	for _, l := range strings.Split(s.Pattern, "\n") {
		b.WriteString("    ")
		b.WriteString(l)
		b.WriteByte('\n')
	}
	b.WriteString("  condition:\n    any of them\n}\n")
	return b.String()
}

// NewSpec makes a spec from pattern bodies (each without its "$x = "):
// they become $p, $p2, … and the hash covers the normalized text.
func NewSpec(asker string, bodies ...string) Spec {
	lines := make([]string, len(bodies))
	for i, b := range bodies {
		v := "$p"
		if i > 0 {
			v = "$p" + strconv.Itoa(i+1)
		}
		lines[i] = v + " = " + normalize(b)
	}
	p := strings.Join(lines, "\n")
	return Spec{Hash: sha256.Sum256([]byte(p)), Pattern: p, Item: asker}
}

// normalize collapses runs of whitespace outside string literals to one
// space and trims the ends. The cart renders patterns canonically already
// (Quote, HexPattern), so this only guards against spacing differences.
func normalize(body string) string {
	var b strings.Builder
	b.Grow(len(body))
	inStr, esc, space := false, false, false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inStr {
			b.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		if c == '"' {
			inStr = true
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Probeable reports whether a cart item gets a probe: strings, hex
// patterns and byte blobs (rules, capa matches and module features have
// indexed prevalence).
func Probeable(it cart.Item) bool {
	switch it.Kind {
	case cart.KindString, cart.KindHex:
		return it.Snippet != ""
	case cart.KindBlob:
		return it.Span != nil && it.Problem == ""
	}
	return false
}

// ForItem is the probe of a string or hex cart item; ev is the string's
// evidence (for how it was found), or nil. A FLOSS stack, tight or
// decoded string that the file does not hold as is (evidence.InFile) so its plaintext is probed with xor
// (ascii and wide) and base64 (ascii and wide) instead. Blobs need their
// bytes: see ForBlob.
func ForItem(it cart.Item, ev *evidence.Evidence, asker string) (Spec, bool) {
	if it.Kind != cart.KindString && it.Kind != cart.KindHex || it.Snippet == "" {
		return Spec{}, false
	}
	_, body, ok := strings.Cut(it.Snippet, " = ")
	if !ok {
		return Spec{}, false
	}
	if it.Kind == cart.KindString && ev != nil {
		if !ev.InFile() && plainASCII(ev.Value) {
			lit := cart.Quote([]byte(ev.Value))
			bodies := []string{lit + " ascii wide xor"}
			if len(ev.Value) >= 3 { // YARA-X's base64 modifier needs 3 bytes
				bodies = append(bodies, lit+" base64 base64wide")
			}
			return NewSpec(asker, bodies...), true
		}
	}
	return NewSpec(asker, body), true
}

func plainASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// ForBlob is the probe of a byte blob: its most distinctive BlobWindow
// bytes as a hex pattern. b is the blob (at most MaxBlobScan bytes are
// looked at).
func ForBlob(b []byte, asker string) (Spec, bool) {
	if len(b) == 0 {
		return Spec{}, false
	}
	b = b[:min(len(b), MaxBlobScan)]
	off := Window(b, BlobWindow)
	return NewSpec(asker, cart.HexPattern(b[off:min(off+BlobWindow, len(b))])), true
}

// Window is the offset of b's most distinctive n-byte window: the one
// with the most distinct byte values, the earliest on a tie. Padding and
// repeated fills score low, so the window lands on content.
func Window(b []byte, n int) int {
	if n <= 0 || len(b) <= n {
		return 0
	}
	var count [256]int
	distinct := 0
	for _, c := range b[:n] {
		if count[c] == 0 {
			distinct++
		}
		count[c]++
	}
	best, bestOff := distinct, 0
	for i := n; i < len(b); i++ {
		out, in := b[i-n], b[i]
		count[out]--
		if count[out] == 0 {
			distinct--
		}
		if count[in] == 0 {
			distinct++
		}
		count[in]++
		if distinct > best {
			best, bestOff = distinct, i-n+1
		}
	}
	return bestOff
}
