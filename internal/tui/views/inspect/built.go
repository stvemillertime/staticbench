package inspect

import (
	"cmp"
	"fmt"
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// How a string that is not just text of the file came to be listed:
// one block for each observation, who made it,
// what it saw and by what means, and what that does and does not show.
// An emulator's "stack string" is text it saw on the stack at a call;
// only the detector's reading of the code says what put it there.

// The words each line of the section starts with. The glossary explains
// them (internal/tui/glossary.go).
const (
	howSeen     = "seen"
	howBuilt    = "built"
	howEncoded  = "encoded"
	howCopied   = "copied"
	howJoined   = "joined"
	howPartOf   = "part of"
	howUnplaced = "unplaced"
	howMeans    = "means:"
)

// iocNames are what the scan for XOR-encoded addresses says a string is
// (Meta ioc), in words.
var iocNames = map[string]string{"ip": "an IPv4 address", "domain": "a domain name", "url": "a URL"}

// howLine is one line of the section.
type howLine struct {
	role theme.Role
	text string
}

// howLines are the section's lines for string e, none for a string that
// is only text of the file.
func howLines(e *evidence.Evidence) []howLine {
	var out []howLine
	add := func(role theme.Role, f string, a ...any) {
		out = append(out, howLine{role, fmt.Sprintf(f, a...)})
	}
	for i := range e.Children {
		c := &e.Children[i]
		by := cmp.Or(c.Source, "?")
		switch {
		case c.Value == "static":
		case c.Value == evidence.Unplaced:
			add(theme.Text, "%s by %s: nothing in %s builds it", howUnplaced, by, cmp.Or(c.Meta["function"], "the function"))
			add(theme.Dim, "%s no instructions and no data of that function hold its bytes, as they are or under a one-byte key. It is the emulator's word alone", howMeans)
		case c.Meta["from"] == evidence.FromScan:
			// A scan of the file's bytes: where the text is, under what key.
			total := int64(0)
			for _, sp := range c.Spans {
				total += sp.Length
			}
			what := cmp.Or(iocNames[c.Meta["ioc"]], "text")
			key := cmp.Or(c.Meta["key"], "a key")
			places := ""
			if n := len(c.Spans); n > 1 {
				total /= int64(n)
				places = fmt.Sprintf(", in %d places", n)
			}
			if len(c.Spans) == 0 {
				// FLOSS-GO's -xor pass, on a stack string that did not read as text.
				add(theme.Text, "%s by %s: %s under %s, inside a stack string of %s", howEncoded, by, what, key, cmp.Or(c.Meta["function"], "?"))
				add(theme.Dim, "%s a stack string that did not read as text does under that key. The bytes are built by code, not held in the file's data, and no code was seen taking the key off: it is a guess by what the text reads like", howMeans)
				continue
			}
			add(theme.Text, "%s by %s: %s, %d bytes of data under %s%s", howEncoded, by, what, total, key, places)
			if c.Meta["ioc"] != "" {
				add(theme.Dim, "%s a scan of the whole file for addresses under an XOR key found these bytes. No code was seen decoding them: it is the scan's reading alone, and a few bytes can decode to an address by chance. Enter shows the bytes", howMeans)
				continue
			}
			add(theme.Dim, "%s a scan of the file's data for text under one key byte (XORed, added, subtracted or rotated) found these bytes. No code was seen decoding them: it is the scan's reading alone, and a few bytes can decode to text by chance. Enter shows the bytes", howMeans)
		case c.Value == evidence.Copied:
			n, total := 0, int64(0)
			for _, sp := range c.Spans {
				n++
				total += sp.Length
			}
			who := cmp.Or(c.Meta["function"], c.Meta["decoder"], "the code")
			add(theme.Text, "%s by %s: plain text in the file's data, %d bytes, read by %s", howCopied, by, total, who)
			if n > 1 {
				add(theme.KindStack, "%s from %d pieces of data that are apart: the file holds no such string in one piece", howJoined, n)
				add(theme.Dim, "%s the program joins them, or they are what two writes left in one buffer. Tab steps through the pieces", howMeans)
			}
			if of := c.Meta["of"]; of != "" {
				add(theme.Text, "%s %s", howPartOf, of)
			}
			add(theme.Dim, "%s the code loads these bytes and stores them on the stack. Nothing is built or decoded: it is a string of the file, or a piece of one", howMeans)
		case c.Meta["type"] == "stack" || c.Meta["type"] == "tight":
			// An emulator's report: where it saw the text, not what wrote it.
			after := ""
			if c.Meta["type"] == "tight" {
				after = " after a tight loop ran"
			}
			add(theme.Text, "%s by %s as %s: on the stack of %s%s, at %s", howSeen, by, c.Meta["type"],
				cmp.Or(c.Meta["function"], "?"), after, cmp.Or(c.Meta["pc"], "?"))
			add(theme.Dim, "%s it emulated the function and read its stack there. That shows the text was on the stack, not what put it there", howMeans)
		case c.Value == "decoded" && c.Meta["from"] == "":
			where := cmp.Or(c.Meta["address_type"], "memory")
			if a := c.Meta["address"]; a != "" {
				where += " " + a
			}
			add(theme.Text, "%s by %s as decoded: in %s after the call at %s to %s", howSeen, by, where,
				cmp.Or(c.Meta["decoded_at"], "?"), cmp.Or(c.Meta["decoder"], "?"))
			add(theme.Dim, "%s it emulated that call to a routine it scored as a decoder and kept the text in memory the call changed. Any routine that writes text does that", howMeans)
		case c.Value == "stack" || c.Value == "tight" || c.Value == "decoded":
			// The detector's reading of the code: the bytes that make it.
			out = append(out, builtLine(c, by)...)
		}
	}
	return out
}

// builtLine is the detector's child c as lines: the bytes that build
// the string, where they are and under what key.
func builtLine(c *evidence.Evidence, by string) []howLine {
	var code, data int64
	for _, sp := range c.Spans {
		switch {
		case strings.HasSuffix(sp.Label, evidence.AtCall):
		case strings.HasSuffix(sp.Label, evidence.FromData):
			data += sp.Length
		default:
			code += sp.Length
		}
	}
	who := cmp.Or(c.Meta["function"], c.Meta["decoder"], "the code")
	key := c.Meta["key"]
	var l []howLine
	add := func(role theme.Role, f string, a ...any) { l = append(l, howLine{role, fmt.Sprintf(f, a...)}) }
	switch {
	case c.Meta["from"] == "call":
		add(theme.Text, "%s by %s: only the call at %s is known", howUnplaced, by, cmp.Or(c.Meta["decoded_at"], "?"))
		add(theme.Dim, "%s neither the string's bytes nor the instructions that make them were found. Enter shows the call", howMeans)
	case c.Meta["from"] == "global":
		if key == "" {
			add(theme.Text, "%s by %s: %d bytes of data, decoded in place by %s, key not found", howEncoded, by, data, who)
			add(theme.Dim, "%s the emulator saw the text at this address after the call. The file's bytes there are not it under any one key (a key that changes as it goes)", howMeans)
		} else {
			add(theme.Text, "%s by %s: %d bytes of data under %s, decoded in place by %s", howEncoded, by, data, key, who)
			add(theme.Dim, "%s the file's bytes at the address the text was seen at are the text under that key", howMeans)
		}
	case key != "" && code == 0:
		add(theme.Text, "%s by %s: %d bytes of data under %s, read by %s", howEncoded, by, data, key, who)
		add(theme.Dim, "%s the data that function reads holds the text under that key. The plain text is nowhere in the file", howMeans)
	case key != "":
		add(theme.Text, "%s by %s: %s under %s, in %s", howBuilt, by, bytesOf(code, data), key, who)
		add(theme.Dim, "%s the bytes are put on the stack encoded (by instructions, and from data they load) and a loop in the function takes the key off. The plain text is nowhere in the file", howMeans)
	default:
		add(theme.Text, "%s by %s: %s, in %s", howBuilt, by, bytesOf(code, data), who)
		add(theme.Dim, "%s the instructions carry the characters as immediate values and store them on the stack a few at a time. The text is in no data of the file", howMeans)
	}
	return l
}

// bytesOf says how many bytes of instructions, and of data, build a string.
func bytesOf(code, data int64) string {
	switch {
	case data == 0:
		return fmt.Sprintf("%d bytes of instructions", code)
	case code == 0:
		return fmt.Sprintf("%d bytes of data", data)
	}
	return fmt.Sprintf("%d bytes of instructions and %d of data", code, data)
}
