// Package tomlsafe is the one place TOML is decoded.
// BurntSushi/toml takes time far out of proportion to
// the text on nested inline tables (35.6 s for one 64 KiB manifest), and
// manifests, themes, saved recipes and the agent's plugin drafts are read
// at start and come from someone else. Every decode first scans the text
// and refuses nesting deeper than MaxDepth, in time linear in its size.
package tomlsafe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/BurntSushi/toml"
)

// MaxDepth is the deepest nesting of inline tables and arrays a file may
// have. staticbench's own files nest three deep at most.
const MaxDepth = 32

// ErrTooDeep is text whose inline tables and arrays nest past MaxDepth.
var ErrTooDeep = errors.New("toml: nested too deep")

// MetaData is the decoder's metadata (undecoded keys).
type MetaData = toml.MetaData

// Decode checks text's depth and decodes it into v.
func Decode(text []byte, v any) (MetaData, error) {
	if err := CheckDepth(text); err != nil {
		return MetaData{}, err
	}
	return toml.NewDecoder(bytes.NewReader(text)).Decode(v)
}

// Unmarshal is Decode without the metadata.
func Unmarshal(text []byte, v any) error {
	_, err := Decode(text, v)
	return err
}

// DecodeFile reads path and decodes it as Decode does.
func DecodeFile(path string, v any) (MetaData, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the caller names its own file
	if err != nil {
		return MetaData{}, err
	}
	return Decode(b, v)
}

// DecodeReader reads r to the end and decodes it as Decode does.
func DecodeReader(r io.Reader, v any) (MetaData, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return MetaData{}, err
	}
	return Decode(b, v)
}

// CheckDepth scans text once, outside strings and comments, and fails
// with ErrTooDeep (and the line) when '{' and '[' nest past MaxDepth. It
// does not otherwise check the syntax; the decoder does.
func CheckDepth(text []byte) error {
	depth, line := 0, 1
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '\n':
			line++
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			i-- // the newline is counted above
		case '"', '\'':
			var n int
			i, n = skipString(text, i)
			line += n
		case '{', '[':
			if depth++; depth > MaxDepth {
				return fmt.Errorf("%w: line %d nests more than %d tables and arrays", ErrTooDeep, line, MaxDepth)
			}
		case '}', ']':
			depth = max(depth-1, 0)
		}
	}
	return nil
}

// skipString passes the string that starts at text[i] (a quote) and
// returns the index of its last byte and the newlines it held. A basic
// or literal string ends at its line's end when it is not closed (the
// decoder reports that); an unclosed multi-line string runs to the end.
func skipString(text []byte, i int) (int, int) {
	q, lines := text[i], 0
	multi := i+2 < len(text) && text[i+1] == q && text[i+2] == q
	if multi {
		i += 2
	}
	for i++; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\n':
			if !multi {
				return i - 1, lines // the newline is counted by the caller
			}
			lines++
		case q == '"' && c == '\\':
			if i+1 < len(text) && text[i+1] == '\n' {
				lines++
			}
			i++
		case c == q && !multi:
			return i, lines
		case c == q && i+2 < len(text) && text[i+1] == q && text[i+2] == q:
			i += 2
			for i+1 < len(text) && text[i+1] == q { // up to two more quotes are the string's
				i++
			}
			return i, lines
		}
	}
	return len(text), lines
}
