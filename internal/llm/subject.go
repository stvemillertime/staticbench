package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// SubjectKind is what the analyst points at.
type SubjectKind string

const (
	SubjectBytes    SubjectKind = "bytes"
	SubjectString   SubjectKind = "string"
	SubjectBlob     SubjectKind = "blob"
	SubjectFunction SubjectKind = "function"
	SubjectRule     SubjectKind = "rule"
)

// MaxSubjectBytes is how many bytes go up front; more are read with
// get_bytes.
const MaxSubjectBytes = 4 << 10

// Subject is one thing asked about. Its Key is content-addressed, so the
// same thing has the same key in any sample: bytes:<sha256 of the bytes>,
// the string's own evidence key, func:<sha256 of its masked code pattern>,
// rule:<sha256 of the text>.
type Subject struct {
	Kind SubjectKind
	Key  string
	// Span is the range of a Bytes or Blob subject, in the sample.
	Span evidence.Span
	// String is a String subject's store entry.
	String *session.Entry
	// Func is a Function subject after descent.
	Func *FuncInfo
	// Rule is a Rule subject's text, its lint and its last test result.
	Rule, Lint, LastTest string
}

// Task is the prompt a subject's first ask uses.
func (s Subject) Task() string {
	switch s.Kind {
	case SubjectBytes:
		return PromptBytes
	case SubjectString:
		return PromptString
	case SubjectBlob:
		return PromptBlob
	case SubjectFunction:
		return PromptFunction
	case SubjectRule:
		return PromptRuleHelp
	}
	return PromptBytes
}

func bytesKey(b []byte) string {
	h := sha256.Sum256(b)
	return "bytes:" + hex.EncodeToString(h[:])
}

// RuleKey is a rule subject's key.
func RuleKey(text string) string {
	h := sha256.Sum256([]byte(text))
	return "rule:" + hex.EncodeToString(h[:])
}

func (smp *Sample) span(off, n int64) (evidence.Span, error) {
	sp := evidence.Span{BufferID: smp.Buf.ID, Offset: off, Length: n}
	if !sp.Valid(smp.Buf.Size) {
		return sp, fmt.Errorf("llm: span %#x+%#x is outside the sample (%d bytes)", off, n, smp.Buf.Size)
	}
	return sp, nil
}

// BytesSubject is a range of the sample (a Hex selection, an evidence
// span, a cart item).
func (smp *Sample) BytesSubject(off, n int64) (Subject, error) {
	sp, err := smp.span(off, n)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Kind: SubjectBytes, Key: bytesKey(smp.Buf.Data[off : off+n]), Span: sp}, nil
}

// BlobSubject is a range seen as an object (a Structure node, a carved
// object, a section, a whole derived buffer).
func (smp *Sample) BlobSubject(off, n int64) (Subject, error) {
	s, err := smp.BytesSubject(off, n)
	s.Kind = SubjectBlob
	return s, err
}

// ErrNoString is a string the store does not hold.
var ErrNoString = errors.New("llm: no such string in the sample's evidence")

// StringSubject is a string of the store, by its key (string:<sha1>) or
// its exact text.
func (smp *Sample) StringSubject(keyOrText string) (Subject, error) {
	if smp.Store == nil {
		return Subject{}, ErrNoString
	}
	if strings.HasPrefix(keyOrText, "string:") {
		if e, ok := smp.Store.Key(keyOrText); ok && e.Kind == evidence.KindString {
			return Subject{Kind: SubjectString, Key: e.Key, String: e}, nil
		}
		return Subject{}, fmt.Errorf("%w: %s", ErrNoString, keyOrText)
	}
	var found *session.Entry
	var sc session.Scratch
	smp.Store.EachString(&sc, func(_ session.SID, e *session.Entry) bool {
		if e.Value == keyOrText {
			found = smp.Store.Own(e, &sc)
			return false
		}
		return true
	})
	if found != nil {
		return Subject{Kind: SubjectString, Key: found.Key, String: found}, nil
	}
	return Subject{}, fmt.Errorf("%w: %s", ErrNoString, Quote(keyOrText))
}

// FunctionSubject is the function holding va (start: the one starting at
// it).
func (smp *Sample) FunctionSubject(va uint64, start bool) (Subject, error) {
	fi, err := smp.FuncAtVA(va, start)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Kind: SubjectFunction, Key: fi.Key, Func: fi}, nil
}

// FunctionSubjectAt is the function holding file offset off.
func (smp *Sample) FunctionSubjectAt(off int64) (Subject, error) {
	fi, err := smp.FuncContaining(off)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Kind: SubjectFunction, Key: fi.Key, Func: fi}, nil
}

// RuleSubject is a rule's text with its lint and last test result.
func RuleSubject(text, lint, lastTest string) Subject {
	return Subject{Kind: SubjectRule, Key: RuleKey(text), Rule: text, Lint: lint, LastTest: lastTest}
}
