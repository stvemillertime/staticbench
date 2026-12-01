package llmstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"staticbench/internal/llm"
)

// Finder finds kept threads' subjects in one sample (the subject lookup):
// a string by its key in the sample's evidence, a function by its masked
// code key among the sample's functions (computed once, on first need),
// bytes or a blob at the place they were asked when the bytes there hash
// the same. A rule is not in a sample: it is rebuilt from its text.
type Finder struct {
	smp   *llm.Sample
	funcs map[string]uint64
	ferr  error
	done  bool
}

// NewFinder looks in smp.
func NewFinder(smp *llm.Sample) *Finder { return &Finder{smp: smp} }

// ErrNotHere is a subject the sample does not hold.
var ErrNotHere = errors.New("llmstore: the subject is not in this sample")

// Find is t's subject in the sample.
func (f *Finder) Find(t *Thread) (llm.Subject, error) {
	smp := f.smp
	switch t.Kind {
	case llm.SubjectString:
		return smp.StringSubject(t.Subject)
	case llm.SubjectFunction:
		if t.Where.Sample == smp.Buf.ID.String() && t.Where.VA != 0 {
			if sub, err := smp.FunctionSubject(t.Where.VA, true); err == nil && sub.Key == t.Subject {
				return sub, nil
			}
		}
		if !f.done {
			f.funcs, f.ferr = smp.FunctionKeys()
			f.done = true
		}
		if f.ferr != nil {
			return llm.Subject{}, f.ferr
		}
		if va, ok := f.funcs[t.Subject]; ok {
			return smp.FunctionSubject(va, true)
		}
	case llm.SubjectBytes, llm.SubjectBlob:
		w := t.Where
		if w.Length > 0 && w.Offset >= 0 && w.Offset <= smp.Buf.Size-w.Length {
			h := sha256.Sum256(smp.Buf.Data[w.Offset : w.Offset+w.Length])
			if "bytes:"+hex.EncodeToString(h[:]) == t.Subject {
				if t.Kind == llm.SubjectBlob {
					return smp.BlobSubject(w.Offset, w.Length)
				}
				return smp.BytesSubject(w.Offset, w.Length)
			}
		}
	case llm.SubjectRule:
		sub := llm.RuleSubject(t.Where.Rule, "", "")
		if sub.Key == t.Subject {
			return sub, nil
		}
	}
	return llm.Subject{}, fmt.Errorf("%w: %s", ErrNotHere, t.Subject)
}
