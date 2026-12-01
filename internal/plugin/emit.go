package plugin

import (
	"fmt"
	"strings"

	"staticbench/internal/evidence"
)

// What an engine plugin emits is checked before any of it is kept:
// every key is a feature key in the
// plugin's own namespace, feature:plugin.<name>.<path>=<value>, so a
// plugin cannot write over a built-in engine's facts or another
// plugin's, and every span lies in the buffer being analyzed.

// The most a plugin may send.
const (
	// MaxEmitBatch is the most evidence in one evidence.emit.
	MaxEmitBatch = 10000
	// MaxEmitTotal is the most evidence in one analysis.
	MaxEmitTotal = 200000
	// MaxEmitSpans is the most spans one evidence, with its children, has.
	MaxEmitSpans = 4096
	// MaxEmitChildren is the most children one evidence has.
	MaxEmitChildren = 1024
	// MaxEmitMeta is the most meta entries one evidence has.
	MaxEmitMeta = 32
)

// Emitted is one evidence as an engine plugin sends it. kind and source
// may be left out: they are "feature" and "plugin.<name>", and anything
// else is refused.
type Emitted struct {
	Key      string            `json:"key"`
	Kind     string            `json:"kind"`
	Source   string            `json:"source"`
	Value    string            `json:"value"`
	Spans    []EmittedSpan     `json:"spans"`
	Meta     map[string]string `json:"meta"`
	Children []Emitted         `json:"children"`
}

// EmittedSpan is a span as a plugin sends it. buffer may be left out: it
// is the buffer being analyzed, and any other is refused.
type EmittedSpan struct {
	Buffer string `json:"buffer"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	Label  string `json:"label"`
}

// EmitError is why a batch was refused: which evidence, and what is
// wrong with it. Nothing of the batch is kept.
type EmitError struct {
	Index int    // the evidence's place in the batch
	Key   string // its key, cut short
	Why   string
}

func (e *EmitError) Error() string {
	if e.Key == "" {
		return fmt.Sprintf("evidence %d: %s", e.Index, e.Why)
	}
	return fmt.Sprintf("evidence %d (%s): %s", e.Index, e.Key, e.Why)
}

// Checked turns a batch the engine plugin name sent while buffer id, of
// size bytes, was analyzed into Evidence, or says what is wrong with the
// first evidence that cannot be kept. The text a plugin sends for the
// screen (values, labels, meta) has its control characters taken out.
func Checked(name string, id evidence.BufferID, size int64, batch []Emitted) ([]evidence.Evidence, error) {
	prefix, source := "plugin."+KeySpace(name)+".", Source(name)
	out := make([]evidence.Evidence, 0, len(batch))
	for i := range batch {
		in := &batch[i]
		fail := func(format string, args ...any) ([]evidence.Evidence, error) {
			return nil, &EmitError{Index: i, Key: clip(in.Key, 120), Why: fmt.Sprintf(format, args...)}
		}
		if in.Key == "" {
			return fail("it has no key (feature:%s<path>=<value>)", prefix)
		}
		k, err := evidence.ParseKey(in.Key)
		switch {
		case err != nil:
			return fail("%s", strings.TrimPrefix(err.Error(), evidence.ErrKey.Error()+": "))
		case k.Kind != evidence.KindFeature:
			return fail("a plugin's evidence is a feature, and this is a %s key: its keys are feature:%s<path>=<value>", k.Kind, prefix)
		case !strings.HasPrefix(k.Path, prefix):
			return fail("the key is outside this plugin's own: its keys are feature:%s<path>=<value>", prefix)
		case in.Kind != "" && in.Kind != evidence.KindFeature.String():
			return fail("kind is %q: a plugin's evidence is a feature (leave kind out)", clip(in.Kind, 32))
		case in.Source != "" && in.Source != source:
			return fail("source is %q: it is %s (leave source out)", clip(in.Source, 64), source)
		}
		e := evidence.New(k, source, clip(in.Value, evidence.MaxFeatureValueLen))
		if in.Value == "" {
			e.Value = clip(k.Value, evidence.MaxFeatureValueLen)
		}
		spans := 0
		if e.Spans, e.Meta, err = checkBody(in, id, size, &spans); err != nil {
			return fail("%s", err)
		}
		if len(in.Children) > MaxEmitChildren {
			return fail("%d children: %d at most", len(in.Children), MaxEmitChildren)
		}
		for c := range in.Children {
			ch := &in.Children[c]
			switch {
			case ch.Key != "":
				return fail("child %d has a key: a child is a place or a detail of its evidence, and has none", c)
			case len(ch.Children) > 0:
				return fail("child %d has children of its own: one level is kept", c)
			}
			ce := evidence.Evidence{Kind: evidence.KindFeature, Source: source, Value: clip(ch.Value, evidence.MaxFeatureValueLen)}
			if ce.Spans, ce.Meta, err = checkBody(ch, id, size, &spans); err != nil {
				return fail("child %d: %s", c, err)
			}
			e.Children = append(e.Children, ce)
		}
		out = append(out, e)
	}
	return out, nil
}

// checkBody checks an evidence's spans and meta. spans counts the spans
// of one evidence with its children.
func checkBody(in *Emitted, id evidence.BufferID, size int64, spans *int) ([]evidence.Span, map[string]string, error) {
	if *spans += len(in.Spans); *spans > MaxEmitSpans {
		return nil, nil, fmt.Errorf("more than %d spans (emit the places in several evidence, or the first of them)", MaxEmitSpans)
	}
	var out []evidence.Span
	for j, s := range in.Spans {
		if s.Buffer != "" && s.Buffer != id.String() {
			return nil, nil, fmt.Errorf("span %d is in buffer %s, which is not the one being analyzed", j, clip(s.Buffer, 16))
		}
		sp := evidence.Span{BufferID: id, Offset: s.Offset, Length: s.Length, Label: clip(s.Label, 120)}
		if !sp.Valid(size) {
			return nil, nil, fmt.Errorf("span %d (offset %d, length %d) is not inside the buffer, which is %d bytes (a span has a length of 1 or more)", j, s.Offset, s.Length, size)
		}
		out = append(out, sp)
	}
	if len(in.Meta) > MaxEmitMeta {
		return nil, nil, fmt.Errorf("%d meta entries: %d at most", len(in.Meta), MaxEmitMeta)
	}
	var meta map[string]string
	for k, v := range in.Meta {
		if k == "" || len(k) > 64 || clip(k, 64) != k {
			return nil, nil, fmt.Errorf("the meta name %q is not one (1 to 64 bytes, no control characters)", clip(k, 64))
		}
		if meta == nil {
			meta = make(map[string]string, len(in.Meta))
		}
		meta[k] = clip(v, evidence.MaxFeatureValueLen)
	}
	return out, meta, nil
}
