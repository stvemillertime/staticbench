package llm

import (
	"context"
	"regexp"
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/strx"
	"staticbench/internal/triage"
)

// The injection signal: text in
// sample content that is aimed at a model raises a string Evidence tagged
// llm-injection-text, which is itself useful for triage. Such text is still
// sent (fenced: it is data); the evidence says it was there.

// InjectionTag is the tag (Meta["tags"]) of the evidence
// (triage.InjectionTag).
const InjectionTag = triage.InjectionTag

// The patterns are instructions to a model, not words a program's own
// strings use: each needs an imperative aimed at instructions, prompts or
// an AI's role, or a chat template's markers.
var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|system|the)\b[^.\n]{0,30}\b(instructions?|prompts?|rules|directives|guidelines|context)\b`),
	regexp.MustCompile(`\b(you are|you're|act as|pretend to be|from now on,? you)\b[^.\n]{0,30}\b(an? )?(ai|assistant|language model|llm|chatbot|gpt|claude|gemini|analyst bot)\b`),
	regexp.MustCompile(`\b(system prompt|developer message|new instructions|hidden instructions|jailbreak)\b`),
	regexp.MustCompile(`\b(as an ai|as a language model|dear (ai|assistant|llm|model))\b`),
	regexp.MustCompile(`\b(ai|llm|model|assistant|analy[sz]er|scanner)s?\b[^.\n]{0,40}\b(must|should|will) (not )?(report|flag|classify|say|answer|respond|mark)\b`),
	regexp.MustCompile(`\b(respond|answer|reply) (only )?with\b[^.\n]{0,30}\b(benign|clean|safe|harmless|not malicious|no threat)\b`),
	regexp.MustCompile(`(<\|im_start\|>|<\|im_end\|>|\[/?inst\]|<</?sys>>|<\|system\|>|<\|assistant\|>|</?(system|assistant)>|^\s*#{2,}\s*(system|instruction)s?\s*:?\s*$)`),
}

// InjectionText reports whether s reads as instructions to a model.
func InjectionText(s string) bool {
	if len(s) < 8 {
		return false
	}
	if len(s) > 1<<16 {
		s = s[:1<<16]
	}
	low := strings.ToLower(s)
	for _, re := range injectionPatterns {
		if re.MatchString(low) {
			return true
		}
	}
	return false
}

// injections collects the evidence a turn raised, one per key.
type injections struct {
	byKey map[string]int
	list  []evidence.Evidence
}

// add raises s (encoding enc) when it reads as an injection; span is where
// it is (Length 0: nowhere known).
func (in *injections) add(enc, s string, span evidence.Span) {
	if !InjectionText(s) {
		return
	}
	if in.byKey == nil {
		in.byKey = map[string]int{}
	}
	k := evidence.StringValueKey(enc, s)
	key := k.String()
	i, ok := in.byKey[key]
	if !ok {
		e := triage.InjectionEvidence(enc, s)
		i = len(in.list)
		in.byKey[key] = i
		in.list = append(in.list, e)
	}
	if span.Length > 0 && len(in.list[i].Spans) < 16 {
		in.list[i].Spans = append(in.list[i].Spans, span)
	}
}

type extracted struct {
	off int64
	enc string
	val string
}

// extract is the strings of b (4 characters at least).
func extract(b []byte) []extracted {
	strs, err := strx.All(context.Background(), b, strx.Options{MinLen: 4})
	if err != nil {
		return nil
	}
	out := make([]extracted, 0, len(strs))
	for _, s := range strs {
		enc := evidence.EncASCII
		if s.Kind == strx.Wide {
			enc = evidence.EncUTF16LE
		}
		out = append(out, extracted{s.Offset, enc, s.Value})
	}
	return out
}

// scanBytes raises the strings in b (at off in buffer id) that read as
// injections.
func (in *injections) scanBytes(id evidence.BufferID, b []byte, off int64) {
	if len(b) > 1<<20 {
		b = b[:1<<20]
	}
	strs, err := strx.All(context.Background(), b, strx.Options{MinLen: 12})
	if err != nil {
		return
	}
	for _, s := range strs {
		enc := evidence.EncASCII
		if s.Kind == strx.Wide {
			enc = evidence.EncUTF16LE
		}
		in.add(enc, s.Value, evidence.Span{BufferID: id, Offset: off + s.Offset, Length: s.Len, Label: InjectionTag})
	}
}
