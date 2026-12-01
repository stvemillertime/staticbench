package triage

import "staticbench/internal/evidence"

// InjectionTag is the tag (Meta["tags"]) of the string Evidence an agent
// turn raises for sample text aimed at a model.
const InjectionTag = "llm-injection-text"

// InjectionEvidence is the llm-injection-text string Evidence of text
// (encoding enc) that an agent turn found in what it fenced; the turn
// adds the spans where it was. It is made here, with the evidence no
// engine sends, but only a turn makes it: an open of the
// sample has none, so TestTriageParity has none either. The TUI's turn
// applies it to the tab's store and `llm ask` prints it, from the same
// llm.Result.Raised.
func InjectionEvidence(enc, text string) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, text), "llm", text)
	e.Meta = map[string]string{"tags": InjectionTag, "encoding": enc}
	return e
}
