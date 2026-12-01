package evidence

import "fmt"

// GapReason says why an engine produced no (or partial) results for a
// buffer. A gap is never the same as an empty result: an empty panel always
// means the engine ran and found nothing.
type GapReason uint8

const (
	// GapUnsupported: no registered adapter covers the buffer's format or
	// architecture ("capa: unsupported (ARM64 ELF)").
	GapUnsupported GapReason = iota + 1
	// GapNotEnabled: the engine is known but switched off or not built
	// ("capa: not enabled").
	GapNotEnabled
	// GapPartial: the engine ran but covers only part of the buffer
	// ("strings: static only"). Its evidence is still valid.
	GapPartial
	// GapStaticOnly: a partial gap of the strings slot whose strings were
	// read without deobfuscation ("strings: static only (FLOSS not
	// installed)"): no stack, tight or decoded strings are in it. The
	// adapter says so; nothing reads it from the Detail text.
	GapStaticOnly
)

var gapNames = map[GapReason]string{
	GapUnsupported: "unsupported",
	GapNotEnabled:  "not enabled",
	GapPartial:     "partial",
	GapStaticOnly:  "static only",
}

// Partial reports whether the engine ran and its evidence stands, over
// part of the buffer or without part of its analysis.
func (r GapReason) Partial() bool { return r == GapPartial || r == GapStaticOnly }

func (r GapReason) String() string {
	if n, ok := gapNames[r]; ok {
		return n
	}
	return fmt.Sprintf("gap(%d)", uint8(r))
}

// Gap is an engine's coverage gap for one buffer.
type Gap struct {
	Engine string    `json:"engine"` // the engine slot: "capa", "strings", "yara-x"
	Reason GapReason `json:"reason"`
	Detail string    `json:"detail,omitempty"` // "ARM64 ELF", "static only"
}

// String is the panel text: "capa: unsupported (ARM64 ELF)",
// "capa: not enabled", "strings: static only".
func (g Gap) String() string {
	switch {
	case g.Reason.Partial() && g.Detail != "":
		return g.Engine + ": " + g.Detail
	case g.Detail != "":
		return fmt.Sprintf("%s: %s (%s)", g.Engine, g.Reason, g.Detail)
	}
	return g.Engine + ": " + g.Reason.String()
}
