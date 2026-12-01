package tui

// Byte ranges have one home: Structure (card C-21). A format's regions
// are its rows (a section, a header, the overlay); every other region,
// a carted selection, a constant, a data table, a carved object, is a
// row of its last branch, "Found in the bytes". A jump to a region from
// a cart item, the history, ev: or the Inspector opens Structure on its row.

import (
	"fmt"
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views/structure"
)

// isRegionKey reports a region:<kind>:<sha256> key.
func isRegionKey(key string) bool { return strings.HasPrefix(key, "region:") }

// cartSpans are t's span items on its own bytes with no evidence key
// but their selection's: the found rows of Structure.
func (t *sampleTab) cartSpans() (uint64, []structure.Selection) {
	if t.cs.kase == nil || t.buf == nil {
		return t.cs.ver, nil
	}
	var out []structure.Selection
	for _, f := range t.cs.kase.Items {
		sp := f.Span
		if sp == nil || sp.BufferID != t.buf.ID || sp.Length <= 0 || f.Key != "" && !evidence.IsSelectionKey(f.Key) {
			continue
		}
		label := fmt.Sprintf("selection %v", f.ID)
		if f.Note != "" {
			label += " · " + termsafe.Line(f.Note)
		}
		out = append(out, structure.Selection{Key: f.Key, Off: sp.Offset, Len: sp.Length, Label: label})
	}
	return t.cs.ver, out
}

// showRegion opens Structure on the row of region key, or (a selection
// cart item not hashed yet) of the span sp, and makes it the selection: the
// region's one home. It reports whether there is such a row.
func (a *App) showRegion(key string, sp *evidence.Span) bool {
	t := a.sampleTab
	if t == nil || t.structView == nil {
		return false
	}
	ok := key != "" && t.structView.SelectRegion(key)
	if !ok && sp != nil && sp.BufferID == t.buf.ID {
		ok = t.structView.SelectSpan(sp.Offset, sp.Length)
	}
	if !ok {
		return false
	}
	if p := t.panels[PanelCenter]; p != nil {
		p.show(t.structView)
	}
	if key != "" && !evidence.IsSelectionKey(key) {
		a.sel = selection{key: key, match: -1}
	}
	return true
}
