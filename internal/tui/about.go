package tui

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/sidepane"
)

// The Inspector's file section: the analyst asked what
// the panel was for when it could not say where a file is. It says what
// file is being looked at and where it is on disk: the corpus sample under
// the pivot list's cursor while the list has the keys, and the open file
// otherwise.

// rowAtCursor is a sample list that can say which corpus row its cursor
// is on.
type rowAtCursor interface {
	CursorRow() (index.PivotRow, bool)
}

func (a *App) aboutFile(t *sampleTab) inspect.About {
	// The pivot list has the keys: the pane's first part is about the
	// sample its cursor is on.
	if t == a.sampleTab && t.side != nil && t.pivotView != nil && a.focus == PanelInspector && t.side.Focus() == sidepane.List {
		if r, ok := t.pivotView.CursorRow(); ok {
			return aboutRow(r)
		}
	}
	if p := t.panels[PanelCenter]; p != nil {
		if rc, ok := p.view().(rowAtCursor); ok {
			if r, ok := rc.CursorRow(); ok {
				return aboutRow(r)
			}
		}
	}
	// With evidence selected the panel is about the evidence: the file
	// keeps its name and folder at the top and the rest is left out.
	return aboutOpen(t, t.selEntry() != nil)
}

// aboutRow describes a corpus sample: the file it was ingested from, and
// what the index knows of it.
func aboutRow(r index.PivotRow) inspect.About {
	ab := inspect.About{Title: "sample under the cursor", First: true, Focus: true}
	add := func(l, v string) { ab.Facts = append(ab.Facts, inspect.Fact{Label: l, Value: v}) }
	full := r.Source
	if r.Root != "" && r.Source != "" {
		full = filepath.Join(r.Root, filepath.FromSlash(r.Source))
	}
	if full != "" {
		add("name", filepath.Base(full))
		add("folder", filepath.Dir(full))
	}
	add("sha256", r.SHA256.String())
	add("size", humanSize(r.Size))
	if r.Format != "" {
		add("format", r.Format)
	}
	if r.Built > 0 {
		add("built", builtSeen(r.Built))
	} else {
		add("built", "—")
	}
	add("kind", r.Polarity())
	if len(r.Corpora) > 0 {
		add("corpus", strings.Join(r.Corpora, ", "))
	}
	return ab
}

// aboutOpen describes the open file; short keeps only where it is.
func aboutOpen(t *sampleTab, short bool) inspect.About {
	ab := inspect.About{Title: "this file", First: true}
	if t.buf == nil {
		return ab
	}
	add := func(l, v string) { ab.Facts = append(ab.Facts, inspect.Fact{Label: l, Value: v}) }
	if t.path != "" {
		p := t.path
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		add("name", filepath.Base(p))
		add("folder", filepath.Dir(p))
	}
	if short {
		return ab
	}
	add("size", humanSize(t.buf.Size)+" ("+views.Commas(int(t.buf.Size))+" bytes)")
	add("format", formatName(t.buf.Format))
	if ts := builtAt(t); !ts.IsZero() {
		add("built", evidence.StampTime(ts))
	}
	if !t.provisional {
		add("sha256", t.buf.ID.String())
	}
	if d := t.digests; d != nil {
		add("md5", d.MD5Hex())
		add("sha1", d.SHA1Hex())
	}
	return ab
}

// builtAt is when the open file says it was built: the PE header's
// TimeDateStamp as the native parser read it. Zero: it does not say, or
// the value is not a date a compiler wrote.
func builtAt(t *sampleTab) time.Time {
	if t.file == nil {
		return time.Time{}
	}
	for i := range t.file.Features {
		if t.file.Features[i].Path != "sb.pe.timestamp" {
			continue
		}
		n, err := strconv.ParseInt(t.file.Features[i].Value, 10, 64)
		if err != nil {
			break
		}
		if ts := time.Unix(n, 0); ts.Year() >= 1980 && ts.Year() < 2100 {
			return ts
		}
	}
	return time.Time{}
}
