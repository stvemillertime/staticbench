package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/finder"
)

// finderCtl is the commonality finder's controller (ADR 0002, the first
// feature moved toward its own state): it owns the goodware counts the
// finder's scans confirmed this generation and handles the finder's
// messages, through the shell. The finder's commands, its run and its
// goodware scan are still App methods (finderHost) until the finder's
// own branch moves them (ADR 0002, "As built").
type finderCtl struct {
	sh   shell
	host finderHost
	// good is what earlier goodware scans of index generation goodGen
	// found, by candidate.
	good    map[string]int
	goodGen int64
}

// finderHost is what the finder controller still asks of the App.
type finderHost interface {
	startFinderScan(t *sampleTab) tea.Cmd
	stopFinderScan(t *sampleTab)
	finderStatus(t *sampleTab) string
}

func (finderMsg) feature() featureID      { return featFinder }
func (finderScanMsg) feature() featureID  { return featFinder }
func (finderScanDone) feature() featureID { return featFinder }
func (finderBatch) feature() featureID    { return featFinder }

func (c *finderCtl) handle(msg tea.Msg) tea.Cmd {
	switch m := msg.(type) {
	case finderMsg:
		return c.applyFinder(m)
	case finderScanMsg:
		c.applyScan(m)
	case finderScanDone:
		c.applyScanDone(m)
	case finderBatch:
		for _, msg := range m.msgs {
			switch msg := msg.(type) {
			case finderScanMsg:
				c.applyScan(msg)
			case finderScanDone:
				c.applyScanDone(msg)
			}
		}
	}
	return nil
}

func (c *finderCtl) applyFinder(m finderMsg) tea.Cmd {
	t := c.sh.tabOf(m.tab)
	if t == nil {
		return nil
	}
	f := &t.fnd
	f.running, f.cancel = false, nil
	if m.key != f.runKey {
		return nil
	}
	if errors.Is(m.err, context.Canceled) {
		return nil // the selection moved on; the next Update runs it
	}
	c.host.stopFinderScan(t)
	f.done, f.doneKey, f.err, f.took, f.missing, f.self = true, m.key, m.err, m.took, m.missing, m.self
	f.res, f.meta, f.scanNote, f.note = m.res, m.meta, "", ""
	if errors.Is(m.err, finder.ErrTooFew) {
		f.err = nil
	}
	if m.res != nil {
		// What earlier scans of this generation found is known already.
		if c.goodGen != c.sh.indexGen() {
			c.good, c.goodGen = map[string]int{}, c.sh.indexGen()
		}
		if len(c.good) > 0 {
			m.res.Confirm(c.good)
		}
		var notes []string
		if m.missing > 0 {
			notes = append(notes, fmt.Sprintf("%s could not be read from the store", plural(m.missing, "sample")))
		}
		notes = append(notes, m.res.Notes...)
		f.note = strings.Join(notes, " · ")
	}
	f.rows = f.res.Rows()
	f.rowsRev++
	if t == c.sh.active() && c.sh.centerShows(f.view) {
		c.sh.setStatus(c.host.finderStatus(t))
	}
	return c.host.startFinderScan(t)
}

func (c *finderCtl) scanTab(id uint64) *sampleTab {
	for _, t := range c.sh.allTabs() {
		if s := t.fnd.scan; s != nil && s.id == id {
			return t
		}
	}
	return nil
}

func (c *finderCtl) applyScan(m finderScanMsg) {
	t := c.scanTab(m.ID)
	if t == nil {
		return
	}
	s := t.fnd.scan
	s.seen, s.total = m.Seen, m.Total
	if m.Total > 0 {
		t.fnd.scanNote = fmt.Sprintf("confirming %d in goodware %d%%", len(s.rules), 100*m.Seen/m.Total)
	}
}

func (c *finderCtl) applyScanDone(m finderScanDone) {
	t := c.scanTab(m.ID)
	if t == nil {
		return
	}
	f := &t.fnd
	f.scan.release()
	f.scan = nil
	switch {
	case errors.Is(m.Err, errNoGoodware):
		f.scanNote = "no goodware corpus to confirm against"
		return
	case m.Err != nil:
		f.scanNote = "goodware scan failed: " + m.Err.Error()
		return
	}
	if c.goodGen != c.sh.indexGen() {
		c.good, c.goodGen = map[string]int{}, c.sh.indexGen()
	}
	for id, n := range m.Good {
		c.good[id] = n
	}
	before := f.res.Dropped.Scanned
	f.res.Confirm(m.Good)
	f.rows = f.res.Rows()
	f.rowsRev++
	f.scanNote = fmt.Sprintf("goodware scan: %d dropped", f.res.Dropped.Scanned-before)
	if f.res.Dropped.Scanned == before {
		f.scanNote = "confirmed absent from goodware"
	}
	if t == c.sh.active() && c.sh.centerShows(f.view) {
		c.sh.setStatus(c.host.finderStatus(t))
	}
}
