package funcmap

import (
	"staticbench/internal/code"
	"staticbench/internal/code/gopclntab"
)

// gopclntab adds the functions of a Go binary's pclntab: names
// and entry/end ranges, found through .gopclntab / __gopclntab or, in a
// stripped binary or any PE, by its magic. Every format is tried; the
// cost for a non-Go file is one scan for ff ff ff runs.
func (b *builder) gopclntab() {
	exec := func(va uint64) bool {
		off, ok := b.sp.VAToOffset(va)
		return ok && b.exec(off)
	}
	fd, ok := gopclntab.Find(b.data, b.f, exec)
	if fd.Capped {
		b.capped("pclntab candidates")
	}
	if !ok {
		if fd.Rejected > 0 {
			b.anomaly("pclntab-foreign", -1, "%d pclntab(s) whose functions are not this file's code (an embedded Go binary?)", fd.Rejected)
		}
		return
	}
	t := fd.Table
	b.m.Go = &code.GoInfo{Version: t.Version.String(), Offset: fd.Offset, VA: fd.VA, Found: fd.How, Funcs: len(t.Funcs)}
	if t.Version >= gopclntab.Ver118 {
		b.m.Go.TextStart = t.TextStart
	}
	if t.Capped {
		b.capped("pclntab")
	}
	for _, a := range t.Anomalies {
		off := int64(-1)
		if a.Off >= 0 {
			off = fd.Offset + a.Off
		}
		b.anomaly(a.Code, off, "%s", a.Detail)
	}
	for _, fn := range t.Funcs {
		if b.tk.Stop() { // the deadline
			break
		}
		b.addFunc(fn.Entry, fn.End, fn.Name, code.SrcPclntab, -1)
	}
}
