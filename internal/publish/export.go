package publish

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"staticbench/internal/analyze"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
)

// Export (`staticbench rule export
// --with-tests` bundles rules with their test files and reference
// hashes, but not the binaries; "Global prelude": the exporter inlines
// the imports and helpers a rule uses).

// ExportRequest selects what to export.
type ExportRequest struct {
	Rules []string // nil: every public rule of the set
	// Standalone writes one self-contained rules.yar: the imports the
	// rules use, the prelude helpers and set rules they depend on, then
	// the rules; it compiles with no prelude. Otherwise the rules keep
	// their files (with the private rules they use) beside
	// _global/prelude.yar, which they compile against.
	Standalone bool
	// WithTests adds each rule's <rule>.test.toml and manifest.json
	// listing the reference hashes. Binaries are never exported.
	WithTests bool
}

// ExportFile is one file of an export.
type ExportFile struct {
	Path string // slash-separated, relative to the export root
	Data []byte
}

// Manifest is manifest.json of an export with tests.
type Manifest struct {
	Set        string         `json:"set"`
	Exported   time.Time      `json:"exported"`
	YaraX      string         `json:"yara_x"`
	Standalone bool           `json:"standalone"`
	Rules      []ManifestRule `json:"rules"`
	Note       string         `json:"note"`
}

// ManifestRule is one exported rule.
type ManifestRule struct {
	Name       string          `json:"name"`
	File       string          `json:"file"`
	TTP        []string        `json:"ttp,omitempty"`
	Test       string          `json:"test,omitempty"`
	Goals      []string        `json:"goals,omitempty"`
	References []ManifestRef   `json:"references,omitempty"`
	Status     *ManifestStatus `json:"status,omitempty"`
}

// ManifestRef is one reference binary, by hash only.
type ManifestRef struct {
	SHA256 string `json:"sha256"`
	Expect string `json:"expect"` // "match" or "no_match"
	Note   string `json:"note,omitempty"`
}

// ManifestStatus is the rule's last test in this home.
type ManifestStatus struct {
	Verdict string    `json:"verdict"`
	At      time.Time `json:"at"`
	Stale   string    `json:"stale,omitempty"`
}

// Export builds the files of an export, in order.
func (h *Home) Export(req ExportRequest) ([]ExportFile, error) {
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, err
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if err != nil {
		return nil, err
	}
	all, err := src.ReadRules()
	if err != nil {
		return nil, err
	}
	names := req.Rules
	if names == nil {
		for _, r := range all {
			if !r.Private && !r.Global {
				names = append(names, r.Name)
			}
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("rule set %s has no rule to export", rulesets.ProdName)
	}
	b, err := src.Closure(names)
	if err != nil {
		return nil, err
	}
	now := h.now()
	var out []ExportFile
	ruleFile := map[string]string{} // rule → its file in the export
	if req.Standalone {
		hdr := fmt.Sprintf("staticbench export of %s: %d rule(s), standalone (no prelude needed).\nYARA-X %s, %s.",
			rulesets.ProdName, len(names), analyze.YaraVersion(), now.UTC().Format(time.DateOnly))
		out = append(out, ExportFile{Path: "rules.yar", Data: []byte(b.Standalone(hdr))})
		for _, n := range names {
			ruleFile[n] = "rules.yar"
		}
	} else {
		out = append(out, ExportFile{Path: rulesets.PreludeRel, Data: []byte(src.Prelude.Raw)})
		byFile := map[string][]string{}
		var order []string
		for _, r := range b.Rules {
			if r.Prelude {
				continue
			}
			if _, ok := byFile[r.File]; !ok {
				order = append(order, r.File)
			}
			byFile[r.File] = append(byFile[r.File], r.Text)
			ruleFile[r.Name] = r.File
		}
		for _, f := range order {
			body := "// staticbench export: compiles against _global/prelude.yar (no imports).\n\n" + strings.Join(byFile[f], "\n\n") + "\n"
			out = append(out, ExportFile{Path: f, Data: []byte(body)})
		}
	}
	if !req.WithTests {
		return out, nil
	}
	man := Manifest{Set: rulesets.ProdName, Exported: now.UTC(), YaraX: analyze.YaraVersion(), Standalone: req.Standalone,
		Note: "reference binaries are listed by sha256 only; they are never exported"}
	metas := map[string]rulesets.RuleMeta{}
	for _, f := range src.Files {
		ms, err := rulesets.ReadMeta(f.Raw)
		if err != nil {
			continue
		}
		for _, m := range ms {
			metas[m.Name] = m
		}
	}
	status := h.LoadStatus()
	hashes := map[string]string{}
	for _, r := range all {
		hashes[r.Name] = fmtHash(r.SourceHash)
	}
	for _, n := range names {
		i := slices.IndexFunc(all, func(r rulesets.Rule) bool { return r.Name == n })
		if i < 0 {
			return nil, fmt.Errorf("%w: %s/%s", rulesets.ErrNoRule, rulesets.ProdName, n)
		}
		mr := ManifestRule{Name: n, File: ruleFile[n], TTP: metas[n].All("ttp")}
		tp := ruletest.TestPath(filepath.Join(set.Dir, filepath.FromSlash(all[i].File)), n)
		raw, err := os.ReadFile(tp) //nolint:gosec // beside the rule
		switch {
		case err == nil:
			spec, err := ruletest.Parse(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", filepath.Base(tp), err)
			}
			mr.Test = path.Join("tests", n+ruletest.TestSuffix)
			out = append(out, ExportFile{Path: mr.Test, Data: raw})
			mr.Goals = spec.Goals
			for _, r := range spec.Match {
				mr.References = append(mr.References, ManifestRef{SHA256: r.SHA256, Expect: "match", Note: r.Note})
			}
			for _, r := range spec.NoMatch {
				mr.References = append(mr.References, ManifestRef{SHA256: r.SHA256, Expect: "no_match", Note: r.Note})
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
		if st, ok := status[n]; ok {
			state, why := stateOf(st, true, mr.Test != "", hashes[n], src.Prelude.Raw)
			ms := &ManifestStatus{Verdict: string(st.Verdict), At: st.At}
			if state == StateStale {
				ms.Stale = why
			}
			mr.Status = ms
		}
		man.Rules = append(man.Rules, mr)
	}
	mb, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, ExportFile{Path: "manifest.json", Data: append(mb, '\n')})
	return out, nil
}

// WriteDir writes an export under dir, which must not exist or be empty.
func WriteDir(dir string, files []ExportFile) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // an export the analyst shares
			return err
		}
		if err := os.WriteFile(p, f.Data, 0o644); err != nil { //nolint:gosec // an export the analyst shares
			return err
		}
	}
	return nil
}

// WriteTarGz writes an export as a gzipped tarball under one top folder.
func WriteTarGz(w io.Writer, top string, files []ExportFile, mtime time.Time) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		hdr := &tar.Header{Name: path.Join(top, f.Path), Mode: 0o644, Size: int64(len(f.Data)), ModTime: mtime, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return err
		}
	}
	return errors.Join(tw.Close(), gz.Close())
}
