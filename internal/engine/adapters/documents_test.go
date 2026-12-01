package adapters

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

// countingMO is a ModuleOutput that fails the test's expectation when a
// format YARA-X has no module for reaches it.
type countingMO struct{ calls int }

func (*countingMO) Name() string { return "counting" }
func (m *countingMO) Outputs(context.Context, yarax.Input) ([]yarax.Output, error) {
	m.calls++
	return nil, errors.New("no module reads this")
}

// TestFeaturesDocuments: every document fixture gives sb.* feature
// evidence through the features adapter, each with a span (jump-to) or
// a count with none, keyed "feature:sb.<module>.<path>=<value>" with the
// pseudo-module as its source; and YARA-X's module dump is not asked
// about a format it has no module for.
func TestFeaturesDocuments(t *testing.T) {
	want := map[string][]string{
		"ole-macros": {"feature:sb.ole.kind=word", "feature:sb.ole.has_macros=true", "feature:sb.ole.vba.modules.name=ThisDocument", "feature:sb.ole.summary.author=sbgen author"},
		"ole-msi":    {"feature:sb.ole.kind=msi", "feature:sb.ole.msi.tables=CustomAction"},
		"pdf":        {"feature:sb.pdf.keywords=OpenAction", "feature:sb.pdf.uris=" + gen.PDFURI, "feature:sb.pdf.info.producer=" + gen.PDFProducer},
		"rtf":        {"feature:sb.rtf.objects.class=Package", "feature:sb.rtf.template=" + gen.RTFTemplate},
		"zip":        {"feature:sb.zip.entries.name=a.txt"},
		"jar":        {"feature:sb.zip.kind=jar", "feature:sb.jar.manifest.main_class=" + gen.JARMainClass, "feature:sb.jar.signer.subject=sbgen jar signer"},
		"apk":        {"feature:sb.zip.kind=apk", "feature:sb.apk.package=" + gen.APKPackage, "feature:sb.apk.permissions=" + gen.APKPermission},
		"docx":       {"feature:sb.zip.ooxml.external_targets=" + gen.DOCXTemplate},
		"shellcode":  {"feature:sb.raw.getpc=call-pop", "feature:sb.raw.api_hashes=ror13-module:kernel32.dll!LoadLibraryA", "feature:sb.raw.embedded=pe x86"},
	}
	sources := map[string]string{"feature:sb.jar.manifest.main_class=" + gen.JARMainClass: "sb.jar", "feature:sb.apk.package=" + gen.APKPackage: "sb.apk",
		"feature:sb.zip.kind=jar": "sb.zip", "feature:sb.pdf.keywords=OpenAction": "sb.pdf", "feature:sb.raw.getpc=call-pop": "sb.raw"}
	for _, v := range gen.Documents() {
		if slices.Contains(yaraFormats, v.Format) {
			continue // an LNK: YARA-X's lnk module reads it too (TestFeaturesLNK)
		}
		t.Run(v.Name, func(t *testing.T) {
			buf := memBuf(v.Data)
			if buf.Format.Format != v.Format {
				t.Fatalf("sniffed %q, want %q", buf.Format.Format, v.Format)
			}
			mo := &countingMO{}
			f := NewFeatures(mo)
			if !f.Info().Cover.Covers(buf.Format) || !NewFeatures(nil).Info().Cover.Covers(buf.Format) {
				t.Fatalf("the features engine does not cover %q", v.Format)
			}
			res := runAll(t, f, buf, "")
			if mo.calls != 0 {
				t.Errorf("YARA-X's modules were asked about a %s", v.Format)
			}
			checkFeatures(t, buf, res.Evidence)
			got := byKey(res.Evidence)
			for _, k := range want[v.Name] {
				e, ok := got[k]
				if !ok {
					t.Errorf("%s missing", k)
					continue
				}
				if e.Kind != evidence.KindFeature || len(e.Spans) == 0 {
					t.Errorf("%s: kind %v, %d spans", k, e.Kind, len(e.Spans))
				}
				if src, ok := sources[k]; ok && e.Source != src {
					t.Errorf("%s: source %q, want %q", k, e.Source, src)
				}
			}
			if len(res.Gaps) != 0 {
				t.Errorf("gaps: %+v", res.Gaps)
			}
		})
	}
}

// TestFeaturesCutLength: a parser value cut at its cap keeps its whole
// length in the evidence's Meta.
func TestFeaturesCutLength(t *testing.T) {
	js := strings.Repeat("a", 700)
	data := []byte("%PDF-1.7\n1 0 obj\n<< /S /JavaScript /JS (" + js + ") >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
	res := runAll(t, NewFeatures(nil), memBuf(data), "")
	e, ok := byKey(res.Evidence)["feature:sb.pdf.js="+js[:512]+"…"]
	if !ok || e.Meta["length"] != "700" {
		t.Fatalf("the cut script: %v, meta %v", ok, e.Meta)
	}
}

// TestFeaturesLNK: a shortcut's mirrored facts are one key
// with YARA-X's, which gains the parser's spans; the facts YARA-X lacks
// keep their sb.lnk keys; with no YARA-X the mirrored ones keep the
// lnk.* key; and the overlay is a region.
func TestFeaturesLNK(t *testing.T) {
	data, _ := gen.LNKDropper()
	buf := memBuf(data)
	args := strings.Repeat("\x1c", 300) + gen.LNKArgsPayload
	key := func(path, value string) string {
		k, err := evidence.FeatureKey(path, value)
		if err != nil {
			t.Fatal(err)
		}
		return k.String()
	}
	check := func(t *testing.T, res []evidence.Evidence, source string) {
		t.Helper()
		got := byKey(res)
		e, ok := got[key("lnk.cmd_line_args", args)]
		if !ok || len(e.Spans) != 1 || e.Meta["sb"] != "sb.lnk.cmd_line_args" || e.Meta["yara-x"] != "" || e.Source != source {
			t.Errorf("lnk.cmd_line_args: %v %+v", ok, e)
		}
		for _, k := range []string{"feature:lnk.icon_location=.\\invoice.pdf", "feature:lnk.show_command=MIN_NO_ACTIVE",
			key("sb.lnk.environment_target", `%windir%\system32\cmd.exe`), "feature:sb.lnk.padding=300",
			"feature:sb.lnk.anomaly=decoy-icon", "feature:sb.lnk.overlay.format=pdf"} {
			if _, ok := got[k]; !ok {
				t.Errorf("%s missing", k)
			}
		}
		for k := range got {
			if strings.HasPrefix(k, "feature:sb.lnk.cmd_line_args") || strings.HasPrefix(k, "feature:sb.lnk.overlay.offset") {
				t.Errorf("%s: a mirrored or layout value under its own key", k)
			}
		}
		n := 0
		for _, e := range res {
			if e.Kind == evidence.KindRegion && strings.HasPrefix(e.Key, "region:overlay:") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d overlay regions", n)
		}
	}
	t.Run("native", func(t *testing.T) {
		res := runAll(t, NewFeatures(nil), buf, "")
		checkFeatures(t, buf, res.Evidence)
		check(t, res.Evidence, "sb.lnk")
	})
	t.Run("yara-x", func(t *testing.T) {
		res := runAll(t, NewFeatures(dump(t)), buf, "")
		checkFeatures(t, buf, res.Evidence)
		check(t, res.Evidence, "lnk")
		for _, e := range res.Evidence {
			if e.Meta["yara-x"] == "differs" {
				t.Errorf("%s: YARA-X differs", e.Key)
			}
		}
	})
}
