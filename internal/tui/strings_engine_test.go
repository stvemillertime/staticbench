package tui

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/chaff"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// TestOpenSampleStringsEngine opens an x86_64 PE with the strings slot on
// the fake floss and a chaff build: static strings and FLOSS's stack
// string land in the store, strings get a chaff verdict as their
// prevalence, and none is sent to the index (M1 decision 3).
func TestOpenSampleStringsEngine(t *testing.T) {
	dir := t.TempDir()
	var sources []chaff.Source
	for _, name := range []string{"good0", "good1"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("\x00GetProcAddress\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, chaff.Source{Path: p, OS: []string{"win11"}})
	}
	res, err := chaff.Build(context.Background(), sources, filepath.Join(dir, "chaff"), chaff.BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := chaff.OpenBuild(res.Dir)
	if err != nil {
		t.Fatal(err)
	}

	flosstest.Canned(t, `{"analysis": {"enable_decoded_strings": true, "enable_stack_strings": true, "enable_static_strings": true, "enable_tight_strings": true}, "metadata": {"imagebase": 0, "language": "", "version": "3.2.0"}, "strings": {"decoded_strings": [], "language_strings": [], "stack_strings": [{"encoding": "ASCII", "function": 1, "program_counter": 2, "string": "tui-stack-string"}], "static_strings": [], "tight_strings": []}}`)
	fl := adapters.NewFLOSS(adapters.FLOSSOptions{Binary: flosstest.Binary(t)})
	eng := testEnginesWith(t, `rule SB_Fixture { condition: is_pe }`, fl)

	p := filepath.Join(dir, "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, Chaff: f})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	st := s.App.Evidence()
	gpa := evidence.StringValueKey(evidence.EncASCII, "GetProcAddress").String()
	stack := evidence.StringValueKey(evidence.EncASCII, "tui-stack-string").String()
	pump(t, s.App, ch, func() bool {
		es, ok := st.Status(adapters.FLOSSSlot("floss"))
		if !ok || !es.Done || !resolvedAll(st) {
			return false
		}
		for _, e := range st.StringEntries() {
			if e.Chaff == nil {
				return false
			}
		}
		return true
	})
	es, _ := st.Status(adapters.FLOSSSlot("floss"))
	if es.Impl != "floss" || es.Err != nil || len(es.Gaps) != 0 {
		t.Errorf("the install's status = %+v", es)
	}
	if es, _ = st.Status(adapters.SlotStrings); es.Impl != "strx" || es.Err != nil || len(es.Gaps) != 0 {
		t.Errorf("strings status = %+v", es)
	}
	e, ok := st.Key(gpa)
	if !ok || e.Chaff == nil || !e.Chaff.Chaff() || e.Chaff.Files != 2 {
		t.Fatalf("GetProcAddress = %+v", e)
	}
	if e.Prevalence != nil || e.Resolved {
		t.Error("a string got index prevalence")
	}
	if sk, ok := st.Key(stack); !ok || sk.Meta["type"] != adapters.StringStack || len(sk.Children) != 1 || sk.Children[0].Meta["va"] != "0x2" {
		t.Errorf("stack string = %+v", sk)
	}
	if len(st.Unresolved()) != 0 {
		t.Error("strings were queued for an index lookup")
	}
}
