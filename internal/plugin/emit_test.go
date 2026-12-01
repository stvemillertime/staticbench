package plugin

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// TestChecked: what an engine plugin emits is kept only if every key is
// a feature in its own namespace and every span lies in the buffer; kind
// and source are the host's to say; text for the screen has no control
// characters; and the refusal names the evidence and what is wrong.
func TestChecked(t *testing.T) {
	id := evidence.BufferID(sha256.Sum256([]byte("buffer")))
	other := strings.Repeat("ab", 32)
	check := func(name, js string) ([]evidence.Evidence, error) {
		t.Helper()
		var batch []Emitted
		if err := json.Unmarshal([]byte(js), &batch); err != nil {
			t.Fatalf("%s: %v", js, err)
		}
		return Checked(name, id, 100, batch)
	}
	evs, err := check("my-eng", `[
		{"key":"feature:plugin.my_eng.cfg.c2=10.0.0.1:443","spans":[{"offset":10,"length":12,"label":"c2\u001b[2J"},{"buffer":"`+id.String()+`","offset":99,"length":1}],
		 "meta":{"port":"443","note":"a\nb"},"children":[{"value":"decoded with key 0x41","spans":[{"offset":0,"length":100}]}]},
		{"key":"feature:plugin.my_eng.packed=1","kind":"feature","source":"plugin.my-eng","value":"yes\u0007"}]`)
	if err != nil || len(evs) != 2 {
		t.Fatalf("%v %v", evs, err)
	}
	c2 := evs[0]
	if c2.Key != "feature:plugin.my_eng.cfg.c2=10.0.0.1:443" || c2.Kind != evidence.KindFeature || c2.Source != "plugin.my-eng" || c2.Value != "10.0.0.1:443" {
		t.Errorf("%+v", c2)
	}
	if len(c2.Spans) != 2 || c2.Spans[0] != (evidence.Span{BufferID: id, Offset: 10, Length: 12, Label: "c2 [2J"}) || c2.Spans[1].BufferID != id {
		t.Errorf("spans %+v", c2.Spans)
	}
	if c2.Meta["port"] != "443" || c2.Meta["note"] != "a b" {
		t.Errorf("meta %+v", c2.Meta)
	}
	if ch := c2.Children; len(ch) != 1 || ch[0].Key != "" || ch[0].Value != "decoded with key 0x41" || ch[0].Spans[0].Length != 100 || ch[0].Source != "plugin.my-eng" {
		t.Errorf("children %+v", ch)
	}
	if evs[1].Value != "yes " {
		t.Errorf("value %q", evs[1].Value)
	}

	for _, tc := range []struct{ js, want string }{
		{`[{"value":"x"}]`, "evidence 0: it has no key (feature:plugin.my_eng.<path>=<value>)"},
		{`[{"key":"feature:plugin.my_eng.a=1"},{"key":"feature:pe.imphash=abc"}]`, "evidence 1 (feature:pe.imphash=abc): the key is outside this plugin's own: its keys are feature:plugin.my_eng.<path>=<value>"},
		{`[{"key":"feature:plugin.other.a=1"}]`, "the key is outside this plugin's own"},
		{`[{"key":"feature:plugin.my_eng=1"}]`, "the key is outside this plugin's own"},
		{`[{"key":"feature:plugin.my-eng.a=1"}]`, `bad feature path "plugin.my-eng.a"`},
		{`[{"key":"feature:plugin.my_eng.A=1"}]`, `bad feature path`},
		{`[{"key":"yara:prod/Mine"}]`, "a plugin's evidence is a feature, and this is a yara_rule key"},
		{`[{"key":"capa:encrypt data"}]`, "this is a capa_rule key"},
		{`[{"key":"feature:plugin.my_eng.a=%zz"}]`, "bad %-escape"},
		{`[{"key":"feature:plugin.my_eng.a=1","kind":"string"}]`, `kind is "string": a plugin's evidence is a feature (leave kind out)`},
		{`[{"key":"feature:plugin.my_eng.a=1","source":"pe"}]`, `source is "pe": it is plugin.my-eng (leave source out)`},
		{`[{"key":"feature:plugin.my_eng.a=1","spans":[{"offset":99,"length":2}]}]`, "span 0 (offset 99, length 2) is not inside the buffer, which is 100 bytes"},
		{`[{"key":"feature:plugin.my_eng.a=1","spans":[{"offset":-1,"length":2}]}]`, "is not inside the buffer"},
		{`[{"key":"feature:plugin.my_eng.a=1","spans":[{"offset":5,"length":0}]}]`, "a span has a length of 1 or more"},
		{`[{"key":"feature:plugin.my_eng.a=1","spans":[{"offset":9223372036854775807,"length":9223372036854775807}]}]`, "is not inside the buffer"},
		{`[{"key":"feature:plugin.my_eng.a=1","spans":[{"buffer":"` + other + `","offset":0,"length":1}]}]`, "span 0 is in buffer ababababababa…, which is not the one being analyzed"},
		{`[{"key":"feature:plugin.my_eng.a=1","children":[{"key":"feature:plugin.my_eng.b=1"}]}]`, "child 0 has a key"},
		{`[{"key":"feature:plugin.my_eng.a=1","children":[{"children":[{"value":"x"}]}]}]`, "child 0 has children of its own"},
		{`[{"key":"feature:plugin.my_eng.a=1","children":[{"spans":[{"offset":100,"length":1}]}]}]`, "child 0: span 0 (offset 100, length 1) is not inside the buffer"},
		{`[{"key":"feature:plugin.my_eng.a=1","meta":{"":"x"}}]`, `the meta name "" is not one`},
	} {
		evs, err := check("my-eng", tc.js)
		if err == nil || evs != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s:\n got %v\nwant %q", tc.js, err, tc.want)
		}
	}
	// The limits.
	many := make([]EmittedSpan, MaxEmitSpans+1)
	for i := range many {
		many[i] = EmittedSpan{Offset: 0, Length: 1}
	}
	if _, err := Checked("e", id, 100, []Emitted{{Key: "feature:plugin.e.a=1", Spans: many}}); err == nil || !strings.Contains(err.Error(), "more than 4096 spans") {
		t.Errorf("too many spans: %v", err)
	}
	if _, err := Checked("e", id, 100, []Emitted{{Key: "feature:plugin.e.a=1", Children: make([]Emitted, MaxEmitChildren+1)}}); err == nil || !strings.Contains(err.Error(), "children: 1024 at most") {
		t.Errorf("too many children: %v", err)
	}
	meta := map[string]string{}
	for i := range MaxEmitMeta + 1 {
		meta[strings.Repeat("k", i+1)] = "v"
	}
	if _, err := Checked("e", id, 100, []Emitted{{Key: "feature:plugin.e.a=1", Meta: meta}}); err == nil || !strings.Contains(err.Error(), "meta entries: 32 at most") {
		t.Errorf("too much meta: %v", err)
	}
	// The names: a - in a plugin's name is a _ in its keys.
	if KeySpace("my-eng-2") != "my_eng_2" || KeyPrefix("my-eng") != "feature:plugin.my_eng." || Source("my-eng") != "plugin.my-eng" {
		t.Error("the names")
	}
}

// FuzzChecked: whatever a plugin sends, what is kept is feature evidence
// under the plugin's prefix whose spans are valid in the buffer.
func FuzzChecked(f *testing.F) {
	f.Add(`[{"key":"feature:plugin.e.a=1","spans":[{"offset":1,"length":2}],"meta":{"a":"b"},"children":[{"value":"x"}]}]`, int64(10))
	f.Add(`[{"key":"feature:pe.a=1"}]`, int64(0))
	f.Add(`[{"key":"feature:plugin.e.a=%00","spans":[{"offset":-1,"length":1}]}]`, int64(5))
	f.Fuzz(func(t *testing.T, js string, size int64) {
		var batch []Emitted
		if json.Unmarshal([]byte(js), &batch) != nil {
			return
		}
		var id evidence.BufferID
		evs, err := Checked("e", id, size, batch)
		if err != nil {
			if evs != nil {
				t.Fatal("evidence with an error")
			}
			return
		}
		for _, e := range evs {
			if !strings.HasPrefix(e.Key, "feature:plugin.e.") || e.Kind != evidence.KindFeature || e.Source != "plugin.e" {
				t.Fatalf("kept %+v", e)
			}
			if _, err := evidence.ParseKey(e.Key); err != nil {
				t.Fatalf("kept a key that does not parse: %q", e.Key)
			}
			for _, s := range append(append([]evidence.Span(nil), e.Spans...), childSpans(e)...) {
				if !s.Valid(size) || s.BufferID != id {
					t.Fatalf("kept span %+v in a buffer of %d", s, size)
				}
			}
		}
	})
}

func childSpans(e evidence.Evidence) []evidence.Span {
	var out []evidence.Span
	for _, c := range e.Children {
		out = append(out, c.Spans...)
	}
	return out
}
