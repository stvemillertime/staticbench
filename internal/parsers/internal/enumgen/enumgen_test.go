package enumgen

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated enum tables")

const (
	protoDir   = "../../../engine/yarax/modschema/protos"
	parsersDir = "../.."
)

// TestGenerated fails when a checked-in table no longer matches its proto.
func TestGenerated(t *testing.T) {
	for _, tg := range Targets {
		src, err := os.ReadFile(filepath.Join(protoDir, tg.Proto))
		if err != nil {
			t.Fatal(err)
		}
		want, err := Generate(tg, src)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(parsersDir, tg.Out)
		if *update {
			if err := os.WriteFile(path, want, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run with -update)", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale; run go test ./internal/parsers/internal/enumgen -update", tg.Out)
		}
	}
}

func TestParseAliasAndHex(t *testing.T) {
	src := []byte(`enum M {
  option allow_alias = true;
  A = 0x10;
  B = 0x10;
  C = 3 [deprecated = true];
}
enum Other { X = 1; }`)
	got, err := Parse(src, []string{"M"})
	if err != nil {
		t.Fatal(err)
	}
	if got["M"][16] != "A" || got["M"][3] != "C" || len(got["M"]) != 2 {
		t.Errorf("got %v", got)
	}
	if _, err := Parse(src, []string{"Missing"}); err == nil {
		t.Error("missing enum not reported")
	}
}
