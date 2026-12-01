package adapters

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

var (
	protoComment  = regexp.MustCompile(`//[^\n]*`)
	protoDeprec   = regexp.MustCompile(`deprecation_notice\s*=\s*\{[^}]*\}`)
	protoMessage  = regexp.MustCompile(`message\s+(\w+)\s*\{`)
	protoField    = regexp.MustCompile(`(?:optional|required|repeated)?\s*([\w.<>, ]+?)\s+(\w+)\s*=\s*\d+\s*(\[[^\]]*\])?;`)
	protoRootDecl = regexp.MustCompile(`root_message:\s*"[\w]+\.(\w+)"`)
)

// TestTimestampPathsMatchProtos re-derives evidence.TimestampPaths from the
// vendored module protos: every field marked fmt = "t", plus lnk's *_time
// fields, with Mach-O's per-slice paths folded. A proto refresh that adds
// a timestamp fails here until the normalizer table follows.
func TestTimestampPathsMatchProtos(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "yarax", "modschema", "protos", "*.proto"))
	if err != nil || len(files) == 0 {
		t.Fatalf("protos: %v %v", files, err)
	}
	found := map[string]bool{}
	for _, f := range files {
		if filepath.Base(f) == "yara.proto" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := protoDeprec.ReplaceAllString(protoComment.ReplaceAllString(string(b), ""), "x")
		root := protoRootDecl.FindStringSubmatch(src)
		if root == nil {
			t.Fatalf("%s: no root_message", f)
		}
		msgs := map[string][][]string{}
		for _, m := range protoMessage.FindAllStringSubmatchIndex(src, -1) {
			i, depth := m[1], 1
			for depth > 0 && i < len(src) {
				switch src[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
				i++
			}
			msgs[src[m[2]:m[3]]] = protoField.FindAllStringSubmatch(src[m[1]:i-1], -1)
		}
		mod := strings.TrimSuffix(filepath.Base(f), ".proto")
		var walk func(msg, path string, seen map[string]bool)
		walk = func(msg, path string, seen map[string]bool) {
			for _, fd := range msgs[msg] {
				typ := fd[1][strings.LastIndexAny(fd[1], " .")+1:]
				p := path + "." + fd[2]
				if strings.Contains(fd[3], `fmt = "t"`) || mod == "lnk" && strings.HasSuffix(fd[2], "_time") {
					found[FoldPath(p)] = true
				}
				if _, ok := msgs[typ]; ok && !seen[typ] {
					s := map[string]bool{typ: true}
					for k := range seen {
						s[k] = true
					}
					walk(typ, p, s)
				}
			}
		}
		walk(root[1], mod, map[string]bool{root[1]: true})
	}
	var got []string
	for p := range found {
		got = append(got, p)
	}
	sort.Strings(got)
	want := slices.Clone(evidence.TimestampPaths)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("timestamp paths from protos:\n%s\nevidence.TimestampPaths:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
