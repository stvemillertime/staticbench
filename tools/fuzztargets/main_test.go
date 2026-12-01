package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEveryTargetListed: the list `make fuzz` runs has every fuzz
// target, by a second reading of the code: a plain scan of the module's
// test files for `func Fuzz…(`, outside third_party/ and hidden folders.
// A target the parser missed fails here.
func TestEveryTargetListed(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	ts, err := List(DefaultPatterns)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, x := range ts {
		rel, _ := filepath.Rel(root, x.Dir)
		listed[rel+" "+x.Name] = true
	}
	re := regexp.MustCompile(`^func (Fuzz[A-Z0-9_]\w*|Fuzz)\(`)
	var found []string
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") || path == "third_party" || path == "examples") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				found = append(found, filepath.Dir(path)+" "+m[1])
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range found {
		if !listed[k] {
			t.Errorf("%s is not in make fuzz's list", k)
		}
	}
	if len(found) != len(ts) {
		t.Errorf("the scan found %d targets, the list has %d", len(found), len(ts))
	}
	t.Logf("%d fuzz targets", len(ts))
}

func TestIsFuzzName(t *testing.T) {
	for n, want := range map[string]bool{"Fuzz": true, "FuzzParse": true, "Fuzz2": true, "Fuzzy": false, "fuzzX": false, "TestFuzz": false} {
		if isFuzzName(n) != want {
			t.Errorf("%s: %v", n, !want)
		}
	}
}
