package recent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "home", "recent.toml")
	s := Open(p)
	if l, err := s.Load(); err != nil || len(l) != 0 {
		t.Fatalf("missing file: %v %v", l, err)
	}
	at := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	if _, err := s.Add(File{Path: "/s/a.dll", SHA256: "aa", Format: "PE32", Opened: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAll([]File{{Path: "/s/b.exe", Opened: at}, {Path: ""}, {Path: "/s/c.bin", Opened: at}}); err != nil {
		t.Fatal(err)
	}
	// Opening a.dll again moves it first without a second entry.
	l, err := s.Add(File{Path: "/s/a.dll", SHA256: "aa", Format: "PE32", Opened: at.Add(time.Hour)})
	if err != nil || len(l) != 3 || l[0].Path != "/s/a.dll" || l[1].Path != "/s/c.bin" || l[2].Path != "/s/b.exe" {
		t.Fatalf("order: %+v %v", l, err)
	}
	got, err := Open(p).Load()
	if err != nil || len(got) != 3 || got[0].SHA256 != "aa" || !got[0].Opened.Equal(at.Add(time.Hour)) {
		t.Fatalf("reloaded: %+v %v", got, err)
	}
	for i := range Max + 10 {
		if _, err := s.Add(File{Path: fmt.Sprintf("/s/%03d", i), Opened: at}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ = s.Load(); len(got) != Max || got[0].Path != fmt.Sprintf("/s/%03d", Max+9) {
		t.Fatalf("cap: %d entries, first %q", len(got), got[0].Path)
	}
	// A damaged file is an error on Load and is started over by Add.
	if err := os.WriteFile(p, []byte("not = [toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Error("damaged file loaded")
	}
	if l, err := s.Add(File{Path: "/s/x", Opened: at}); err != nil || len(l) != 1 {
		t.Fatalf("after damage: %+v %v", l, err)
	}
}
