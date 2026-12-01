package theme

import "testing"

// TestOldThemeStillLoads: a theme file from when samples had families sets
// counts.fam, the colour of a count that is no longer drawn. It loads,
// the key is dropped, and another unknown key is still an error.
func TestOldThemeStillLoads(t *testing.T) {
	th, err := Parse("mine", []byte("[counts]\nmal = \"#ff0000\"\nfam = \"#00ff00\"\ngood = \"#0000ff\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if th.Counts.Mal != "#ff0000" || th.Counts.Good != "#0000ff" {
		t.Errorf("counts: %+v", th.Counts)
	}
	if _, err := Parse("mine", []byte("[counts]\nfoe = \"#00ff00\"\n")); err == nil {
		t.Error("an unknown key was accepted")
	}
}
