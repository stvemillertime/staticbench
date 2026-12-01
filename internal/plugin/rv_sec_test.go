package plugin

import (
	"strings"
	"testing"
	"time"
)

// TestRVSEC008ManifestDepth: BurntSushi/toml
// takes time that grows much faster than the text on nested inline
// tables, and a manifest at its 64 KiB cap took 35.6 s. Every decode now
// goes through internal/tomlsafe, which refuses nesting past 32 first. Every plugin
// folder's manifest is read at start (plugin.List, even when the plugin
// is off), and the agent writes the manifest of a draft. A manifest is
// read, or refused, in well under a second.
func TestRVSEC008ManifestDepth(t *testing.T) {
	d := (maxManifestSize - 40) / 4
	text := "name = \"x\"\nkind = \"engine\"\na = " + strings.Repeat("{b=", d) + "1" + strings.Repeat("}", d) + "\n"
	start := time.Now()
	_, _ = Parse("x", []byte(text))
	if took := time.Since(start); took > time.Second {
		t.Errorf("a %d-byte manifest took %v", len(text), took)
	}
}
