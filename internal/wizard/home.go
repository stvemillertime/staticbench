package wizard

import (
	"maps"
	"os"
	"os/user"

	"staticbench/internal/rulesets/rulesrc"
)

// Setup is what the wizard reads from the staticbench home once per
// sample, off the UI goroutine.
type Setup struct {
	Prelude string   // prod/_global/prelude.yar, or the default
	Imports []string // the prelude's modules
	Schema  Schema
	// SchemaErr: schema.toml did not parse; the default schema is used.
	SchemaErr string
	Author    string
}

// DefaultSetup is the setup without a home: the default prelude and
// schema.
func DefaultSetup(author string) Setup {
	imps, _ := rulesrc.PreludeImports(rulesrc.DefaultPrelude)
	return Setup{Prelude: rulesrc.DefaultPrelude, Imports: imps, Schema: DefaultSchema(), Author: author}
}

// SchemaFile is a rule set's metadata schema.
const SchemaFile = "schema.toml"

// MaxSchema bounds schema.toml.
const MaxSchema = 1 << 20

// LoginName is the fallback author.
func LoginName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

// Clone copies a draft for a goroutine.
func (d *Draft) Clone() *Draft {
	c := *d
	c.Items = append(c.Items[:0:0], d.Items...)
	c.Tunes = maps.Clone(d.Tunes)
	c.Meta.Values = maps.Clone(d.Meta.Values)
	c.Meta.Fields = append(c.Meta.Fields[:0:0], d.Meta.Fields...)
	return &c
}
