package rulesrc

import "fmt"

// Diag is a YARA-X compiler error or warning.
type Diag struct {
	Code  string `json:"code"`
	Title string `json:"title"`
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	// Column is 1-based; 0 when unknown (older cache sidecars).
	Column int    `json:"column,omitempty"`
	Text   string `json:"text"` // the full report, as yr prints it
}

func (d Diag) String() string {
	if d.File == "" {
		return d.Title
	}
	return fmt.Sprintf("%s:%d: %s", d.File, d.Line, d.Title)
}

// DraftCheck is one compile of a draft against the prelude.
type DraftCheck struct {
	Errors   []Diag
	Warnings []Diag
}

// OK is true when YARA-X accepted the source.
func (c DraftCheck) OK() bool { return len(c.Errors) == 0 }

// Err is why a save refuses the source: nil when it was accepted, else
// its first error, a module rejection said as one.
func (c DraftCheck) Err() error {
	if c.OK() {
		return nil
	}
	if d := c.Errors[0]; IsModuleDiag(d) {
		return fmt.Errorf("rejected: %s", d)
	}
	return fmt.Errorf("does not compile: %s", c.Errors[0])
}
