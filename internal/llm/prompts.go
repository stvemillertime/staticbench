package llm

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The prompts: the base persona and one per task are
// files the analyst can tune. The built-ins are embedded; an edited copy is
// prompts/<name>.md in the home. The fixed core (Core) is not a file and
// cannot be edited.

//go:embed prompts/*.md
var builtinFS embed.FS

// Prompt names.
const (
	PromptPersona    = "persona"
	PromptBytes      = "bytes"
	PromptString     = "string"
	PromptBlob       = "blob"
	PromptFunction   = "function"
	PromptChallenge  = "challenge"
	PromptFollowUp   = "followup"
	PromptRuleHelp   = "rule-help"
	PromptRecipeHelp = "recipe-help"
	PromptPluginHelp = "plugin-help"
)

// PromptNames lists every prompt, in Settings order.
var PromptNames = []string{
	PromptPersona, PromptBytes, PromptString, PromptBlob, PromptFunction,
	PromptChallenge, PromptFollowUp, PromptRuleHelp, PromptRecipeHelp, PromptPluginHelp,
}

// MaxPromptSize bounds an edited prompt; a bigger file is not used.
const MaxPromptSize = 32 << 10

// Prompt is one prompt's text and where it came from.
type Prompt struct {
	Name    string
	Text    string
	Changed bool   // an edited copy in the home is used
	Path    string // the edited copy's path ("" for a built-in)
	// Version is a hash of the text: part of the replay cache key, so an
	// edit is never answered from an old entry.
	Version string
}

// Prompts is the set a request is built from.
type Prompts struct {
	byName map[string]Prompt
}

// Builtin is the embedded set, with no edits.
func Builtin() *Prompts {
	p, _ := LoadPrompts("")
	return p
}

// BuiltinText is a prompt's embedded text (Reset to built-in).
func BuiltinText(name string) (string, bool) {
	b, err := builtinFS.ReadFile("prompts/" + name + ".md")
	if err != nil {
		return "", false
	}
	return string(b), true
}

// LoadPrompts is the built-ins with the edited copies in dir over them
// ("" or a missing dir: none). A copy that cannot be read, is empty or is
// over MaxPromptSize is reported and its built-in used. Files in dir that
// name no prompt are ignored.
func LoadPrompts(dir string) (*Prompts, []error) {
	p := &Prompts{byName: map[string]Prompt{}}
	var errs []error
	for _, name := range PromptNames {
		text, ok := BuiltinText(name)
		if !ok {
			panic("llm: no built-in prompt " + name) // a build without its embed
		}
		pr := Prompt{Name: name, Text: text}
		if dir != "" {
			path := filepath.Join(dir, name+".md")
			switch b, err := readPrompt(path); {
			case errors.Is(err, fs.ErrNotExist):
			case err != nil:
				errs = append(errs, err)
			default:
				pr.Text, pr.Changed, pr.Path = b, true, path
			}
		}
		pr.Version = version(pr.Text)
		p.byName[name] = pr
	}
	return p, errs
}

func readPrompt(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("prompt %s: not a regular file", path)
	}
	if fi.Size() > MaxPromptSize {
		return "", fmt.Errorf("prompt %s: %d bytes, over %d; the built-in is used", path, fi.Size(), MaxPromptSize)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(b)) == "" {
		return "", fmt.Errorf("prompt %s: empty; the built-in is used", path)
	}
	return string(b), nil
}

// Get is a prompt by name.
func (p *Prompts) Get(name string) (Prompt, bool) {
	pr, ok := p.byName[name]
	return pr, ok
}

// List is every prompt in Settings order.
func (p *Prompts) List() []Prompt {
	out := make([]Prompt, 0, len(PromptNames))
	for _, n := range PromptNames {
		out = append(out, p.byName[n])
	}
	return out
}

// Versions is "name=version" for the names given, the core's first: what
// a replay cache key holds of the prompts.
func (p *Prompts) Versions(names ...string) []string {
	out := []string{"core=" + CoreVersion()}
	for _, n := range names {
		out = append(out, n+"="+p.byName[n].Version)
	}
	return out
}

func version(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}
