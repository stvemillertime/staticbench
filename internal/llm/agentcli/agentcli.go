// Package agentcli is the agent's model: the analyst's own coding-agent
// CLI, Claude Code (`claude`), Codex (`codex`) or Antigravity (`agy`), run
// once per turn as a
// supervised child behind llm.Provider. It is an upstream tool behind an
// adapter, like capa and FLOSS, not a plugin.
//
// Every run is one shot with every tool of the CLI off, in a new empty
// folder under the temp directory that is removed afterwards, with
// nothing of the analyst's setup loaded. (Antigravity's folder holds one
// file staticbench writes: the agent definition that gives it no tools.) The prompt goes on standard
// input; no sample path is ever in the arguments, the environment or the
// folder (the sample reaches the model only inside the fenced prompt).
// The run has a timeout, after which its process group is killed, and its
// standard output is capped. Whatever goes wrong ends the turn with one
// sentence.
package agentcli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/llm"
)

// The CLIs.
const (
	Claude      = "claude"
	Codex       = "codex"
	Antigravity = "antigravity"
)

// Kinds are the CLIs staticbench knows how to run, in the order Settings
// lists them.
var Kinds = []string{Claude, Codex, Antigravity}

// DefaultPath is the program looked up on PATH when config.toml names no
// path for kind: the kind, but Antigravity's CLI is `agy` (`antigravity`
// is only a shell alias where it is installed, which a lookup cannot
// see).
func DefaultPath(kind string) string {
	if kind == Antigravity {
		return "agy"
	}
	return kind
}

// Defaults (config.toml's [llm] when a key is unset).
const (
	DefaultTimeout   = 300 * time.Second
	DefaultMaxCost   = 0.50
	DefaultOutputCap = 8 << 20
	// claudeMaxTurns lets Claude Code end the one answer it is asked for.
	// Its structured output is a tool call and the call's result, so an
	// answer takes two turns (num_turns 2 on every live run), and the third
	// is room for one answer its schema check refuses (plugin help
	// stopped at 2 with no answer). It has no tools, so a turn can do
	// nothing else; --max-budget-usd still holds the turn.
	claudeMaxTurns = 3
)

// Verified says, for each CLI, whether every row of its table was
// checked against an installed copy on this build. A CLI that is not
// verified is not offered (New refuses it) until it is: a safety row
// that has not been seen to hold is treated as one that does not.
// Codex was not installed when this was built; its flags are
// from its upstream documentation. Antigravity was checked against agy
// 1.5.15 (antigravity.go says what was seen) and one row does not hold:
// one of its tools cannot be switched off.
var Verified = map[string]bool{Claude: true, Codex: false, Antigravity: false}

// unverifiedWhy is why a CLI Verified does not mark is not offered.
var unverifiedWhy = map[string]string{
	Codex:       "its flags have not been checked against an installed codex, so staticbench cannot yet show that its tools are off",
	Antigravity: "agy 1.5.15 has no way to switch off its manage_task tool (every other tool is off), and staticbench runs no agent with a tool on",
}

// WhyUnverified is why kind is not offered, in one clause.
func WhyUnverified(kind string) string { return unverifiedWhy[kind] }

// ErrUnverified is a CLI that is not offered yet.
var ErrUnverified = errors.New("not offered yet")

// Config is one CLI's run settings.
type Config struct {
	Kind       string        // Claude, Codex or Antigravity
	Path       string        // a name on PATH or a path ("": the kind)
	Model      string        // "": the CLI's own default
	Timeout    time.Duration // 0: DefaultTimeout
	MaxCostUSD float64       // per turn; only Claude Code holds it (0: none)

	// For tests: Env is the environment (nil: the process's own),
	// TempDir the parent of each run's folder ("": the temp directory),
	// OutputCap the standard output cap (0: DefaultOutputCap), and
	// AllowUnverified runs a CLI Verified does not mark.
	Env             []string
	TempDir         string
	OutputCap       int64
	AllowUnverified bool
	// TraceDir, when set, gets each run's standard output as it came
	// (<kind>-<time>.jsonl): the M4 gate's live run keeps it under
	// GATE_OUT, so a run that fails can be read whole.
	TraceDir string
}

// FromConfig is the CLI config.toml's [llm] picks, with ui.toml's pick
// (ui: "" keeps config.toml's, "off" switches the agent off) over it.
// ok is false when the agent is off.
func FromConfig(c config.LLMConfig, ui string) (Config, bool) {
	kind := Pick(c, ui)
	if kind == "" {
		return Config{}, false
	}
	cfg := Config{Kind: kind, Path: c.PathOf(kind), Model: c.Model, Timeout: DefaultTimeout, MaxCostUSD: DefaultMaxCost}
	if c.TimeoutS != nil {
		cfg.Timeout = time.Duration(*c.TimeoutS) * time.Second
	}
	if c.MaxCostUSD != nil {
		cfg.MaxCostUSD = *c.MaxCostUSD
	}
	return cfg, true
}

// FromSettings is FromConfig with the rest of ui.toml's values over
// config.toml's: the model, the timeout and the budget
// Settings set. A timeout under one second or a negative budget in
// ui.toml is not used.
func FromSettings(c config.LLMConfig, u config.UI) (Config, bool) {
	cfg, ok := FromConfig(c, u.Agent)
	if !ok {
		return cfg, false
	}
	if u.LLMModel != nil {
		cfg.Model = strings.TrimSpace(*u.LLMModel)
	}
	if u.LLMTimeoutS != nil && *u.LLMTimeoutS > 0 {
		cfg.Timeout = time.Duration(*u.LLMTimeoutS) * time.Second
	}
	if u.LLMMaxCostUSD != nil && *u.LLMMaxCostUSD >= 0 {
		cfg.MaxCostUSD = *u.LLMMaxCostUSD
	}
	return cfg, true
}

// Pick is the CLI in use: ui.toml's pick, else config.toml's agent; ""
// when the agent is off.
func Pick(c config.LLMConfig, ui string) string {
	switch k := strings.TrimSpace(ui); {
	case k == "off":
		return ""
	case k != "":
		return k
	}
	return c.Agent
}

func known(kind string) bool { return kind == Claude || kind == Codex || kind == Antigravity }

// CLI is an llm.Provider that runs one agent CLI.
type CLI struct {
	cfg Config
}

// New makes the provider. It does not run the CLI.
func New(cfg Config) (*CLI, error) {
	if !known(cfg.Kind) {
		return nil, fmt.Errorf("llm.agent %q: staticbench runs %q, %q or %q", cfg.Kind, Claude, Codex, Antigravity)
	}
	if !Verified[cfg.Kind] && !cfg.AllowUnverified {
		return nil, fmt.Errorf("%s is %w: %s", cfg.Kind, ErrUnverified, unverifiedWhy[cfg.Kind])
	}
	if cfg.Path == "" {
		cfg.Path = DefaultPath(cfg.Kind)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.OutputCap <= 0 {
		cfg.OutputCap = DefaultOutputCap
	}
	return &CLI{cfg: cfg}, nil
}

// Name implements llm.Provider: the CLI.
func (c *CLI) Name() string { return c.cfg.Kind }

// Model implements llm.Provider: the model asked for, or "default" (the
// CLI's own).
func (c *CLI) Model() string {
	if c.cfg.Model == "" {
		return "default"
	}
	return c.cfg.Model
}

// ToolFree implements llm.ToolFree: a CLI is given no tools.
func (c *CLI) ToolFree() bool { return true }

// Invocation is how one request is run: the program, its arguments (with
// "{schema}" standing for the schema file's path), the files written
// beside the empty working folder (never in it), the files staticbench
// itself puts in the working folder (Antigravity's agent definition; never
// anything of the sample's) and what goes on standard input.
type Invocation struct {
	Path  string
	Args  []string
	Files map[string][]byte // name -> content, in the run folder's parent
	Work  map[string][]byte // relative path -> content, in the working folder
	Stdin string
	// Long names the arguments too long to print, by index, with what
	// they are (for --dry-run).
	Long map[int]string
}

// Command is the invocation for req, as Complete runs it.
func (c *CLI) Command(req *llm.Request) (*Invocation, error) {
	if len(req.Tools) > 0 {
		return nil, errors.New("an agent CLI is given no tools, and this request offers some")
	}
	stdin, err := transcript(req.Messages)
	if err != nil {
		return nil, err
	}
	sys := systemText(req.System)
	switch c.cfg.Kind {
	case Claude:
		return claudeCommand(c.cfg, sys, stdin, req.Output), nil
	case Codex:
		return codexCommand(c.cfg, sys, stdin, req.Output), nil
	case Antigravity:
		return antigravityCommand(c.cfg, sys, stdin, req.Output)
	default:
		return nil, fmt.Errorf("llm.agent %q: no such agent CLI", c.cfg.Kind)
	}
}

// Complete implements llm.Provider: one run of the CLI.
func (c *CLI) Complete(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	inv, err := c.Command(req)
	if err != nil {
		return nil, err
	}
	var rd reader
	switch c.cfg.Kind {
	case Claude:
		rd = &claudeReader{delta: req.Delta}
	case Codex:
		rd = &codexReader{delta: req.Delta}
	case Antigravity:
		rd = &antigravityReader{delta: req.Delta, fenced: len(req.Output) > 0}
	default:
		return nil, fmt.Errorf("llm.agent %q: no such agent CLI", c.cfg.Kind)
	}
	return run(ctx, c.cfg, inv, rd)
}

// systemText is the system blocks, joined.
func systemText(bs []llm.Block) string {
	parts := make([]string, 0, len(bs))
	for _, b := range bs {
		parts = append(parts, strings.TrimRight(b.Text, "\n"))
	}
	return strings.Join(parts, "\n\n")
}

// transcript is the conversation as one prompt. Each run starts fresh (no
// session is resumed), so a retry sends the earlier turns as the host
// keeps them.
func transcript(ms []llm.Message) (string, error) {
	if len(ms) == 0 {
		return "", errors.New("the request has no messages")
	}
	for _, m := range ms {
		for _, p := range m.Content {
			if p.Type != llm.PartText {
				return "", fmt.Errorf("an agent CLI is given no tools, and the conversation holds a %s", p.Type)
			}
		}
	}
	if len(ms) == 1 && ms[0].Role == llm.RoleUser {
		return ms[0].Text(), nil
	}
	var b strings.Builder
	b.WriteString("This conversation is resent in full each time; you remember nothing of it. It is, in order:\n")
	for _, m := range ms {
		if m.Role == llm.RoleAssistant {
			b.WriteString("\n----- your earlier reply -----\n")
		} else {
			b.WriteString("\n----- from the host -----\n")
		}
		b.WriteString(strings.TrimRight(m.Text(), "\n"))
		b.WriteString("\n")
	}
	b.WriteString("\n----- end of the conversation -----\nReply to the host's last message.\n")
	return b.String(), nil
}
