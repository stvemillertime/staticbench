package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/assist"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/rulesets"
	"staticbench/internal/triage"
)

// The LLM agent from the command line.
// llm ask opens the sample as triage does, builds
// the same packet the TUI sends, and runs the bounded loop.

// errNoProvider is llm ask with the agent off.
var errNoProvider = errors.New(`no LLM provider is configured: the agent is off (set agent = "claude" under [llm] in config.toml, or pick a CLI in Settings); --dry-run prints what would be sent`)

// agentConfig is the agent CLI config.toml's [llm] and ui.toml's pick
// name; ok is false when the agent is off.
func agentConfig(paths config.Paths) (agentcli.Config, bool, error) {
	f, _, err := config.ReadFile(paths.Config)
	if err != nil {
		return agentcli.Config{}, false, err
	}
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		return agentcli.Config{}, false, err
	}
	cfg, ok := agentcli.FromSettings(f.LLM, ui)
	return cfg, ok, nil
}

// newProvider is the provider llm ask uses: the analyst's agent CLI.
// Tests set it to a fake.
var newProvider = func(cmd *cobra.Command, paths config.Paths, task string) (llm.Provider, error) {
	cfg, ok, err := agentConfig(paths)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoProvider
	}
	cfg.MaxCostUSD = turnCost(cmd, task, cfg.MaxCostUSD)
	cfg.Timeout = llm.TurnTimeout(task, cfg.Timeout)
	return agentcli.New(cfg)
}

// turnCost is the budget of a turn of task: --max-cost when it is given,
// else the configured one, times llm.PluginHelpBudget for plugin help.
func turnCost(cmd *cobra.Command, task string, configured float64) float64 {
	if f := cmd.Flags().Lookup("max-cost"); f != nil && f.Changed {
		v, _ := cmd.Flags().GetFloat64("max-cost")
		return v
	}
	return llm.TurnBudget(task, configured)
}

// dryProvider is the CLI a --dry-run prints the command line of; nothing
// is run. Codex and Antigravity are shown even while they are not
// offered, so their lines can be checked by hand.
func dryProvider(cmd *cobra.Command, paths config.Paths, task string) (*agentcli.CLI, error) {
	cfg, ok, err := agentConfig(paths)
	if err != nil || !ok {
		return nil, err
	}
	cfg.MaxCostUSD = turnCost(cmd, task, cfg.MaxCostUSD)
	cfg.Timeout = llm.TurnTimeout(task, cfg.Timeout)
	cfg.AllowUnverified = true
	return agentcli.New(cfg)
}

func newLLMCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "llm",
		Short: "Ask the LLM agent about a sample's bytes, strings, blobs, functions or rules (read-only; never executed)",
	}
	c.AddCommand(newLLMAskCmd(), newLLMAnswersCmd(), newLLMShowCmd())
	return c
}

type askOptions struct {
	headless headlessOptions
	span     string
	blob     string
	function string
	str      string
	rule     string
	question string
	asJSON   bool
	dryRun   bool
	steps    int
	cost     float64
	keep     bool
	fresh    bool
	thread   string
	chal     string
	accept   []string
	reject   []string
	help     string
	kind     string
}

func newLLMAskCmd() *cobra.Command {
	var o askOptions
	c := &cobra.Command{
		Use:   "ask <file> (--span OFF:LEN | --blob OFF:LEN | --function VA | --string KEY|TEXT | --rule FILE | --thread ID)",
		Short: "Ask the agent one question about one subject of a sample",
		Long: `Ask opens the file read-only as triage does (the same engines, result
cache and code model), builds the packet the TUI sends for the subject and
asks the agent: the Claude Code, Codex or Antigravity you have installed and logged in,
picked by agent under [llm] in config.toml (or in Settings). It is run once,
with the prompt on its standard input, every one of its tools off, in an
empty temporary folder and with nothing of your own setup loaded; the
answer is checked against the schema and asked for once more if it fails.
--max-cost is the turn's budget where the CLI can hold it (Claude Code).
Nothing is put in the cart, saved or applied.

The subject is one of:
  --span OFF:LEN     a byte range (offsets in hex with 0x, or decimal)
  --blob OFF:LEN     a byte range seen as an object (format, entropy profile)
  --function VA      the function holding the address
  --string KEY|TEXT  a string of the sample's evidence, by key or exact text
  --rule FILE        a YARA-X rule's text (the sample gives the context)

Sample content is sent only inside fenced data blocks. Text in it aimed at
a model is reported as llm-injection-text evidence.

An answered turn is kept in the replay cache (cache/llm): asking the same
thing again, in this sample or another holding the same subject, is
answered from it at once and costs nothing (--fresh asks again).

--keep keeps the thread under llm/answers and prints its id. --thread ID
continues a kept thread (its subject is found in the file; no subject flag
is needed) and keeps the new turn:
  --question TEXT          a follow-up question
  --challenge H --question REASON   challenge a hypothesis
  --accept H, --reject H   rule on hypotheses (repeatable); a rejected one
                           is not offered again. With no question they are
                           only recorded, and no file is needed.

--help-with rule|recipe|plugin asks for help writing one:
  rule    whole rules (the subject is what they are for; --rule FILE is
          rule help already). Each is compiled against the prelude and
          tested on the file; one that does not compile is sent back once.
  recipe  recipes over the subject's bytes, each run in memory and
          described; one that does not run is sent back once. None is
          applied.
  plugin  a plugin of --kind engine (a parser, the default), view or
          transform, given the scaffold and docs/PLUGINS.md. Its files are
          written only under plugins/_drafts/<name>/ and read back; nothing
          is built or started. "staticbench plugin install-draft <name>"
          installs it, off.

--dry-run prints the CLI's command line and the request that would be sent,
and runs nothing.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if o.thread != "" {
				return cobra.RangeArgs(0, 1)(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ""
			if len(args) > 0 {
				path = args[0]
			}
			return runLLMAsk(cmd, path, o)
		},
	}
	o.headless.flags(c)
	c.Flags().StringVar(&o.span, "span", "", "ask about the bytes OFF:LEN")
	c.Flags().StringVar(&o.blob, "blob", "", "ask about the blob OFF:LEN")
	c.Flags().StringVar(&o.function, "function", "", "ask about the function holding VA")
	c.Flags().StringVar(&o.str, "string", "", "ask about a string by its key (string:<sha1>) or its exact text")
	c.Flags().StringVar(&o.rule, "rule", "", "ask for help with the rule in FILE")
	c.Flags().StringVar(&o.question, "question", "", "the question (default: what is this?)")
	c.Flags().BoolVar(&o.asJSON, "json", false, "print the turn as JSON")
	c.Flags().BoolVar(&o.dryRun, "dry-run", false, "print the request and send nothing")
	c.Flags().IntVar(&o.steps, "max-steps", llm.DefaultBudget.MaxSteps, "tool calls for the turn (an agent CLI is given none)")
	c.Flags().Float64Var(&o.cost, "max-cost", llm.DefaultBudget.MaxCostUSD, "hard stop for the turn, in US dollars (0: none)")
	c.Flags().BoolVar(&o.keep, "keep", false, "keep the thread under llm/answers")
	c.Flags().BoolVar(&o.fresh, "fresh", false, "ask again even when the replay cache holds the answer")
	c.Flags().StringVar(&o.thread, "thread", "", "continue the kept thread ID")
	c.Flags().StringVar(&o.chal, "challenge", "", "challenge hypothesis H of the thread (--question is the reason)")
	c.Flags().StringArrayVar(&o.accept, "accept", nil, "accept hypothesis H of the thread")
	c.Flags().StringArrayVar(&o.reject, "reject", nil, "reject hypothesis H of the thread")
	c.Flags().StringVar(&o.help, "help-with", "", "ask for help writing a rule, recipe or plugin for the subject")
	c.Flags().StringVar(&o.kind, "kind", "", "the plugin --help-with plugin drafts: engine (a parser), view or transform")
	return c
}

// parseNum reads 0x… as hex and anything else as decimal.
func parseNum(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		return strconv.ParseUint(h, 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// parseSpan reads OFF:LEN.
func parseSpan(s string) (int64, int64, error) {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, fmt.Errorf("span %q: want OFF:LEN", s)
	}
	off, err := parseNum(a)
	if err != nil {
		return 0, 0, fmt.Errorf("span %q: offset: %w", s, err)
	}
	n, err := parseNum(b)
	if err != nil || n == 0 {
		return 0, 0, fmt.Errorf("span %q: length must be a positive number", s)
	}
	if off > 1<<62 || n > 1<<62 {
		return 0, 0, fmt.Errorf("span %q: too large", s)
	}
	return int64(off), int64(n), nil //nolint:gosec // bounded above
}

func subjectFlags(o askOptions) int {
	set := 0
	for _, v := range []string{o.span, o.blob, o.function, o.str, o.rule} {
		if v != "" {
			set++
		}
	}
	return set
}

func subjectOf(smp *llm.Sample, o askOptions) (llm.Subject, error) {
	if subjectFlags(o) != 1 {
		return llm.Subject{}, errors.New("give exactly one of --span, --blob, --function, --string and --rule")
	}
	switch {
	case o.span != "", o.blob != "":
		off, n, err := parseSpan(o.span + o.blob)
		if err != nil {
			return llm.Subject{}, err
		}
		if o.blob != "" {
			return smp.BlobSubject(off, n)
		}
		return smp.BytesSubject(off, n)
	case o.function != "":
		va, err := parseNum(o.function)
		if err != nil {
			return llm.Subject{}, fmt.Errorf("function %q: want a VA, 0x… or decimal", o.function)
		}
		return smp.FunctionSubject(va, false)
	case o.str != "":
		return smp.StringSubject(o.str)
	default:
		b, err := os.ReadFile(o.rule)
		if err != nil {
			return llm.Subject{}, err
		}
		return llm.RuleSubject(string(b), "", ""), nil
	}
}

func runLLMAsk(cmd *cobra.Command, path string, o askOptions) error {
	paths, err := config.Load()
	if err != nil {
		return err
	}
	if o.thread == "" && (o.chal != "" || len(o.accept)+len(o.reject) > 0) {
		return errors.New("--challenge, --accept and --reject continue a kept thread: give --thread ID")
	}
	task := ""
	if o.help != "" {
		var ok bool
		if task, ok = llm.HelpTasks[o.help]; !ok {
			return fmt.Errorf("--help-with %q: rule, recipe or plugin", o.help)
		}
		if o.thread != "" {
			return errors.New("--help-with starts a thread; a kept help thread is continued with --thread alone")
		}
	}
	if o.kind != "" && task != llm.PromptPluginHelp {
		return errors.New("--kind is for --help-with plugin")
	}
	if o.kind != "" && !slices.Contains(llm.PluginKinds, o.kind) {
		return fmt.Errorf("--kind %q: engine, view or transform", o.kind)
	}
	if o.thread != "" && o.dryRun {
		return errors.New("--dry-run asks a new thread's first turn; it does not take --thread")
	}
	kept := &llmstore.Kept{Dir: paths.Answers}
	now := time.Now()
	var th *llmstore.Thread
	if o.thread != "" {
		if th, err = kept.Get(o.thread); err != nil {
			return err
		}
		for _, id := range o.accept {
			if err := th.Accept(id, now); err != nil {
				return err
			}
		}
		for _, id := range o.reject {
			if err := th.Reject(id, now); err != nil {
				return err
			}
		}
		if o.chal == "" && strings.TrimSpace(o.question) == "" {
			if len(o.accept)+len(o.reject) == 0 {
				return errors.New("--thread needs a --question (a follow-up), --challenge H with --question (the reason), or --accept / --reject")
			}
			if err := kept.Keep(th); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "thread %s: recorded\n", th.ID)
			return nil
		}
		if path == "" {
			return fmt.Errorf("give the file to ask in (thread %s was asked in %s)", th.ID, cmpOr(th.Where.Path, th.Where.Sample))
		}
	}
	var prov llm.Provider
	var dry *agentcli.CLI
	turnTask := task
	if th != nil && th.Help != "" {
		turnTask = th.Help
	}
	o.cost = turnCost(cmd, turnTask, o.cost)
	if o.dryRun {
		if dry, err = dryProvider(cmd, paths, turnTask); err != nil {
			return err
		}
		if dry != nil {
			prov = dry
		}
	} else if prov, err = newProvider(cmd, paths, turnTask); err != nil {
		return err
	}
	prompts, perrs := llm.LoadPrompts(paths.Prompts)
	for _, e := range perrs {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning:", e)
	}
	h, err := openHeadless(cmd, o.headless, true)
	if err != nil {
		return err
	}
	defer h.Close()
	buf, err := buffer.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = buf.Close() }()
	res, err := h.runner.Run(cmd.Context(), buf, path, triage.Options{})
	if err != nil {
		return err
	}
	smp := llm.FromTriage(res)
	var sub llm.Subject
	if th != nil && subjectFlags(o) == 0 {
		if sub, err = llmstore.NewFinder(smp).Find(th); err != nil {
			return fmt.Errorf("thread %s: %w", th.ID, err)
		}
	} else if sub, err = subjectOf(smp, o); err != nil {
		return err
	}
	if th == nil {
		th = llmstore.NewThread(sub, smp, now)
		th.Help = task
		if task == llm.PromptPluginHelp {
			th.PluginKind = cmpOr(o.kind, "engine")
		}
	}
	q, err := th.Next(sub, o.question, o.chal)
	if err != nil {
		return err
	}
	ag := &llm.Agent{Provider: prov, Prompts: prompts, Budget: llm.Budget{MaxSteps: max(o.steps, 1), MaxCostUSD: o.cost}, Fresh: o.fresh}
	w := cmd.OutOrStdout()
	if o.dryRun {
		req, pk, err := ag.Prepare(smp, q)
		if err != nil {
			return err
		}
		var inv *agentcli.Invocation
		if dry != nil {
			if inv, err = dry.Command(req); err != nil {
				return err
			}
		}
		if o.asJSON {
			out := struct {
				Command *dryCommand `json:"command,omitempty"`
				*llm.Request
			}{Request: req}
			if inv != nil {
				out.Command = &dryCommand{Agent: dry.Name(), Line: inv.CommandLine(), Args: inv.Args, StdinBytes: len(inv.Stdin)}
			}
			return writeJSON(w, out)
		}
		if inv != nil {
			printCommand(w, dry, inv)
		}
		return printRequest(w, req, pk)
	}
	ag.Cache = &llmstore.Cache{Dir: paths.LLMCache}
	ag.Verify = cliVerifier(paths, path, buf.Data)
	turn, err := ag.Run(cmd.Context(), smp, q)
	if err != nil {
		return err
	}
	th.Add(q, turn, time.Now())
	keepNote := ""
	if o.keep || o.thread != "" {
		if err := kept.Keep(th); err != nil {
			keepNote = "not kept: " + err.Error()
		} else {
			keepNote = "kept as thread " + th.ID
		}
	}
	if o.asJSON {
		err = writeJSON(w, struct {
			*llm.Result
			Thread string `json:"thread,omitempty"`
			Turn   int    `json:"turn"`
			Kept   string `json:"kept,omitempty"`
		}{turn, th.ID, len(th.Turns), keepNote})
	} else {
		printTurn(w, turn)
		if keepNote != "" {
			fmt.Fprintf(w, "  %s (turn %d)\n", keepNote, len(th.Turns))
		}
	}
	if err == nil && turn.Status != llm.StatusAnswered {
		err = fmt.Errorf("no answer: %s", turn.Status)
	}
	return err
}

// cliVerifier checks what the agent drafts: rules against the home's
// prelude (the default one when prod is not there yet), tested on the
// file; plugin drafts under plugins/_drafts.
func cliVerifier(paths config.Paths, path string, data []byte) *assist.Verifier {
	v := &assist.Verifier{Targets: []assist.Target{{Name: filepath.Base(path), Data: data}}}
	if paths.Rulesets != "" {
		if b, err := os.ReadFile(filepath.Join(paths.Rulesets, rulesets.ProdName, rulesets.PreludeRel)); err == nil { //nolint:gosec // the home's prelude
			v.Prelude = string(b)
		}
	}
	if paths.Plugins != "" {
		v.Drafts = filepath.Join(paths.Plugins, assist.DraftsDir)
	}
	return v
}

// dryCommand is the agent CLI's run as --dry-run --json prints it.
type dryCommand struct {
	Agent      string   `json:"agent"`
	Line       string   `json:"line"`
	Args       []string `json:"args"`
	StdinBytes int      `json:"stdin_bytes"`
}

func printCommand(w io.Writer, c *agentcli.CLI, inv *agentcli.Invocation) {
	fmt.Fprintf(w, "agent %s, model %s; nothing is run (--dry-run)\n", c.Name(), c.Model())
	if !agentcli.Verified[c.Name()] {
		fmt.Fprintf(w, "(%s is not offered yet: %s)\n", c.Name(), agentcli.WhyUnverified(c.Name()))
	}
	fmt.Fprintf(w, "command: %s\n", inv.CommandLine())
	fmt.Fprintln(w, "in: a new empty folder under the temp directory, removed after the run; your environment, with PWD set to that folder")
	for _, name := range slices.Sorted(maps.Keys(inv.Work)) {
		fmt.Fprintf(w, "in that folder: %s (written by staticbench: the agent definition that gives the CLI no tools)\n", name)
	}
	fmt.Fprintf(w, "standard input: %d bytes (the conversation below", len(inv.Stdin))
	switch c.Name() {
	case agentcli.Codex:
		fmt.Fprint(w, ", after the system blocks")
	case agentcli.Antigravity:
		fmt.Fprint(w, ", after the system blocks, as one stream-json user event")
	}
	fmt.Fprintln(w, ")")
	fmt.Fprintln(w)
}

func printRequest(w io.Writer, req *llm.Request, pk *llm.Packet) error {
	fmt.Fprintf(w, "subject %s (%s), %d sample bytes in the packet, %d tools\n", pk.Subject.Key, pk.Subject.Kind, pk.Bytes, len(req.Tools))
	for i, b := range req.System {
		fmt.Fprintf(w, "\n--- system block %d (%d bytes) ---\n", i+1, len(b.Text))
		if i == 0 {
			if len(req.Tools) == 0 {
				fmt.Fprintln(w, "(the fixed core: the fence rules, no tools and the answer schema)")
			} else {
				fmt.Fprintln(w, "(the fixed core: the fence rules, the tool contract and the answer schema)")
			}
			continue
		}
		fmt.Fprintln(w, strings.TrimRight(b.Text, "\n"))
	}
	for _, m := range req.Messages {
		fmt.Fprintf(w, "\n--- %s ---\n%s", m.Role, m.Text())
	}
	return nil
}

func printTurn(w io.Writer, t *llm.Result) {
	fmt.Fprintf(w, "%s  %s  %s\n", t.Subject, t.Kind, t.Status)
	if t.Replay {
		fmt.Fprintf(w, "  replayed from the cache: no request, no cost (answered for sample %s)\n", short(t.Sample))
	}
	if t.Warning != "" {
		fmt.Fprintf(w, "  warning: %s\n", t.Warning)
	}
	if t.Error != "" {
		fmt.Fprintf(w, "  %s\n", t.Error)
	}
	if a := t.Answer; a != nil {
		fmt.Fprintf(w, "  %s: %s\n", a.Classification, a.Summary)
		for _, h := range a.Hypotheses {
			fmt.Fprintf(w, "  %s (%d%%) %s\n", h.ID, h.Confidence, h.Claim)
			for _, s := range h.Spans {
				fmt.Fprintf(w, "      span %s @%#x+%d\n", short(s.Buffer), s.Offset, s.Length)
			}
			if len(h.ToolEvidence) > 0 {
				fmt.Fprintf(w, "      from %s\n", strings.Join(h.ToolEvidence, ", "))
			}
		}
		for _, d := range a.DecodedArtifacts {
			fmt.Fprintf(w, "  decoded %s: %s\n", short(d.Buffer), d.Description)
		}
		for _, f := range a.RuleFragments {
			fmt.Fprintf(w, "  rule fragment: %s\n", f)
		}
		for _, r := range a.ProposedRecipes {
			fmt.Fprintf(w, "  recipe (unapplied): %s @%#x+%d | %s: %s\n", short(r.Buffer), r.Offset, r.Length, r.Steps, r.Why)
		}
		for _, s := range a.NextSteps {
			fmt.Fprintf(w, "  next: %s\n", s)
		}
		for _, r := range a.DraftedRules {
			fmt.Fprintf(w, "  drafted rule %s: %s\n", r.Name, r.Why)
			for _, l := range strings.Split(strings.TrimRight(r.Text, "\n"), "\n") {
				fmt.Fprintf(w, "    | %s\n", l)
			}
		}
		for _, p := range a.DraftedPlugins {
			fmt.Fprintf(w, "  drafted plugin %s (%s, %d files): %s\n", p.Name, p.Kind, len(p.Files), p.Why)
		}
	}
	for _, c := range t.Checks {
		mark := "ok"
		if !c.OK {
			mark = "not ok"
		}
		fmt.Fprintf(w, "  checked %s: %s\n", c.What, mark)
		for _, l := range c.Lines {
			fmt.Fprintf(w, "      %s\n", l)
		}
	}
	if t.Rechecked {
		fmt.Fprintln(w, "  (what it drafted was sent back once to be corrected)")
	}
	for _, d := range t.Derived {
		fmt.Fprintf(w, "  made (LLM) %s by %s: %s\n", d.Buffer.ID, d.Call, d.Recipe)
	}
	for _, e := range t.Raised {
		fmt.Fprintf(w, "  %s %s %s\n", e.Meta["tags"], e.Key, llm.Quote(oneLine(e.Value, 100)))
	}
	fmt.Fprintf(w, "  %s %s · %d in / %d out tokens · %d tool calls · $%.4f\n", t.Provider, t.Model, t.Usage.InputTokens, t.Usage.OutputTokens, len(t.Calls), t.CostUSD)
}
