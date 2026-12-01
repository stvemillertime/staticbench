package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/triage"
)

// Kept answers from the command line:
// llm answers lists them, or the ones kept in a file (an
// answer is kept in the sample it was asked in);
// llm show prints one thread.

// short is the head of a hash for a line of text.
func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

func newLLMAnswersCmd() *cobra.Command {
	var o headlessOptions
	var asJSON bool
	c := &cobra.Command{
		Use:   "answers [file]",
		Short: "List the kept answers, or those kept in a file",
		Long: `Answers lists the threads kept with llm ask --keep (llm/answers in the
home), newest first: the id, the sample it was kept in, the subject, its
turns and the latest answer's summary. With a file, only the threads kept in
that file (by its sha256), each with where its subject is there: a string, a
function or bytes. The file is opened read-only as triage opens it.`,
		Args: cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			kept := &llmstore.Kept{Dir: paths.Answers}
			all, errs := kept.All()
			for _, e := range errs {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", e)
			}
			found := map[string]string{}
			if len(args) == 1 {
				if all, found, err = answersIn(cmd, o, args[0], all); err != nil {
					return err
				}
			}
			w := cmd.OutOrStdout()
			if asJSON {
				type row struct {
					*llmstore.Thread
					Found string `json:"found,omitempty"`
				}
				rows := make([]row, 0, len(all))
				for _, t := range all {
					rows = append(rows, row{t, found[t.ID]})
				}
				return writeJSON(w, rows)
			}
			if len(all) == 0 {
				if len(args) == 1 {
					fmt.Fprintln(w, "no answer is kept in this file")
				} else {
					fmt.Fprintln(w, "no kept answers (llm ask --keep keeps one)")
				}
				return nil
			}
			for _, t := range all {
				printThreadLine(w, t, found[t.ID])
			}
			return nil
		},
	}
	o.flags(c)
	c.Flags().BoolVar(&asJSON, "json", false, "print the threads as JSON")
	return c
}

// answersIn keeps the threads kept in the file, with where each one's
// subject is in it ("" when it is not found again).
func answersIn(cmd *cobra.Command, o headlessOptions, path string, all []*llmstore.Thread) ([]*llmstore.Thread, map[string]string, error) {
	h, err := openHeadless(cmd, o, false)
	if err != nil {
		return nil, nil, err
	}
	defer h.Close()
	buf, err := buffer.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = buf.Close() }()
	res, err := h.runner.Run(cmd.Context(), buf, path, triage.Options{})
	if err != nil {
		return nil, nil, err
	}
	smp := llm.FromTriage(res)
	fd := llmstore.NewFinder(smp)
	var out []*llmstore.Thread
	where := map[string]string{}
	for _, t := range all {
		if smp.Buf == nil || t.Where.Sample != smp.Buf.ID.String() {
			continue // another sample's
		}
		out = append(out, t)
		if t.Kind == llm.SubjectRule {
			continue // a rule is not in a sample
		}
		sub, err := fd.Find(t)
		if err != nil {
			continue
		}
		switch {
		case sub.Func != nil:
			where[t.ID] = fmt.Sprintf("function %#x", sub.Func.Start)
		case sub.String != nil:
			where[t.ID] = "string " + llm.Quote(oneLine(sub.String.Value, 60))
		default:
			where[t.ID] = fmt.Sprintf("bytes %#x+%d", sub.Span.Offset, sub.Span.Length)
		}
	}
	return out, where, nil
}

func printThreadLine(w io.Writer, t *llmstore.Thread, found string) {
	head := fmt.Sprintf("%s  %-8s %s  %d turn(s)  %s", t.ID, t.Kind, short(t.Subject), len(t.Turns), t.Updated.Local().Format("2006-01-02 15:04"))
	if t.Where.Sample != "" {
		head += "  in " + short(t.Where.Sample)
	}
	if found != "" {
		head += "  here: " + found
	}
	fmt.Fprintln(w, head)
	if a := t.Latest(); a != nil {
		fmt.Fprintf(w, "    %s: %s\n", a.Classification, oneLine(a.Summary, 120))
	}
}

func newLLMShowCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "show <id>",
		Short: "Print a kept thread: every turn, its answer and the rulings",
		Long: `Show prints a thread kept with llm ask --keep, by its id or a unique
prefix of it: where it was asked, each turn (the question, challenge or
follow-up and its answer), the hypotheses accepted and rejected, and what
the turns cost. Nothing is sent.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			t, err := (&llmstore.Kept{Dir: paths.Answers}).Get(args[0])
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(w, t)
			}
			printThread(w, t)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the thread as JSON")
	return c
}

func printThread(w io.Writer, t *llmstore.Thread) {
	fmt.Fprintf(w, "thread %s  %s %s\n", t.ID, t.Kind, t.Subject)
	where := "asked in " + t.Where.Sample
	if t.Where.Path != "" {
		where += " (" + t.Where.Path + ")"
	}
	switch {
	case t.Where.VA != 0:
		where += fmt.Sprintf(", function %#x", t.Where.VA)
	case t.Where.Length > 0:
		where += fmt.Sprintf(", %#x+%d", t.Where.Offset, t.Where.Length)
	}
	fmt.Fprintln(w, "  "+where)
	for i, tn := range t.Turns {
		fmt.Fprintf(w, "\n--- turn %d: %s, %s ---\n", i+1, tn.Kind, tn.At.Local().Format("2006-01-02 15:04"))
		switch {
		case tn.Hyp != nil:
			fmt.Fprintf(w, "challenge %s %s: %s\n", tn.Hyp.ID, llm.Quote(tn.Hyp.Claim), tn.Words)
		case strings.TrimSpace(tn.Words) != "":
			fmt.Fprintf(w, "question: %s\n", tn.Words)
		default:
			fmt.Fprintln(w, "question: what is this?")
		}
		if tn.Result != nil {
			printTurn(w, tn.Result)
		}
	}
	acc, rej := t.Verdicts()
	if len(acc)+len(rej) > 0 {
		fmt.Fprintln(w)
	}
	for _, h := range acc {
		fmt.Fprintf(w, "accepted %s: %s\n", h.ID, h.Claim)
	}
	for _, h := range rej {
		fmt.Fprintf(w, "rejected %s: %s\n", h.ID, h.Claim)
	}
	fmt.Fprintf(w, "\n%d turn(s), $%.4f\n", len(t.Turns), t.Cost())
}
