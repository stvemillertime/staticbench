package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"staticbench/internal/mutate"
)

type ruleMutateFlags struct {
	strs      []string
	file      string
	mutations []string
	name      string
	n         int
	pe, list  bool
}

func newRuleMutateCmd() *cobra.Command {
	var f ruleMutateFlags
	c := &cobra.Command{
		Use:   "mutate",
		Short: "Write a rule over the mutations of strings (flipflop, stack strings, base-N…)",
		Long: `Write one YARA-X rule over the mutations of one or more strings: the
encodings and rearrangements malware hides a string behind (Cerebro's
catalogue). The strings are -s (repeatable), -f FILE or standard input, one
a line. -m picks mutations or groups by name ("default", "all", "Base-N",
"flipflop"…); the default is every group but Caesar shifts and byte
arithmetic. --list prints the catalogue.

Single-byte XOR and case variants are not mutations here: add the xor or
nocase modifier to the plaintext. The rule is printed, never saved; it has
no meta section and compiles against prod/_global/prelude.yar.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runRuleMutate(cmd, f) },
	}
	fl := c.Flags()
	fl.StringArrayVarP(&f.strs, "string", "s", nil, "a string to mutate (repeatable)")
	fl.StringVarP(&f.file, "file", "f", "", "read the strings from this file, one a line")
	fl.StringSliceVarP(&f.mutations, "mutations", "m", []string{"default"}, "mutations or groups to use")
	fl.StringVar(&f.name, "name", "NEW_Mutations", "rule name")
	fl.IntVar(&f.n, "n", 0, `condition "N of them" (default "any of them")`)
	fl.BoolVar(&f.pe, "pe", false, "gate the rule on is_pe")
	fl.BoolVar(&f.list, "list", false, "list the mutations and exit")
	return c
}

func runRuleMutate(cmd *cobra.Command, f ruleMutateFlags) error {
	out := cmd.OutOrStdout()
	if f.list {
		for _, g := range mutate.Groups() {
			fmt.Fprintln(out, g)
			for _, m := range mutate.All() {
				if m.Group == g {
					off := ""
					if m.Off {
						off = " (not default)"
					}
					fmt.Fprintf(out, "  %-16s %s%s\n", m.ID, m.Label, off)
				}
			}
		}
		return nil
	}
	inputs := f.strs
	var r io.Reader
	switch {
	case f.file != "":
		fh, err := os.Open(f.file)
		if err != nil {
			return err
		}
		defer fh.Close()
		r = fh
	case len(inputs) == 0:
		r = cmd.InOrStdin()
	}
	if r != nil {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if s := strings.TrimRight(sc.Text(), "\r"); s != "" {
				inputs = append(inputs, s)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	ids, bad := mutate.Resolve(f.mutations)
	if len(bad) > 0 {
		return fmt.Errorf("no mutation or group %s (see --list)", strings.Join(bad, ", "))
	}
	text, st := mutate.Rule(inputs, ids, mutate.Opts{Name: f.name, N: f.n, PE: f.pe})
	switch {
	case st.OverCap:
		return fmt.Errorf("%d patterns: more than one rule takes (%d); pick fewer mutations or strings", st.Patterns, mutate.MaxPatterns)
	case text == "":
		return fmt.Errorf("no mutation applies to the %d strings given", len(inputs))
	}
	fmt.Fprint(out, text)
	fmt.Fprintf(cmd.ErrOrStderr(), "%d strings, %d patterns (%d weak atoms, %d shared, %d skipped)\n", st.Inputs, st.Patterns, st.Weak, st.Dupes, st.Skipped)
	return nil
}
