// Command sbgen writes synthetic, inert fixtures for manual TUI testing.
//
//	sbgen corpus [-seed N] <dir>                  synthetic corpus tree (dir must be empty or absent)
//	sbgen pe [-seed N] [-size BYTES] [-arch A] [-dll] <out>   one PE (refuses to overwrite)
//
// Nothing it writes is meant to run.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"staticbench/testdata/gen"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "sbgen:", err)
		os.Exit(2)
	}
}

const usage = `usage:
  sbgen corpus [-seed N] <dir>
  sbgen pe [-seed N] [-size BYTES] [-arch x86|x86_64|arm|arm64] [-dll] <out>`

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "corpus":
		return runCorpus(args[1:], stdout, stderr)
	case "pe":
		return runPE(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n%s", args[0], usage)
}

func runCorpus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("corpus", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.Uint64("seed", 1, "generator seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	m, err := gen.Corpus(fs.Arg(0), *seed)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote %d files (%d unique) to %s\n", len(m.Files), m.Unique(), m.Dir)
	return err
}

func runPE(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.Uint64("seed", 1, "generator seed")
	size := fs.Int("size", 2<<20, "target file size in bytes")
	arch := fs.String("arch", "x86_64", "x86, x86_64, arm or arm64")
	dll := fs.Bool("dll", false, "build a DLL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	if *size < 0 || *size > 1<<30 {
		return errors.New("-size must be between 0 and 1 GiB")
	}
	opts, err := peOptions(*arch, *dll)
	if err != nil {
		return err
	}
	strs := gen.Strings(
		[]string{"sbgen synthetic PE", "http://example.invalid/sbgen", "GetLastError"},
		[]string{"sbgen wide string", "C:\\sbgen\\synthetic.txt"})
	opts = append(opts, gen.Section(".rdata", strs.Data),
		gen.Imports("kernel32.dll", "GetLastError", "VirtualAlloc", "LoadLibraryA"))
	b := gen.SizedPE(*size, *seed, opts...)

	out := fs.Arg(0)
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote %s (%d bytes)\n", out, len(b))
	return err
}

func peOptions(arch string, dll bool) ([]gen.Option, error) {
	var opts []gen.Option
	switch strings.ToLower(arch) {
	case "x86":
		opts = []gen.Option{gen.PE32, gen.X86}
	case "x86_64", "amd64":
		opts = []gen.Option{gen.PE64, gen.X86_64}
	case "arm":
		opts = []gen.Option{gen.PE32, gen.ARM}
	case "arm64", "aarch64":
		opts = []gen.Option{gen.PE64, gen.AArch64}
	default:
		return nil, fmt.Errorf("unknown -arch %q", arch)
	}
	if dll {
		opts = append(opts, gen.DLL)
	}
	return opts, nil
}
