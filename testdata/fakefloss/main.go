// Command fakefloss stands in for upstream FLOSS in tests. It never reads
// the sample it is given: it prints canned output chosen by environment
// variables, so no test runs FLOSS on a sample.
//
//	floss --version          prints "floss $FAKEFLOSS_VERSION" (default 3.2.0;
//	                         v4.0.0-alpha.2-0-gabc in the v4 dialect);
//	                         FAKEFLOSS_VERSION=fail exits 1
//	floss --help             prints $FAKEFLOSS_HELP (default: the dialect's
//	                         string-type flag, as argparse lists it)
//	FAKEFLOSS_DIALECT=v4     takes FLOSS 4's flags: --only and
//	                         --disable-progress are refused (exit 2), as
//	                         4.0's argparse refuses them
//	FAKEFLOSS_DIALECT=go     is FLOSS-GO: --version prints "floss-go
//	                         0.0.0-20261123023348-582adfabae5f (582adfabae5f)",
//	                         --help its single-dash flags, and FLOSS's
//	                         --string-type, --only, --disable-progress and
//	                         -L are refused (exit 2); FAKEFLOSS_PROG=flogg
//	                         prints its later name in --version
//	FAKEFLOSS_ARGS=<file>    appends the arguments, one per line, then "--env"
//	                         and every FLOSS_* variable it was given
//	FAKEFLOSS_SLEEP=<dur>    sleeps first (a slow or hung FLOSS)
//	FAKEFLOSS_EXIT=<code>    writes an error to stderr and exits with code
//	FAKEFLOSS_JSON=<file>    copies the file to stdout (nothing when unset)
package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func main() {
	v4 := os.Getenv("FAKEFLOSS_DIALECT") == "v4"
	fgo := os.Getenv("FAKEFLOSS_DIALECT") == "go"
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		v := os.Getenv("FAKEFLOSS_VERSION")
		switch {
		case v == "" && fgo:
			prog := os.Getenv("FAKEFLOSS_PROG") // "flogg": FLOSS-GO's later name
			if prog == "" {
				prog = "floss-go"
			}
			fmt.Println(prog + " 0.0.0-20261123023348-582adfabae5f (582adfabae5f)")
			return
		case v == "fail":
			fmt.Fprintln(os.Stderr, "no version here")
			os.Exit(1)
		case v == "" && v4:
			v = "v4.0.0-alpha.2-0-gabc"
		case v == "":
			v = "3.2.0"
		}
		fmt.Println("floss " + v)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--help" {
		h, ok := os.LookupEnv("FAKEFLOSS_HELP")
		if !ok {
			h = "usage: floss [-h] [-n MIN_LENGTH] [--only {static,stack,tight,decoded}]"
			if v4 {
				h = "usage: floss [-h] [-n MIN_LENGTH] [--string-type {static,stack,tight,decoded,language,all}]"
			}
			if fgo {
				h = "USAGE\n  floss-go [flags] FILE\n  -only TYPES          Show only these kinds of string, comma-separated\n  -string-type TYPES   Same as -only (FLOSS's name)."
			}
		}
		fmt.Println(h)
		return
	}
	if p := os.Getenv("FAKEFLOSS_ARGS"); p != "" {
		lines := append([]string{}, os.Args[1:]...)
		lines = append(lines, "--env")
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "FLOSS_") {
				lines = append(lines, kv)
			}
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // test fake; path from the test
		if err != nil {
			fail(err)
		}
		_, _ = f.WriteString(strings.Join(lines, "\n") + "\n")
		_ = f.Close()
	}
	if v4 {
		for _, gone := range []string{"--only", "--no", "--disable-progress"} {
			if slices.Contains(os.Args[1:], gone) {
				fmt.Fprintln(os.Stderr, "usage: floss [options] [--] sample")
				fmt.Fprintf(os.Stderr, "floss: error: unrecognized arguments: %s\n", gone)
				os.Exit(2)
			}
		}
	}
	if fgo {
		for _, gone := range []string{"--string-type", "--only", "--disable-progress", "-L", "stack"} {
			if slices.Contains(os.Args[1:], gone) {
				fmt.Fprintf(os.Stderr, "floss-go: not a floss-go argument: %s\n", gone)
				os.Exit(2)
			}
		}
	}
	if s := os.Getenv("FAKEFLOSS_SLEEP"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			fail(err)
		}
		time.Sleep(d)
	}
	if s := os.Getenv("FAKEFLOSS_EXIT"); s != "" {
		code, _ := strconv.Atoi(s)
		fmt.Fprintln(os.Stderr, "ERROR    floss: failed to analyze sample: canned failure")
		os.Exit(code)
	}
	if p := os.Getenv("FAKEFLOSS_JSON"); p != "" {
		f, err := os.Open(p) //nolint:gosec // test fake; path from the test
		if err != nil {
			fail(err)
		}
		_, _ = io.Copy(os.Stdout, f)
		_ = f.Close()
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fakefloss:", err)
	os.Exit(2)
}
