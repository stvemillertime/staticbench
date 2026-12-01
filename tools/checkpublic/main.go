// Command checkpublic is `make check-public`: it reads every tracked file
// and fails when one holds something that must not be published. It is a
// leak scan, not a licence or a secrets scanner.
//
// The rules that can be written down without being a leak themselves are
// here:
//
//   - a home directory with somebody's name in it (/Users/<name>,
//     /home/<name>, C:\Users\<name>), placeholders apart;
//   - the sample folder (vx, in a home directory);
//   - a machine's name (<host>.local, <host>.localdomain);
//   - an e-mail address that is not a noreply or an example one;
//   - 64 hex digits on their own, which is what a sample's sha256 looks
//     like, unless allow.txt lists the value.
//
// The ones that cannot (a user name, a host name, an e-mail address, the
// names of private tools, the names of the malware real work was on) are read
// from a deny file that is never committed: .check-public.deny at the
// module's root, or the file $CHECK_PUBLIC_DENY names. Each of its lines is
// a regular expression (RE2), matched without regard to case; blank lines
// and lines that start with # are skipped. Without the file only the rules
// above run, and the last line of the output says so.
//
// allow.txt, beside this file, lists the exact texts a rule may find: a
// value and, after it, why it is not a leak. Nothing is built or run, and
// no file outside the tracked ones is read.
//
//	go run ./tools/checkpublic [-deny file] [-root dir]
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed allow.txt
var allowText string

// denyName is the deny file's name at the module's root. .gitignore has it.
const denyName = ".check-public.deny"

// maxFile is the largest file that is read: nothing tracked is near it.
const maxFile = 32 << 20

// Finding is one thing a rule found.
type Finding struct {
	Path string
	Line int
	Rule string
	Text string
}

// rule is one check of a line: find returns the texts it objects to.
type rule struct {
	name string
	find func(line string) []string
}

// placeholders are the names a home directory has in an example or a test.
var placeholders = map[string]bool{
	"a": true, "b": true, "u": true, "x": true, "me": true, "you": true,
	"dev": true, "user": true, "username": true, "name": true, "someone": true,
	"alice": true, "bob": true, "carol": true, "dave": true, "eve": true,
	"analyst": true, "runner": true, "shared": true, "public": true,
	"sb":    true, // the generated fixtures' user (testdata/gen)
	"flare": true, // FLARE VM's, in a decoded-string fixture
}

var (
	homeRE  = regexp.MustCompile(`(?i)(?:/Users/|/home/|[A-Z]:\\+Users\\+)([A-Za-z0-9][A-Za-z0-9._-]*)`)
	vxRE    = regexp.MustCompile(`(?:~|\$HOME|\$\{HOME\})/vx(?:[^A-Za-z0-9_.-]|$)`)
	hostRE  = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9-]*\.(?:localdomain|local)`)
	emailRE = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._%+-]*@(?:[A-Za-z0-9-]+\.)+(?:com|net|org|edu|gov|io|dev|me|co|uk|de|fr|nl|us|ca|ch|info)`)
	hex64RE = regexp.MustCompile(`[0-9A-Fa-f]{64,}`)
	okEmail = regexp.MustCompile(`(?i)^(?:noreply|no-reply)@|@(?:[a-z0-9-]+\.)*example\.(?:com|net|org)$|@users\.noreply\.github\.com$`)
)

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// isRamp reports whether the hex digits h are bytes that count by a
// constant step (00 01 02…, or one byte repeated): a test's filler, which
// no hash is.
func isRamp(h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 2 {
		return false
	}
	step := b[1] - b[0]
	for i := 1; i < len(b); i++ {
		if b[i]-b[i-1] != step {
			return false
		}
	}
	return true
}

// generic are the rules of the package comment's first list.
func generic() []rule {
	return []rule{
		{"home directory", func(l string) []string {
			var out []string
			for _, m := range homeRE.FindAllStringSubmatch(l, -1) {
				if !placeholders[strings.ToLower(m[1])] {
					out = append(out, m[0])
				}
			}
			return out
		}},
		{"sample folder", func(l string) []string {
			var out []string
			for _, m := range vxRE.FindAllString(l, -1) {
				out = append(out, strings.TrimRight(m, " \t\"'`)],;:"))
			}
			return out
		}},
		{"host name", func(l string) []string {
			var out []string
			for _, ix := range hostRE.FindAllStringIndex(l, -1) {
				// settings.local.json, ~/.local/bin and x.local/y are
				// files, not machines.
				if ix[0] > 0 && (isWord(l[ix[0]-1]) || strings.ContainsRune("./~-", rune(l[ix[0]-1]))) {
					continue
				}
				if ix[1] < len(l) && (isWord(l[ix[1]]) || strings.ContainsRune("./-", rune(l[ix[1]]))) {
					continue
				}
				out = append(out, l[ix[0]:ix[1]])
			}
			return out
		}},
		{"e-mail address", func(l string) []string {
			var out []string
			for _, ix := range emailRE.FindAllStringIndex(l, -1) {
				if ix[1] < len(l) && (isWord(l[ix[1]]) || l[ix[1]] == '-') {
					continue // the top-level domain went on
				}
				if m := l[ix[0]:ix[1]]; !okEmail.MatchString(m) {
					out = append(out, m)
				}
			}
			return out
		}},
		{"64 hex digits", func(l string) []string {
			var out []string
			for _, ix := range hex64RE.FindAllStringIndex(l, -1) {
				if ix[1]-ix[0] != 64 {
					continue // a longer run is bytes, not a sha256
				}
				if ix[0] > 0 && isWord(l[ix[0]-1]) || ix[1] < len(l) && isWord(l[ix[1]]) {
					continue
				}
				if isRamp(l[ix[0]:ix[1]]) {
					continue
				}
				out = append(out, l[ix[0]:ix[1]])
			}
			return out
		}},
	}
}

// denyRules reads a deny file: one rule for each expression in it.
func denyRules(r io.Reader) ([]rule, error) {
	var out []rule
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		re, err := regexp.Compile("(?i)" + line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("line %d: %q matches the empty text", n, line)
		}
		out = append(out, rule{"deny file, line " + fmt.Sprint(n), func(l string) []string {
			return re.FindAllString(l, -1)
		}})
	}
	return out, sc.Err()
}

// allowed reads allow.txt: the first field of each line is a text that
// may be found.
func allowed(text string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		if f := strings.Fields(line); len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			out[strings.ToLower(f[0])] = true
		}
	}
	return out
}

// scan runs the rules over one file's text.
func scan(path string, data []byte, rules []rule, allow map[string]bool) []Finding {
	if bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
		return nil // not text
	}
	var out []Finding
	n := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		n++
		for _, r := range rules {
			for _, t := range r.find(line) {
				if !allow[strings.ToLower(t)] {
					out = append(out, Finding{path, n, r.name, t})
				}
			}
		}
	}
	return out
}

// tracked lists the files git tracks under root.
func tracked(root string) ([]string, error) {
	cmd := exec.Command("git", "-C", root, "ls-files", "-z") //nolint:gosec // git, and the directory this was pointed at
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"), nil
}

func run(root, deny string, w io.Writer) (int, error) {
	rules := generic()
	denyOn := false
	if f, err := os.Open(deny); err == nil {
		dr, err := denyRules(f)
		_ = f.Close()
		if err != nil {
			return 0, fmt.Errorf("%s: %w", deny, err)
		}
		rules, denyOn = append(rules, dr...), true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	files, err := tracked(root)
	if err != nil {
		return 0, err
	}
	allow := allowed(allowText)
	found, read := 0, 0
	for _, p := range files {
		if p == "" {
			continue
		}
		full := filepath.Join(root, p)
		fi, err := os.Lstat(full)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
			continue // deleted in the work tree, a link, or no text
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return found, err
		}
		read++
		for _, f := range scan(p, data, rules, allow) {
			found++
			fmt.Fprintf(w, "%s:%d: %s: %s\n", f.Path, f.Line, f.Rule, f.Text)
		}
	}
	note := ""
	if !denyOn {
		note = " (the built-in rules only: there is no " + denyName + ")"
	}
	if found > 0 {
		fmt.Fprintf(w, "check-public: %d found in %d files%s\n", found, read, note)
	} else {
		fmt.Fprintf(w, "check-public: %d files, nothing found%s\n", read, note)
	}
	return found, nil
}

func main() {
	root := flag.String("root", ".", "the module's root")
	deny := flag.String("deny", "", "the deny file (default $CHECK_PUBLIC_DENY, else "+denyName+" in the root)")
	flag.Parse()
	if *deny == "" {
		*deny = os.Getenv("CHECK_PUBLIC_DENY")
	}
	if *deny == "" {
		*deny = filepath.Join(*root, denyName)
	}
	found, err := run(*root, *deny, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-public:", err)
		os.Exit(2)
	}
	if found > 0 {
		os.Exit(1)
	}
}
