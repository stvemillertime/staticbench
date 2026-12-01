package adapters

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/runlog"
)

// FormatShellcode is the format hint for a buffer the analyst declared to
// be raw x86 or x86_64 code. format.Sniff never returns it (shellcode has
// no magic), and it is never stored as sample.format; a caller that knows
// better (an open flag, a carve or transform in M3) sets it on
// engine.Hints.Format with the arch, and the router sends the buffer to
// FLOSS with --format sc32 or sc64.
const FormatShellcode = "shellcode"

// FLOSSAdapterVersion versions the mapping from FLOSS JSON to Evidence.
// The FLOSS tool's own version, the install's path and its dialect go
// into Config(), so upgrading or switching FLOSS recomputes cached
// results. Version 2 adds Meta["address_offset"] to
// decoded strings whose GLOBAL address maps into the file; 3: stack and
// tight children carry Meta type; 4: installs and
// dialects, ELF covered; 5: FLOSS's static strings
// as "static" children with its tags, section and structure, and the
// strings only FLOSS found. 6: a UTF-16LE static
// string of FLOSS's that strx would not report (StrxVersion 5) is not
// taken: flogg reads UTF-16LE in a big-endian file too. 7:
// the same for StrxVersion 6's rules, the zero
// code unit after a wide string in an ELF or a Mach-O among them.
// 8: each install is a slot of its own
// (floss.<install>) and a source of its own; it sends what FLOSS found
// and no longer strx's static strings, which are the strings slot's.
const FLOSSAdapterVersion = "8"

// FLOSSSlotPrefix leads the slot of a FLOSS install: "floss.<install>".
// Every install that is switched on has a slot of its own, cached on its
// own, and its name is the source of what it finds.
const FLOSSSlotPrefix = "floss."

// FLOSSSlot is the slot of the install whose source is source.
func FLOSSSlot(source string) string { return FLOSSSlotPrefix + source }

// FLOSSSlotSource is the source (the install's name) of a FLOSS slot;
// false when slot is not one.
func FLOSSSlotSource(slot string) (string, bool) {
	return strings.CutPrefix(slot, FLOSSSlotPrefix)
}

// StringSlot reports whether slot sends strings: the strings slot (strx)
// or a FLOSS install's.
func StringSlot(slot string) bool {
	return slot == SlotStrings || strings.HasPrefix(slot, FLOSSSlotPrefix)
}

// flossReserved are the names no install's source may take: the other
// sources of strings, and the words the source chip uses.
var flossReserved = []string{"strx", "stackstr", "xorscan", "all", "only"}

// FLOSSSource is an install's name as a source and a slot name: lower
// case, a-z, 0-9, '-' and '_' (anything else is '-'), at most 32 bytes;
// "" is "floss" (floss on PATH). A name another source of strings has
// gets "floss-" before it.
func FLOSSSource(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 32 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "floss"
	}
	if slices.Contains(flossReserved, s) {
		return "floss-" + s
	}
	return s
}

// FLOSS limits and defaults.
const (
	// DefaultFLOSSTimeout bounds one FLOSS run. Upstream FLOSS on a large
	// sample takes minutes; a run that times out sends nothing and is
	// cached with the install's partial gap "timed out after <limit>".
	DefaultFLOSSTimeout = 5 * time.Minute
	// FLOSSMaxFileSize is FLOSS 3's limit for deobfuscation (16 MiB,
	// floss/const.py MAX_FILE_SIZE); FLOSS exits with an error above it
	// unless given --large-file. Larger buffers get static strings only.
	FLOSSMaxFileSize = 16 << 20
	// FLOSS4MaxFileSize is FLOSS 4's (64 MiB, 4.0.0a2's floss/const.py).
	FLOSS4MaxFileSize = 64 << 20
	// DefaultFLOSSMaxOutput caps FLOSS's JSON on stdout.
	DefaultFLOSSMaxOutput = 256 << 20
	// MaxFLOSSStrings caps the deobfuscated and language strings taken
	// from one FLOSS result; the rest are dropped with a partial gap.
	MaxFLOSSStrings = 200_000
	// flossVersionTimeout bounds `floss --version` and `--help` (Python
	// start-up).
	flossVersionTimeout = 60 * time.Second
)

// flossEnvDenied are environment variables the FLOSS child never gets.
// FLOSS_LOAD_VIV_WORKSPACE=1 makes FLOSS unpickle a "<sample>.viv" lying
// next to the sample (code execution from a file a corpus could carry);
// FLOSS_SAVE_WORKSPACE=1 writes one next to the sample. FLOSS 4 keeps a
// result cache of its own (floss/cache.py, FLOSS_CACHE_*): it is switched
// off (flossEnvSet), since staticbench's result cache is the one cache,
// keyed by the install, and nothing about a sample is written elsewhere.
var flossEnvDenied = []string{"FLOSS_LOAD_VIV_WORKSPACE", "FLOSS_SAVE_WORKSPACE", "FLOSS_CACHE_DIR", "FLOSS_CACHE_ENABLE", "FLOSS_CACHE_REFRESH"}

// flossEnvSet are set in the FLOSS child's environment.
var flossEnvSet = []string{"FLOSS_CACHE_ENABLE=0"}

// The FLOSS dialects: which command line an install takes. Checked
// against the releases' argparse (Nov 23 2026):
//
//   - FLOSS 3.2.0 (floss/main.py): `--only static stack tight decoded`
//     names the string types; `--disable-progress`; `-f/--format` is
//     auto, pe, sc32 or sc64; MAX_FILE_SIZE 16 MiB; PE and shellcode.
//
//   - FLOSS 4.0.0a2 (floss/cli.py): `--only` is gone; `--string-type`
//     takes static, stack, tight, decoded, language (or all); there is
//     no `--disable-progress` (-q hides the spinner); `-f/--format` is
//     still auto, pe, sc32 or sc64, so an ELF is given `auto` and
//     vivisect loads it as ELF; MAX_FILE_SIZE 64 MiB; `-L` as before.
//     Static strings carry tags, section and structure, which are read.
//     Both print "floss <version>" for --version.
//
//   - FLOSS-GO (checked against 0.1.0-dev, build 582adfabae5f, on four
//     real samples, Nov 24 2026): `--version` prints "floss-go <version>
//     (<commit>)", which names it; Go's flag package, so one value per
//     flag: `-only static,stack,tight,decoded,language`; `-format` takes
//     FLOSS's names; no `-L` (its own limit is 256 MiB); `-j` is FLOSS
//     4's document, with ELF. Decoded strings need its floss-go-emu
//     helper built with Unicorn: without it the document says
//     enable_decoded_strings false and the run is marked static only.
//     It was renamed flogg (helper flogg-emu); checked against build
//     39f1877eff49, Nov 25 2026: `--version` prints "flogg <version>
//     (<commit>)" and -j, -q, -color, -n, -only and -format are as
//     before (-only decoded turns its -emulate on).
//     A build whose --help names -xor is run with it
//     (checked against f9b24d440501, Nov 28 2026): its
//     brute force of one-byte XOR, add, subtract and rotate keys over
//     the data sections and the stack strings. What that finds is not in
//     "strings" but in "flogg".xor_strings (flossjson.go), and an older
//     build, which has no such flag, is run as before.
//
// An install with an args template takes its own flags; its dialect
// still sets the size limit and whether ELF is covered.
const (
	FLOSSDialectV3 = "v3"
	FLOSSDialectV4 = "v4"
	FLOSSDialectGo = "go"
)

// FLOSSOptions configure the FLOSS adapter. The zero value runs "floss"
// from PATH with the defaults above.
type FLOSSOptions struct {
	// Name is the install's name: the source of what it finds and, after
	// "floss.", its slot (FLOSSSource makes it one). "" is "floss".
	Name      string
	Binary    string        // path or name of the floss executable; "" is "floss"
	Timeout   time.Duration // 0 is DefaultFLOSSTimeout
	MaxOutput int64         // 0 is DefaultFLOSSMaxOutput
	// Args is the install's command-line template (ui.toml's
	// [[floss.install]] args): it replaces the dialect's flags. {format}
	// and {minlen} are filled in; the sample's path is always given last,
	// after "--", and a {path} may only stand there (FLOSSArgs).
	Args []string
	// LargeFile passes -L (--large-file): FLOSS deobfuscates a buffer over
	// its size limit. Off, FLOSS is not run on such a buffer.
	LargeFile bool
	// Optional: an install that is not there is not missed (its step is
	// n/a, "not installed", with no gap). It is floss on PATH: nobody
	// named it, so it is run only if it is there. An install the analyst
	// named (Settings, --floss) is missed when it is not.
	Optional bool
}

// FLOSSNotInstalled is why the floss on PATH's step is n/a when there is
// none: the app works without it, and this says what is missed and how
// to get it.
const FLOSSNotInstalled = "not installed: no floss on PATH. The static strings are still read (strx); the stack, tight and decoded strings FLOSS builds are not. pip install flare-floss, or name an install in Settings → FLOSS"

// FLOSSProbe is what looking for one FLOSS install found.
type FLOSSProbe struct {
	Path    string // the executable as resolved, "" when not found
	Version string // FLOSS's version, "none" when not found, "unknown" when unclear
	Dialect string // FLOSSDialectV3 or FLOSSDialectV4; "" when not usable
	Missing string // why the install cannot be used; "" when it can
	// Xor: a FLOSS-GO whose --help names -xor. It is run with it.
	Xor bool
}

// ProbeFLOSS looks for bin (a path, or a name on PATH) and asks its
// version: a program that calls itself floss-go is the go dialect,
// major 3 is the v3 dialect, 4 and up v4. A version that does
// not say (a fork's own numbering, or --version failing) is settled by
// --help: --string-type is v4, --only v3. With neither, an install that
// has an args template is taken as v4 (FLOSS-GO writes FLOSS 4 JSON) and
// one without cannot be used. It runs the executable (Python start-up):
// call it in a job.
func ProbeFLOSS(ctx context.Context, bin string, template bool) FLOSSProbe {
	if bin == "" {
		bin = "floss"
	}
	p := FLOSSProbe{Version: "none"}
	path, err := exec.LookPath(bin)
	if err != nil {
		// A path that is not there is said as that: the program may be
		// installed somewhere else (a folder renamed under ui.toml).
		p.Missing = "FLOSS not installed"
		if strings.ContainsRune(bin, filepath.Separator) {
			p.Missing = "no program at " + bin
		}
		return p
	}
	p.Path = path
	out, verr := flossAsk(ctx, path, "--version")
	if verr == nil {
		p.Version = parseFLOSSVersion(out)
	} else {
		p.Version = "unknown"
	}
	if verr == nil && isFLOSSGo(out) {
		p.Dialect = FLOSSDialectGo
		help, _ := flossAsk(ctx, path, "--help")
		p.Xor = bytes.Contains(help, []byte("-xor"))
		return p
	}
	switch flossMajor(p.Version) {
	case 3:
		p.Dialect = FLOSSDialectV3
		return p
	case 4, 5, 6, 7, 8, 9:
		p.Dialect = FLOSSDialectV4
		return p
	}
	help, _ := flossAsk(ctx, path, "--help") // argparse exits 0; a fork may not
	switch {
	case bytes.Contains(help, []byte("--string-type")):
		p.Dialect = FLOSSDialectV4
	case bytes.Contains(help, []byte("--only")):
		p.Dialect = FLOSSDialectV3
	case template:
		p.Dialect = FLOSSDialectV4
	case verr != nil:
		p.Missing = "FLOSS --version failed"
	default:
		p.Missing = "cannot tell which FLOSS flags it takes (neither --only nor --string-type in its --help): give it an args template"
	}
	return p
}

// isFLOSSGo reports whether --version's output is FLOSS-GO's
// ("floss-go <version> (<commit>)"), under that name or its later one,
// flogg.
func isFLOSSGo(out []byte) bool {
	f := strings.Fields(string(out))
	return len(f) > 1 && (f[0] == "floss-go" || f[0] == "flogg")
}

// flossAsk runs path with one argument and returns its stdout.
func flossAsk(ctx context.Context, path, arg string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, flossVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, arg) //nolint:gosec // the configured floss binary, a fixed argument
	cmd.Env = flossEnv()
	setProcessGroup(cmd)
	cmd.WaitDelay = 5 * time.Second
	var out capWriter
	out.max, out.truncate = 1<<20, true
	cmd.Stdout = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// flossMajor is the leading number of a version, 0 when there is none.
func flossMajor(v string) int {
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	n, err := strconv.Atoi(v[:i])
	if err != nil || i == len(v) || v[i] != '.' {
		return 0
	}
	return n
}

// FLOSS is the adapter of one FLOSS install (slot "floss.<install>", name
// "floss"), run as a subprocess with a timeout. What it
// covers is the install's (Info): every buffer for flogg (FLOSS-GO, the
// go dialect), which reads every processor and file type; x86 and x86_64
// PE, ELF and shellcode (FormatShellcode) for upstream FLOSS, whose ELF
// is deobfuscated only by FLOSS 4 (v3 has no ELF: its step is n/a).
//
// Static strings are the strings slot's (strx): this adapter sends what
// FLOSS found and nothing of strx's. It still
// runs strx over the buffer, to know which strings strx has: FLOSS's
// stack, tight and decoded strings are one Evidence per (encoding, text),
// with Meta type set to how it was first found when strx has no such
// string, and one child per FLOSS occurrence (Value the type) whose spans
// are the occurrence's code locations, mapped from VA to file offset
// through the native parsers. A string strx has too is emitted under the
// same key carrying only its children, which the store merges (children
// appended): the store is given the strings slot's batches first. Every
// Evidence and child names the install as its Source, so a string three
// sources found is one row with three sources. FLOSS's Go and Rust language strings
// are static strings with Meta["language"]. FLOSS's own static strings
// are "static" children, one per occurrence, with
// FLOSS 4's tags, section and structure in Meta and a span over the
// bytes; one strx did not find is a new Evidence (Meta source the
// install's name). An occurrence whose bytes are not the string is dropped.
//
// FLOSS missing, a buffer over the install's limit or a timeout give a
// partial gap of the install's slot and its step says why; FLOSS
// skipping deobfuscation (.NET) is the gap "static only (<why>)". A FLOSS
// crash or unparsable output fails the run (not cached, rerun next open).
// None of it touches the strings slot: strx's strings stand.
//
// How it runs (its path, timeout, -L) is changed with Use (Settings →
// FLOSS) while the app runs; its name is fixed. Each install is probed
// once per (path, mtime, size): a rebuilt or upgraded FLOSS is probed again.
type FLOSS struct {
	mu     sync.Mutex
	opts   FLOSSOptions
	probes map[flossID]FLOSSProbe
	// dialects is each install's dialect as last probed, by the options
	// that name it: what Info reads, with no I/O.
	dialects map[flossKey]string
	// facts are the last runs' FLOSSFacts by buffer, newest last; a
	// result replayed from the cache has none.
	facts []flossFactsOf
}

type flossFactsOf struct {
	id evidence.BufferID
	f  FLOSSFacts
}

// maxFLOSSFacts is how many runs' facts the adapter keeps.
const maxFLOSSFacts = 64

// Facts is what FLOSS said of its last run on buffer id in this process
// (its runtime, decoder candidates, language): false when it has not run
// on it here, its strings replayed from the result cache.
func (f *FLOSS) Facts(id evidence.BufferID) (FLOSSFacts, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.facts) - 1; i >= 0; i-- {
		if f.facts[i].id == id {
			return f.facts[i].f, true
		}
	}
	return FLOSSFacts{}, false
}

func (f *FLOSS) remember(id evidence.BufferID, facts FLOSSFacts) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.facts = slices.DeleteFunc(f.facts, func(x flossFactsOf) bool { return x.id == id })
	if len(f.facts) >= maxFLOSSFacts {
		f.facts = slices.Delete(f.facts, 0, 1)
	}
	f.facts = append(f.facts, flossFactsOf{id, facts})
}

// flossID is an install as it is on disk.
type flossID struct {
	bin, path string
	mtime     int64
	size      int64
	template  bool
}

// flossKey is an install as the options name it.
type flossKey struct {
	bin      string
	template bool
}

// flossRun is one run's install: the options and the probe, fixed for
// the run.
type flossRun struct {
	opts  FLOSSOptions
	probe FLOSSProbe
}

// NewFLOSS returns the FLOSS adapter. It does not look for FLOSS yet:
// Probe() or the first Config() (inside a job) probes the install.
func NewFLOSS(opts FLOSSOptions) *FLOSS {
	return &FLOSS{opts: normFLOSS(opts), probes: map[flossID]FLOSSProbe{}, dialects: map[flossKey]string{}}
}

func normFLOSS(opts FLOSSOptions) FLOSSOptions {
	if opts.Binary == "" {
		opts.Binary = "floss"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultFLOSSTimeout
	}
	if opts.MaxOutput <= 0 {
		opts.MaxOutput = DefaultFLOSSMaxOutput
	}
	opts.Name = FLOSSSource(opts.Name)
	opts.Args = slices.Clone(opts.Args)
	return opts
}

// Source is the install's name: the Source of what it finds.
func (f *FLOSS) Source() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opts.Name
}

// Use changes how the next runs go (Settings → FLOSS): the executable,
// its template, the timeout, -L. The name stays: it is the adapter's
// slot. Runs already started keep what they began with. It does no I/O:
// a new executable is probed by the next Probe() or Config().
func (f *FLOSS) Use(opts FLOSSOptions) {
	opts = normFLOSS(opts)
	f.mu.Lock()
	opts.Name = f.opts.Name
	f.opts = opts
	f.mu.Unlock()
}

// Options are the options in use.
func (f *FLOSS) Options() FLOSSOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.opts
	o.Args = slices.Clone(o.Args)
	return o
}

// flossCover is what upstream FLOSS deobfuscates: x86 and x86_64 PE, ELF
// and shellcode. flogg has no such list.
var flossCover = engine.Coverage{Formats: []string{format.PE, format.ELF, FormatShellcode}, Archs: []string{"x86", "x86_64"}}

// Info implements engine.Engine. The coverage is the install's in use:
// every buffer for flogg, flossCover for upstream FLOSS. It does no I/O
// (the router and the UI call it): it reads the dialect the last probe
// found. An install not probed yet covers every buffer, and Run says of
// what its FLOSS cannot read that it does not apply, with the reason.
func (f *FLOSS) Info() engine.Info {
	f.mu.Lock()
	dialect, probed := f.dialects[flossKey{f.opts.Binary, len(f.opts.Args) > 0}]
	name := f.opts.Name
	f.mu.Unlock()
	in := engine.Info{Slot: FLOSSSlot(name), Name: "floss", Version: FLOSSAdapterVersion}
	// An install that is not there, or cannot be used, has no dialect:
	// it is routed every buffer, and Run says what is wrong with it (not
	// that it does not read the file).
	if probed && (dialect == FLOSSDialectV3 || dialect == FLOSSDialectV4) {
		in.Cover = flossCover
	}
	return in
}

// Config implements engine.Engine: the static extraction, the FLOSS
// version ("none" when it is not installed, so installing it reruns),
// the install (a hash of its path, its dialect, -L and its template) and
// the timeout (raising it reruns samples that timed out).
func (f *FLOSS) Config() string {
	return f.current().config()
}

func (r flossRun) config() string {
	// An install that is not there is keyed by the path asked for, so its
	// result is not replayed for another path (or says the old reason).
	bin := sha256.Sum256([]byte(cmp.Or(r.probe.Path, r.missingPath())))
	cfg := fmt.Sprintf("%s,floss=%s,n=%d,timeout=%s,bin=%s,dialect=%s,large=%t",
		staticConfig(), r.probe.Version, staticOptions.MinLen, r.opts.Timeout, hex.EncodeToString(bin[:4]), cmp.Or(r.probe.Dialect, "none"), r.opts.LargeFile)
	if len(r.opts.Args) > 0 {
		h := sha256.Sum256([]byte(strings.Join(r.opts.Args, "\x00")))
		cfg += ",args=" + hex.EncodeToString(h[:4])
	}
	if r.xor() {
		cfg += ",xor" // a result cached without -xor is not this run's
	}
	if r.opts.Optional {
		cfg += ",optional" // not there is n/a, not the gap of an install that is missed
	}
	return cfg
}

// missingPath is the install's path when no program is there; a bare
// name not on PATH is "".
func (r flossRun) missingPath() string {
	if r.probe.Path == "" && strings.ContainsRune(r.opts.Binary, filepath.Separator) {
		return r.opts.Binary
	}
	return ""
}

// Available reports the FLOSS in use: its version, and why it cannot be
// used ("" when it can).
func (f *FLOSS) Available() (version string, why string) {
	r := f.current()
	return r.probe.Version, r.probe.Missing
}

// Probe is the install in use as last probed.
func (f *FLOSS) Probe() FLOSSProbe { return f.current().probe }

// current is the options in use and their install's probe, probing it
// when the install is new or changed on disk.
func (f *FLOSS) current() flossRun {
	f.mu.Lock()
	opts := f.opts
	f.mu.Unlock()
	id := flossID{bin: opts.Binary, template: len(opts.Args) > 0}
	if path, err := exec.LookPath(opts.Binary); err == nil {
		id.path = path
		if fi, err := os.Stat(path); err == nil {
			id.mtime, id.size = fi.ModTime().UnixNano(), fi.Size()
		}
	}
	f.mu.Lock()
	p, ok := f.probes[id]
	f.mu.Unlock()
	if !ok {
		p = ProbeFLOSS(context.Background(), opts.Binary, id.template)
		if p.Missing == "" {
			if _, err := FLOSSArgs(p.Dialect, opts.Args, evidence.FormatInfo{Format: format.PE}, "x"); err != nil {
				p.Missing = err.Error()
			}
		}
		f.mu.Lock()
		f.probes[id] = p
		f.mu.Unlock()
	}
	f.mu.Lock()
	f.dialects[flossKey{id.bin, id.template}] = p.Dialect
	f.mu.Unlock()
	return flossRun{opts: opts, probe: p}
}

// maxSize is the largest buffer the install deobfuscates; 0 is no limit.
func (r flossRun) maxSize() int64 {
	switch {
	case r.opts.LargeFile:
		return 0
	case r.probe.Dialect == FLOSSDialectV4, r.probe.Dialect == FLOSSDialectGo:
		return FLOSS4MaxFileSize
	}
	return FLOSSMaxFileSize
}

// parseFLOSSVersion takes "floss 3.2.0" (argparse's "%(prog)s <version>")
// and returns "3.2.0", reduced to characters safe in a cache key. A
// fork's "floss v4.0.0-alpha.2-0-gabc" is "4.0.0-alpha.2-0-gabc". A
// commit in brackets after the version ("floss-go 0.1.0 (582adfab)") is
// not the version.
func parseFLOSSVersion(out []byte) string {
	fields := strings.Fields(string(out))
	for len(fields) > 2 && strings.HasPrefix(fields[len(fields)-1], "(") {
		fields = fields[:len(fields)-1]
	}
	v := "unknown"
	if len(fields) > 0 {
		v = strings.TrimPrefix(fields[len(fields)-1], "v")
	}
	v = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '+' {
			return r
		}
		return -1
	}, v)
	if v == "" || len(v) > 64 {
		return "unknown"
	}
	return v
}

func flossEnv() []string {
	env := os.Environ()
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		denied := false
		for _, d := range flossEnvDenied {
			if strings.EqualFold(name, d) {
				denied = true
			}
		}
		if !denied {
			out = append(out, kv)
		}
	}
	return append(out, flossEnvSet...)
}

// flossFormat is FLOSS's --format for a buffer: sc32 or sc64 for
// shellcode, pe for a PE, auto for anything else (an ELF: no FLOSS
// release has an elf choice; vivisect loads it by its magic).
func flossFormat(fi evidence.FormatInfo) string {
	switch fi.Format {
	case FormatShellcode:
		if fi.Arch == "x86_64" {
			return "sc64"
		}
		return "sc32"
	case format.PE:
		return "pe"
	}
	return "auto"
}

// FLOSSArgs is the FLOSS command line for path in a dialect, or from an
// install's template. Every string type is named, which also stops FLOSS
// from switching deobfuscation off for Go and Rust samples (it does that
// when no type is named and stdout is not a terminal); static is
// included for the Go and Rust language strings (and, in FLOSS 4, for
// the static strings' tags), and FLOSS's own static_strings are not
// used for keys. A template's {format} and {minlen} are filled in; the
// path is always the last argument, after "--", so a sample's name is
// never read as a flag. A {path} anywhere else is refused.
func FLOSSArgs(dialect string, template []string, fi evidence.FormatInfo, path string) ([]string, error) {
	var args []string
	switch {
	case len(template) > 0:
		t := template
		if n := len(t); n > 0 && t[n-1] == "{path}" {
			t = t[:n-1]
			if n := len(t); n > 0 && t[n-1] == "--" {
				t = t[:n-1]
			}
		}
		for _, a := range t {
			if strings.Contains(a, "{path}") {
				return nil, errors.New("the args template may name {path} only as its last argument")
			}
			a = strings.ReplaceAll(a, "{format}", flossFormat(fi))
			a = strings.ReplaceAll(a, "{minlen}", strconv.Itoa(staticOptions.MinLen))
			args = append(args, a)
		}
	case dialect == FLOSSDialectGo:
		args = []string{
			"-j", "-q", "-color", "never",
			"-n", strconv.Itoa(staticOptions.MinLen),
			"-only", "static,stack,tight,decoded,language",
			"-format", flossFormat(fi),
		}
	case dialect == FLOSSDialectV4:
		args = []string{
			"-j", "-q", "--color", "never",
			"-n", strconv.Itoa(staticOptions.MinLen),
			"--string-type", "static", "stack", "tight", "decoded", "language",
			"--format", flossFormat(fi),
		}
	default:
		args = []string{
			"-j", "-q", "--disable-progress", "--color", "never",
			"-n", strconv.Itoa(staticOptions.MinLen),
			"--only", "static", "stack", "tight", "decoded",
			"--format", flossFormat(fi),
		}
	}
	return append(args, "--", path), nil
}

// Run implements engine.Engine.
func (f *FLOSS) Run(ctx context.Context, buf *evidence.Buffer, hints engine.Hints, emit engine.Emit) error {
	r := f.current()
	// Why FLOSS is not started, and what that is in the ledger: an
	// install the analyst named that is missing, or a file over a limit
	// Settings can lift, could have run (Partial); a file it cannot
	// read, or a floss nobody named that is not on PATH, cannot (NA).
	skip, skipState := r.probe.Missing, runlog.Partial
	if r.opts.Optional && r.probe.Path == "" {
		skip, skipState = FLOSSNotInstalled, runlog.NA
	}
	if skip == "" && r.probe.Dialect != FLOSSDialectGo && !flossCover.Covers(hints.Format) {
		// Routed here before the install was probed (Info): the answer
		// the router gives once it is, so the slot says the same of the
		// file whichever came first.
		return &engine.GapError{Gap: evidence.Gap{Engine: r.slot(), Reason: evidence.GapUnsupported, Detail: engine.Describe(hints.Format)}}
	}
	if lim := r.maxSize(); skip == "" && lim > 0 && buf.Size > lim {
		skip = fmt.Sprintf("over %d MiB, FLOSS's limit", lim>>20)
	}
	if skip == "" && hints.Format.Format == format.ELF && r.probe.Dialect == FLOSSDialectV3 {
		skip, skipState = "FLOSS "+r.probe.Version+" has no ELF", runlog.NA
	}
	if skip != "" {
		// Not started: the step says why, and so does the slot's gap (a
		// file the install cannot read is no gap of it). strx's strings
		// are the strings slot's and stand.
		b := engine.Batch{Steps: r.notRun(hints.Format, skipState, skip)}
		if skipState != runlog.NA {
			b.Gap = &evidence.Gap{Engine: r.slot(), Reason: evidence.GapPartial, Detail: "not run: " + skip}
		}
		return emit(b)
	}

	path, cleanup, err := samplePath(buf, hints.Path)
	if err != nil {
		return err
	}
	defer cleanup()

	// Start FLOSS first: it runs for seconds, strx for milliseconds.
	runCtx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	began := time.Now()
	// said sends the install's step as the run ended: state s, why.
	said := func(s runlog.State, why, exit string) error {
		st := r.step(hints.Format, s, why, true)
		st.Exit, st.Elapsed = exit, time.Since(began)
		return emit(engine.Batch{Steps: []runlog.Step{st}})
	}
	proc, err := r.start(runCtx, hints.Format, path)
	if err != nil {
		_ = said(runlog.Failed, "could not be started: "+err.Error(), "")
		return err
	}
	// What strx has, to tell a string only FLOSS found: not emitted here.
	static, err := staticStrings(ctx, buf)
	if err == nil {
		err = emit(engine.Batch{Steps: []runlog.Step{r.step(hints.Format, runlog.Running, "", true)}})
	}
	if err != nil {
		cancel()
		_ = proc.wait()
		return err
	}

	werr := proc.wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case runCtx.Err() != nil:
		why := "timed out after " + r.opts.Timeout.String()
		if err := said(runlog.Partial, why+" (Settings → FLOSS → timeout)", "killed"); err != nil {
			return err
		}
		return emit(engine.Batch{Gap: &evidence.Gap{Engine: r.slot(), Reason: evidence.GapPartial, Detail: why}})
	case werr != nil:
		_ = said(runlog.Failed, strings.TrimPrefix(werr.Error()+proc.stderrTail(), ": "), exitOf(werr))
		return fmt.Errorf("floss: %w%s", werr, proc.stderrTail())
	}
	out := proc.stdout.Bytes()
	if len(bytes.TrimSpace(out)) == 0 {
		// FLOSS exits 0 with no output when the file has no static strings.
		return said(runlog.OK, "no strings to start from: it printed nothing", "0")
	}
	doc, err := ParseFLOSS(out)
	if err != nil {
		_ = said(runlog.Failed, "its output is not FLOSS's JSON: "+err.Error(), "0")
		return err
	}
	var file *obj.File
	if f := hints.Format.Format; f == format.PE || f == format.ELF {
		file, _ = parsers.Parse(buf.Data) // nil: VAs stay in Meta, no spans
	}
	fb, gaps := flossBuild(buf, file, hints.Format, doc, static, r.opts.Name)
	ev := fb.ev
	steps := r.ranSteps(hints.Format, doc, fb.dropped, fb.sDropped)
	if steps[0].Elapsed == 0 {
		steps[0].Elapsed = time.Since(began)
	}
	facts := flossFacts(doc, flossSpace(file, hints.Format.Format == FormatShellcode, doc.Metadata.ImageBase, buf.Size), buf.Size)
	facts.Dialect, facts.Path = r.probe.Dialect, r.probe.Path
	f.remember(buf.ID, facts)
	if err := emitAll(emit, ev); err != nil {
		return err
	}
	for _, g := range gaps {
		if err := emit(engine.Batch{Gap: g}); err != nil {
			return err
		}
	}
	return emit(engine.Batch{Steps: steps})
}

// exitOf is a finished child's exit status as a step says it.
func exitOf(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if c := ee.ExitCode(); c >= 0 {
			return strconv.Itoa(c)
		}
		return ee.Error() // a signal
	}
	return ""
}

// samplePath returns a path holding buf's bytes: the mapped file, or a
// private temporary copy for a derived buffer.
func samplePath(buf *evidence.Buffer, path string) (string, func(), error) {
	if path != "" {
		return path, func() {}, nil
	}
	tf, err := os.CreateTemp("", "staticbench-floss-*.bin")
	if err != nil {
		return "", nil, err
	}
	name := tf.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := tf.Write(buf.Data); err != nil {
		_ = tf.Close()
		cleanup()
		return "", nil, err
	}
	if err := tf.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return name, cleanup, nil
}

// flossProc is a running FLOSS.
type flossProc struct {
	cmd    *exec.Cmd
	stdout *capWriter
	stderr *capWriter
}

func (r flossRun) start(ctx context.Context, fi evidence.FormatInfo, path string) (*flossProc, error) {
	args, err := r.args(fi, path)
	if err != nil {
		return nil, fmt.Errorf("floss: %w", err)
	}
	cmd := exec.CommandContext(ctx, r.probe.Path, args...) //nolint:gosec // the configured floss binary; the dialect's or the analyst's flags, the sample path after "--"
	cmd.Env = flossEnv()
	p := &flossProc{cmd: cmd, stdout: &capWriter{max: r.opts.MaxOutput}, stderr: &capWriter{max: 8 << 10, truncate: true}}
	cmd.Stdout, cmd.Stderr = p.stdout, p.stderr
	setProcessGroup(cmd)
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("floss: %w", err)
	}
	return p, nil
}

// args is the run's command line: the dialect's flags (with -L when
// large files are on) or the install's template. A template carries its
// own flags, and FLOSS-GO has no -L: large_file only lifts the size
// check for them.
func (r flossRun) args(fi evidence.FormatInfo, path string) ([]string, error) {
	args, err := FLOSSArgs(r.probe.Dialect, r.opts.Args, fi, path)
	n := len(args) - 2 // before "--", path
	if err == nil && r.xor() {
		return append(args[:n:n], append([]string{"-xor"}, args[n:]...)...), nil
	}
	if err != nil || !r.opts.LargeFile || len(r.opts.Args) > 0 || r.probe.Dialect == FLOSSDialectGo {
		return args, err
	}
	return append(args[:n:n], append([]string{"-L"}, args[n:]...)...), nil
}

// xor reports whether the run passes -xor: a FLOSS-GO that has the flag,
// run with the dialect's own command line (a template names its flags
// itself, -xor among them if it is wanted).
func (r flossRun) xor() bool {
	return r.probe.Dialect == FLOSSDialectGo && r.probe.Xor && len(r.opts.Args) == 0
}

func (p *flossProc) wait() error { return p.cmd.Wait() }

func (p *flossProc) stderrTail() string {
	s := strings.TrimSpace(p.stderr.String())
	if s == "" {
		return ""
	}
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return ": " + s
}

// errOutputCap is returned when FLOSS writes more than MaxOutput bytes.
var errOutputCap = errors.New("floss: output over the size cap")

// capWriter keeps at most max bytes. Past the cap it fails the write (the
// child then dies of a broken pipe), or with truncate drops the rest. It
// must not embed bytes.Buffer: io.Copy would use the buffer's ReadFrom and
// bypass the cap.
type capWriter struct {
	buf      bytes.Buffer
	max      int64
	truncate bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - int64(w.buf.Len())
	if int64(len(p)) > room {
		if !w.truncate {
			return 0, errOutputCap
		}
		if room > 0 {
			w.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *capWriter) Bytes() []byte  { return w.buf.Bytes() }
func (w *capWriter) String() string { return w.buf.String() }
