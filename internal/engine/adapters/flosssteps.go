package adapters

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

// The strings slot's ledger steps: what only the
// adapter knows of a run. They go out through engine.Batch and are
// cached with the result, so a replay still says how FLOSS was run.
const (
	// StepStrx is the native extractor's step. StepFLOSS leads a FLOSS
	// install's (FLOSSStep), and is the step of a pool with no install.
	StepStrx  = "strings.strx"
	StepFLOSS = "strings.floss"
)

// FLOSSStep is the step of the install whose source is source:
// "strings.floss.<install>". Its parts are that + "." + a FLOSSParts
// name. A source holds no dot, so no install's step is another's part.
func FLOSSStep(source string) string { return StepFLOSS + "." + source }

// FLOSSStepSource is the install a step ID belongs to (the install's own
// step, one of its parts, or a row under them, ".cmd"); false when id is
// no install's.
func FLOSSStepSource(id string) (string, bool) {
	rest, ok := strings.CutPrefix(id, StepFLOSS+".")
	if !ok || rest == "" {
		return "", false
	}
	src, _, _ := strings.Cut(rest, ".")
	return src, true
}

// FLOSSParts are the parts of a FLOSS run, in the order they are listed.
func FLOSSParts() []string {
	return []string{StringStatic, StringStack, StringTight, StringDecoded, "language", "xor"}
}

// SamplePlaceholder stands for the sample's path in a step's command
// line: the path is the analyst's, not part of how the program was run.
const SamplePlaceholder = "<sample>"

// strxStep is the static phase's step: it ran over the whole buffer.
func strxStep(set *stringSet) runlog.Step {
	n := len(set.us) + set.Len()
	return runlog.Step{
		ID: StepStrx, Group: runlog.GroupStrings, Label: "strx", State: runlog.OK,
		Impl: "strx", Version: StrxVersion, Count: n, Counted: true, Unit: "strings",
		Why:  fmt.Sprintf("every run of %d+ characters: ASCII, UTF-16LE, UTF-8", staticOptions.MinLen),
		Link: &runlog.Link{View: "strings", Source: "strx"},
	}
}

// slot is the install's slot, and stepID its step.
func (r flossRun) slot() string   { return FLOSSSlot(r.opts.Name) }
func (r flossRun) stepID() string { return FLOSSStep(r.opts.Name) }

// step is the install's step in state s, with its command line for fi
// when it has one (run true: the program was started).
func (r flossRun) step(fi evidence.FormatInfo, s runlog.State, why string, ran bool) runlog.Step {
	st := runlog.Step{
		ID: r.stepID(), Group: runlog.GroupStrings, Label: r.opts.Name, State: s, Why: why,
		Impl: cmp.Or(r.probe.Dialect, "floss"), Version: r.probe.Version,
		Link: &runlog.Link{View: "strings", Source: r.opts.Name},
	}
	if r.probe.Version == "none" {
		st.Version = ""
	}
	if !ran || r.probe.Path == "" {
		return st
	}
	if args, err := r.args(fi, SamplePlaceholder); err == nil {
		st.Cmd = append([]string{r.probe.Path}, args...)
	}
	st.Env = slices.Clone(flossEnvSet)
	for _, d := range flossEnvDenied {
		if !slices.ContainsFunc(flossEnvSet, func(kv string) bool { return strings.HasPrefix(kv, d+"=") }) {
			st.Env = append(st.Env, "unset "+d)
		}
	}
	return st
}

// staticPart is the static part's step: FLOSS lists a static string once
// for each place it is at, so its count is places, not strings.
func staticPart(s runlog.Step) runlog.Step {
	s.Unit = "places"
	return s
}

func secs(t float64) time.Duration { return time.Duration(t * float64(time.Second)) }

// notRun are the steps of a FLOSS that was not started: the install's,
// in state s with why, and no parts.
func (r flossRun) notRun(fi evidence.FormatInfo, s runlog.State, why string) []runlog.Step {
	return []runlog.Step{r.step(fi, s, why, false)}
}

// NoFLOSSStep is the FLOSS step of a router with no FLOSS install at all
// (every install switched off, a strings-only pool).
func NoFLOSSStep(why string) runlog.Step {
	return runlog.Step{ID: StepFLOSS, Group: runlog.GroupStrings, Label: "FLOSS", State: runlog.Partial, Impl: "floss", Why: why}
}

// ranSteps are the steps of a FLOSS run that gave a document: the
// install's and one per part, from what the document says was enabled
// and holds. dropped and sDropped are the strings the caps cut.
func (r flossRun) ranSteps(fi evidence.FormatInfo, doc *FLOSSDoc, dropped, sDropped int) []runlog.Step {
	a := doc.Analysis
	lang := ""
	if l := doc.Metadata.Language; l != "" && l != "unknown" {
		lang = flossName(l)
	}
	skipped := "FLOSS skipped it"
	if lang != "" {
		skipped += " for " + lang
	}
	part := func(name string, n int, on bool, why string) runlog.Step {
		s := runlog.Step{
			ID: r.stepID() + "." + name, Parent: r.stepID(), Group: runlog.GroupStrings, Label: name,
			State: runlog.OK, Count: n, Counted: true, Unit: "strings",
		}
		if !on {
			s.State, s.Why = runlog.Partial, why
			if n == 0 {
				s.Counted = false
			}
		}
		return s
	}
	parts := []runlog.Step{
		// A FLOSS that lists static strings ran the pass, whatever its flag says.
		staticPart(part(StringStatic, len(doc.Strings.Static), a.EnableStatic || len(doc.Strings.Static) > 0, skipped)),
		part(StringStack, len(doc.Strings.Stack), a.EnableStack, skipped),
		part(StringTight, len(doc.Strings.Tight), a.EnableTight, skipped),
		part(StringDecoded, len(doc.Strings.Decoded), a.EnableDecoded, skipped),
	}
	langStep := part("language", len(doc.Strings.Language), true, "")
	switch {
	case r.probe.Dialect == FLOSSDialectV3 && len(r.opts.Args) == 0:
		langStep.State, langStep.Counted = runlog.NA, false
		langStep.Why = "FLOSS 3 has no Go or Rust strings pass"
	case lang == "":
		langStep.Why = "not a Go or Rust file, as FLOSS reads it"
	default:
		langStep.Why = strings.TrimSpace(lang + " " + flossName(doc.Metadata.LanguageVersion))
	}
	parts = append(parts, langStep)
	xor := part("xor", len(doc.Flogg.XorStrings), true, "")
	switch {
	case r.probe.Dialect != FLOSSDialectGo:
		xor.State, xor.Counted, xor.Why = runlog.NA, false, "flogg's pass; FLOSS has none"
	case len(r.opts.Args) > 0:
		xor.Why = "as the install's own arguments ask"
		if len(doc.Flogg.XorStrings) == 0 && !slices.Contains(r.opts.Args, "-xor") {
			xor.State, xor.Counted, xor.Why = runlog.Partial, false, "the install's arguments do not pass -xor"
		}
	case !r.probe.Xor:
		xor.State, xor.Counted, xor.Why = runlog.Partial, false, "this flogg has no -xor: a newer one scans for XOR-encoded strings"
	}
	parts = append(parts, xor)

	state, why := runlog.OK, ""
	var whys []string
	for _, p := range parts {
		if p.State == runlog.Partial {
			state = runlog.Partial
			whys = append(whys, p.Label+": "+p.Why)
		}
	}
	if dropped > 0 {
		state = runlog.Partial
		whys = append(whys, fmt.Sprintf("strings capped at %d (%d dropped)", MaxFLOSSStrings, dropped))
	}
	if sDropped > 0 {
		state = runlog.Partial
		whys = append(whys, fmt.Sprintf("static strings capped at %d (%d dropped)", MaxFLOSSStatic, sDropped))
	}
	why = strings.Join(whys, "; ")
	top := r.step(fi, state, why, true)
	top.Exit = "0"
	// The version the document states, as the probe writes one ("v4.0.0"
	// is "4.0.0").
	if v := strings.TrimPrefix(flossName(doc.Metadata.Version), "v"); v != "" && v != "unknown" {
		top.Version = v
	}
	if t := doc.Metadata.Runtime.Total; t > 0 {
		top.Elapsed = secs(t)
	}
	n := 0
	for _, p := range parts {
		n += p.Count
	}
	top.Count, top.Counted, top.Unit = n, true, "strings"
	return append([]runlog.Step{top}, parts...)
}

// modulesOff is the features gap of a pool with no YARA-X module outputs.
const modulesOff = "YARA-X modules unavailable, native parsers only"

// FeatureGaps divides the features slot's gaps: whether YARA-X's module
// outputs were not read at all, and the rest (caps, values too long for
// a key), each as the adapter said it.
func FeatureGaps(gaps []evidence.Gap) (noModules bool, rest []string) {
	for _, g := range gaps {
		for _, d := range strings.Split(g.Detail, "; ") {
			switch d {
			case "":
			case modulesOff:
				noModules = true
			default:
				rest = append(rest, d)
			}
		}
	}
	return noModules, rest
}

// ModulesError is the YARA-X modules' own failure in a features run's
// error, "" when err is not that (the run failed as a whole, or not at
// all). The native features were sent before it and stand.
func ModulesError(err error) string {
	if err == nil {
		return ""
	}
	if m, ok := strings.CutPrefix(err.Error(), modulesErrPrefix); ok {
		return strings.Join(strings.Fields(m), " ")
	}
	return ""
}

const modulesErrPrefix = "features: YARA-X modules: "
