// Package engine is the engine pool: the
// adapter contract every engine implements, the router that picks an
// adapter per buffer, the scheduler that runs engine jobs on a bounded
// worker pool, the per-sample result cache, and the pipeline that ties them
// to the event bus.
//
// An adapter only parses and scans bytes; it never touches the UI, the bus
// or the index. Views see its output only as bus.EvidenceBatch messages,
// so they never branch on the engine (CLAUDE.md, architecture invariants).
package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

// Coverage is what an adapter handles. An empty list means any value. Formats
// are evidence.FormatInfo.Format names ("pe", "elf", "macho", "macho-fat",
// "zip", "unknown"); Archs are FormatInfo.Arch names ("x86", "x86_64",
// "arm", "arm64"). An adapter that lists archs does not cover a buffer whose
// arch is unknown.
type Coverage struct {
	Formats []string `json:"formats,omitempty"`
	Archs   []string `json:"archs,omitempty"`
}

// Covers reports whether c includes f.
func (c Coverage) Covers(f evidence.FormatInfo) bool {
	if len(c.Formats) > 0 && !slices.Contains(c.Formats, f.Format) {
		return false
	}
	if len(c.Archs) > 0 && !slices.Contains(c.Archs, f.Arch) {
		return false
	}
	return true
}

// Info identifies an adapter.
type Info struct {
	// Slot is the engine role the adapter fills, shared by every adapter
	// that can stand in for it: "yara-x", "features", "capa", "strings".
	// Gap messages and panels name the slot.
	Slot string `json:"slot"`
	// Name is the implementation ("floss", "strx", "capa"); with Version it
	// is recorded with index rows and keys the result cache, so a swap
	// reindexes and recomputes only what that adapter produced.
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Cover   Coverage `json:"coverage"`
}

// Hints are what the caller knows about a buffer before any engine runs.
type Hints struct {
	Format evidence.FormatInfo
	// Path is the file the buffer was mapped from, or "" for a derived
	// buffer. Subprocess adapters that need a path must write a temporary
	// file when it is empty.
	Path string
	// Pass names adapters the router passes over for this run, as if they
	// were not registered, so a slot goes to the next adapter that covers
	// the buffer. Nothing passes one over today: it was how FLOSS was
	// switched off on open while it shared the strings slot with strx
	// (each FLOSS install has a slot of its own now).
	Pass []string
	// Passed are the adapters the route of this run passed over (the
	// pipeline sets it for the adapter that runs instead): they key the
	// result cache too, and the adapter may say why it stands in.
	Passed []string
}

// Batch is a run of Evidence an adapter emits. A Batch with a Gap marks
// partial coverage (GapPartial); its Evidence, if any, is still valid.
type Batch struct {
	Evidence []evidence.Evidence
	Gap      *evidence.Gap
	// Steps are the run's own records for the ledger (internal/runlog):
	// what only the adapter knows, such as a program's command line and
	// which of its parts gave results. They are cached with the result.
	// A step sent again under the same ID replaces the earlier one.
	Steps []runlog.Step
}

// Emit hands a batch to the pipeline. It returns an error (the run's
// context error) once the run should stop.
type Emit func(Batch) error

// Engine is the adapter contract.
// Run streams Evidence with Spans for buf through emit,
// in as many batches as it likes, and returns when done. It must return
// promptly once ctx is done, must not keep buf.Data after returning, and
// must never write to it. Run is called from scheduler workers, possibly
// for several buffers at once.
type Engine interface {
	Info() Info
	// Config identifies everything besides the adapter version that changes
	// the adapter's output, such as the compiled_hash of the rule sets it
	// scans with (rulesets.Compiled.Hash). It keys the result cache, so it
	// must change whenever the output could. "" when there is none.
	Config() string
	Run(ctx context.Context, buf *evidence.Buffer, hints Hints, emit Emit) error
}

// Report says how far a Run is, through the context it was given: done
// of total units (bytes read, say), total 0 when the end is not known.
// The jobs tray shows it. It is cheap enough to call per
// region; outside a scheduler job it does nothing.
func Report(ctx context.Context, done, total int64) { bus.Report(ctx, done, total) }

// GapError is returned by Run when an adapter finds, after looking at the
// bytes, that it does not cover the buffer after all (an unsupported .NET
// variant, say). The pipeline turns it into a gap batch, not a failure.
type GapError struct{ Gap evidence.Gap }

func (e *GapError) Error() string { return "engine: " + e.Gap.String() }

// AsGap returns the gap of a *GapError in err's chain.
func AsGap(err error) (evidence.Gap, bool) {
	var ge *GapError
	if errors.As(err, &ge) {
		return ge.Gap, true
	}
	return evidence.Gap{}, false
}

// Describe names a format for gap messages: "ARM64 ELF", "x86_64 Mach-O",
// "PE", "unknown format".
func Describe(f evidence.FormatInfo) string {
	var name string
	switch f.Format {
	case "pe":
		name = "PE"
	case "elf":
		name = "ELF"
	case "macho":
		name = "Mach-O"
	case "macho-fat":
		name = "Mach-O universal"
	case "zip":
		name = "ZIP"
	case "", "unknown":
		name = "unknown format"
	default:
		name = f.Format
	}
	switch f.Arch {
	case "":
		return name
	case "x86_64":
		return "x86_64 " + name
	default:
		return strings.ToUpper(f.Arch) + " " + name
	}
}

// validName keeps slots and adapter names usable as cache path components.
func validName(s string) error {
	if s == "" || len(s) > 64 {
		return fmt.Errorf("engine: name %q must be 1..64 bytes", s)
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' && i > 0) {
			return fmt.Errorf("engine: name %q may hold only a-z, 0-9, '-', '_' and '.'", s)
		}
	}
	return nil
}
