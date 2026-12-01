// Package yarax holds the YARA-X engine adapters.
//
// This file defines the ModuleOutput adapter: it returns what each YARA-X
// module (pe, elf, macho, dotnet, dex, lnk) reports about a file, as a
// generic tree that the features adapter flattens into
// dotted feature paths.
//
// Two implementations sit behind it:
//
//   - capi: the yara-x C API fork with yrx_scanner_iter_module_outputs,
//     protobuf bytes decoded in-process. Built only with the yrx_fork tag,
//     against the fork's C library.
//   - dump: `yr dump --output-format json` as a subprocess. Works with any
//     stock yr 1.23.x.
//
// Both return the same Tree for the same file; TestCAPIMatchesDump pins it.
package yarax

import (
	"context"
	"errors"
)

// Version is the YARA-X release the Go binding, the C library and yr are
// pinned to. Keep it equal to the github.com/VirusTotal/yara-x/go version
// in go.mod.
const Version = "1.25.0"

// FeatureModules are the modules whose output becomes KindFeature evidence.
// Modules without output of their own (math, hash, string, time, console)
// or that need caller-provided data (cuckoo, vt) are left out.
var FeatureModules = []string{"pe", "elf", "macho", "dotnet", "dex", "lnk"}

// Tree is one module's output: a decoded protobuf message. Values are
// int64, float64, bool, string, []byte (proto bytes fields), Tree (nested
// message) or []any (repeated field). Unset optional fields are absent.
// Enum values are their names ("MACHINE_AMD64"), as yr dump prints them,
// or the int64 number when the enum has no name for it. A map field
// (pe.version_info, the only one in the feature modules) is a Tree keyed by
// the map's keys.
type Tree map[string]any

// Output is the output of one module for one file.
type Output struct {
	Module string // import name, e.g. "pe"
	Tree   Tree
}

// Input is a file to analyze. Data is the mmapped buffer; Path is the file
// it came from, or "" for a derived buffer (the dump adapter then writes
// Data to a temporary file; capi needs only Data).
type Input struct {
	Data []byte
	Path string
}

// ModuleOutput is the adapter contract.
type ModuleOutput interface {
	// Name identifies the implementation ("capi" or "dump"); it is recorded
	// with index rows so a swap reindexes only what it produced.
	Name() string
	// Outputs returns one Output per feature module that produced output,
	// sorted by module name. A module that does not recognize the file
	// (pe on an ELF) produces no Output, or an Output with only its
	// is_<format> flag set to false.
	Outputs(ctx context.Context, in Input) ([]Output, error)
}

// ScanTimeout bounds one in-process module scan (the fork's CAPI), as
// DumpTimeout bounds a yr dump run.
const ScanTimeout = DumpTimeout

// ErrScanTimeout is a module scan that ran past ScanTimeout.
var ErrScanTimeout = errors.New("yarax: module scan timed out")

// ErrForkNotBuilt is returned by NewCAPI when staticbench was built without
// the yrx_fork tag.
var ErrForkNotBuilt = errors.New("yarax: built without the yrx_fork tag; module outputs come from yr dump")

// New returns the capi adapter when available, else the dump adapter using
// yr from PATH.
func New() (ModuleOutput, error) {
	if m, err := NewCAPI(); err == nil {
		return m, nil
	} else if !errors.Is(err, ErrForkNotBuilt) {
		return nil, err
	}
	return NewDump("")
}

// driverSource is the rule set the capi adapter compiles: it imports every
// feature module so each runs, and matches nothing.
func driverSource() string {
	s := ""
	for _, m := range FeatureModules {
		s += "import \"" + m + "\"\n"
	}
	return s + "rule _staticbench_module_driver { condition: false }\n"
}

// MissingFeatureModules lists the FeatureModules that a rule set importing
// imports does not run. A scan runs every imported module whether or not a
// rule uses it (the capi driver's own rule never matches and still gets
// outputs), so a features pass that reuses the prod scan only needs a
// driver for these. With the default prelude they are dex and lnk.
func MissingFeatureModules(imports []string) []string {
	have := map[string]bool{}
	for _, m := range imports {
		have[m] = true
	}
	var out []string
	for _, m := range FeatureModules {
		if !have[m] {
			out = append(out, m)
		}
	}
	return out
}
