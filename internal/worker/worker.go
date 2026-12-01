// Package worker is the scan worker (ADR 0005): the
// batch commands parse and scan hostile samples in a supervised child
// process, `staticbench worker`, so that what Go cannot contain (a fault
// inside YARA-X's C and Rust code, a SIGBUS on a mapping, a hang no
// context reaches, memory that runs away) costs one sample, not the run.
//
// The child is started through internal/plugin's supervisor (plugin.Start
// with a Program of staticbench's own): its own process group, JSON-RPC
// over stdio (internal/rpc), the polled memory limit, and a kill when a
// call outlives the sample's deadline. On macOS it runs under a
// deny-default sandbox-exec profile (no network, no file but its
// temporary folder, the binary and the system's libraries, no program
// but itself and yr); on
// Linux it sets rlimits and PR_SET_NO_NEW_PRIVS on itself before it
// reads anything. Both set rlimits for core files, descriptors and file
// size.
//
// The worker is never given a path. The host opens each sample itself,
// read-only with O_NOFOLLOW (buffer.OpenFile), and sends the descriptor
// over a unix socket (SCM_RIGHTS) that the child was given at its start
// as its one extra file (fd 3); the child maps what it receives. Rules
// travel the same way: a pool's compiled rules in their serialized (.yrx)
// form, loaded once per worker and kept by the pool's number.
//
// The methods:
//
//	parse       sniff a sample's format (ingest, analyze)
//	analyze     one engine run over a sample (yara-x, features): Evidence batches
//	scan        one rule scan over a sample (rule test, rule profile): matches
//	rules.load  load a pool's rules
//	rules.drop  forget them
//
// Evidence and matches come back gob-encoded inside the JSON answer: a
// sample's strings are bytes, and JSON would replace invalid UTF-8.
package worker

import (
	"bytes"
	"encoding/gob"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/rulesets"
)

// Name is the worker's name to the supervisor (its messages say "plugin
// worker" nowhere: Fault rewords them).
const Name = "worker"

// Kind is the worker's kind in the handshake. It is not a plugin kind: a
// manifest cannot declare it (plugin.Kinds).
const Kind plugin.Kind = "worker"

// SubCommand is the hidden staticbench subcommand that serves.
const SubCommand = "worker"

// sockFD is the descriptor the child finds the unix socket on: its first
// extra file.
const sockFD = 3

// MaxMessage is the largest answer: one engine run's Evidence for one
// sample.
const MaxMessage = 256 << 20

type parseParams struct {
	FD uint64 `json:"fd"` // the token of the descriptor sent before the call
}

type parseResult struct {
	Format evidence.FormatInfo `json:"format"`
	Size   int64               `json:"size"`
}

type featuresSpec struct {
	Modules bool                    `json:"modules"`
	Options adapters.FeatureOptions `json:"options"`
}

type analyzeParams struct {
	FD     uint64              `json:"fd"`
	ID     evidence.BufferID   `json:"id"`
	Format evidence.FormatInfo `json:"format"`
	// TimeoutMS is the sample's deadline inside the worker; the host
	// kills the worker a grace later.
	TimeoutMS int64 `json:"timeout_ms"`
	// Rules is a yara-x run: the pools' numbers, one batch each, in order.
	Rules []uint64 `json:"rules,omitempty"`
	// Features is a features run.
	Features *featuresSpec `json:"features,omitempty"`
}

type analyzeResult struct {
	Batches []byte        `json:"batches,omitempty"` // gob []engine.Batch
	Gap     *evidence.Gap `json:"gap,omitempty"`     // the run ended with a *engine.GapError
	Err     string        `json:"err,omitempty"`     // the run's own error
}

type rulesLoadParams struct {
	ID   uint64          `json:"id"`
	FD   uint64          `json:"fd"`
	Size int64           `json:"size"`
	Opts wirePoolOptions `json:"opts"`
}

type wirePoolOptions struct {
	TimeoutMS  int64 `json:"timeout_ms"`
	FastScan   bool  `json:"fast_scan,omitempty"`
	MaxMatches int   `json:"max_matches,omitempty"`
}

type rulesDropParams struct {
	ID uint64 `json:"id"`
}

type scanParams struct {
	FD        uint64          `json:"fd"`
	Rules     uint64          `json:"rules"`
	Guard     *rulesets.Guard `json:"guard,omitempty"`
	Keep      int             `json:"keep,omitempty"`
	NamesOnly bool            `json:"names_only,omitempty"`
	TimeoutMS int64           `json:"timeout_ms"`
}

type scanResult struct {
	Matches   []byte   `json:"matches,omitempty"` // gob []rulesets.Match
	Names     []string `json:"names,omitempty"`
	ElapsedNS int64    `json:"elapsed_ns"`
	Skipped   bool     `json:"skipped,omitempty"`
	Timeout   bool     `json:"timeout,omitempty"`
	Err       string   `json:"err,omitempty"`
}

func poolOptions(o rulesets.PoolOptions) wirePoolOptions {
	return wirePoolOptions{TimeoutMS: o.Timeout.Milliseconds(), FastScan: o.FastScan, MaxMatches: o.MaxMatchesPerPattern}
}

func (w wirePoolOptions) options() rulesets.PoolOptions {
	return rulesets.PoolOptions{Size: 1, Timeout: time.Duration(w.TimeoutMS) * time.Millisecond, FastScan: w.FastScan, MaxMatchesPerPattern: w.MaxMatches}
}

func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func decode(b []byte, v any) error {
	if len(b) == 0 {
		return nil
	}
	return gob.NewDecoder(bytes.NewReader(b)).Decode(v)
}

// The batch types go through gob as they are.
var _ = []engine.Batch(nil)
