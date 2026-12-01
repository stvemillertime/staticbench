// Package transform holds the built-in transforms:
// pure functions from bytes to bytes with the common
// signature func([]byte, Params) ([]byte, error). A recipe (package
// derive) chains them.
//
// A transform never writes to its input (it may be a read-only mapping
// of a sample) and never runs, loads or emulates anything: it only
// computes. Every transform whose output can be larger than its input is
// capped at MaxOutput.
package transform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// MaxOutput caps a transform's output, so a decompression bomb costs an
// error and not the machine. Tests lower it.
var MaxOutput = 256 << 20

var (
	// ErrTooLarge: the output would be over MaxOutput.
	ErrTooLarge = errors.New("output is over the size cap")
	// ErrParam: a parameter is missing or has a value the transform cannot
	// use.
	ErrParam = errors.New("bad parameter")
	// ErrInput: the input is not what the transform decodes.
	ErrInput = errors.New("bad input")
)

// Kind is what a parameter holds.
type Kind uint8

const (
	// Bytes is a byte string: a key, an IV, an alphabet. In a recipe it is
	// written 0x… (hex digits in file order), "text" or @offset+len.
	Bytes Kind = iota
	// Int is a number, decimal or 0x hex.
	Int
	// Word is one of a fixed set of names (a mode).
	Word
	// Float is a number with a fraction, written 0.5 or 1e-3. No built-in
	// takes one; a plugin transform's "float" parameter does.
	Float
)

// Param describes one parameter. Parameters are positional in the order
// a Spec lists them, or named.
type Param struct {
	Name     string
	Kind     Kind
	Required bool
	Values   []string // a Word's names; the first is the default
	Help     string
}

// Value is one resolved parameter: B for Bytes, N for Int, W for Word,
// F for Float.
type Value struct {
	B []byte
	N int64
	W string
	F float64
}

// Params are a call's resolved parameters, by name. A parameter that was
// not given is absent.
type Params map[string]Value

// Func is the common transform signature.
type Func func(in []byte, p Params) ([]byte, error)

// CtxFunc is a streaming transform's (the decompressors'): it stops when
// ctx ends, every StreamCheck bytes of output.
type CtxFunc func(ctx context.Context, in []byte, p Params) ([]byte, error)

// StreamCheck is how much a streaming transform makes between two looks
// at its ctx.
const StreamCheck = 4 << 20

// Spec is one transform.
type Spec struct {
	Name   string
	Help   string
	Params []Param
	Fn     Func
	// FnCtx is Fn that stops when its ctx ends, for a transform that
	// streams (nil for the others, which are bounded by their input).
	// A recipe step calls it through Apply.
	FnCtx CtxFunc
	// Expands marks a transform whose output can be much larger than its
	// input (the decompressors): it is capped at MaxOutput and fuzzed.
	Expands bool
}

// Apply runs the transform: FnCtx when it has one, else Fn after a look
// at ctx.
func (s *Spec) Apply(ctx context.Context, in []byte, p Params) ([]byte, error) {
	if s.FnCtx != nil {
		return s.FnCtx(ctx, in, p)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Fn(in, p)
}

// streaming is s with fn as its FnCtx and, for the callers with no ctx
// (a parser decoding a stream it holds), as its Fn.
func streaming(s Spec, fn CtxFunc) Spec {
	s.FnCtx = fn
	s.Fn = func(in []byte, p Params) ([]byte, error) { return fn(context.Background(), in, p) }
	return s
}

// Param looks a parameter up by name.
func (s *Spec) Param(name string) (Param, bool) {
	for _, p := range s.Params {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// Usage is the transform's signature: "rc4(key)", "aes(key, iv?, mode?)".
func (s *Spec) Usage() string {
	if len(s.Params) == 0 {
		return s.Name
	}
	parts := make([]string, len(s.Params))
	for i, p := range s.Params {
		parts[i] = p.Name
		if !p.Required {
			parts[i] += "?"
		}
	}
	return s.Name + "(" + strings.Join(parts, ", ") + ")"
}

var (
	specs  []*Spec
	byName = map[string]*Spec{}
)

// The table, in the order the editor lists it.
func init() {
	registerCrypto()
	registerEncode()
	registerCompress()
	registerFilters()
	registerLZ()
	registerPE()
	registerArchive()
	registerDoc()
}

func register(list ...Spec) {
	for i := range list {
		s := &list[i]
		if s.Name == "" || s.Fn == nil || byName[s.Name] != nil {
			panic("transform: bad or duplicate spec " + s.Name)
		}
		specs = append(specs, s)
		byName[s.Name] = s
	}
}

// PluginPrefix starts the name of a transform a plugin adds:
// "plugin.<name>".
const PluginPrefix = "plugin."

// The plugin transforms: the ones that are switched on, set as a whole
// by the package that runs them (internal/plugin/xform). The built-in
// table never changes after init; this one does, while recipes are
// parsed and run, so it is behind a lock.
var (
	plugMu   sync.RWMutex
	plugins  []*Spec
	plugName = map[string]*Spec{}
)

// SetPlugins replaces the plugin transforms with list. Each is named
// "plugin.<name>" and has an Fn. A recipe parsed before the change keeps
// the Spec it found; whether that still runs is its Fn's to say.
func SetPlugins(list []*Spec) error {
	names := make(map[string]*Spec, len(list))
	for _, s := range list {
		switch {
		case s == nil || s.Fn == nil || len(s.Name) <= len(PluginPrefix) || !strings.HasPrefix(s.Name, PluginPrefix):
			return fmt.Errorf("transform: a plugin transform is named %s<name> and has a function", PluginPrefix)
		case names[s.Name] != nil:
			return fmt.Errorf("transform: %s is there twice", s.Name)
		}
		names[s.Name] = s
	}
	plugMu.Lock()
	plugins, plugName = slices.Clone(list), names
	plugMu.Unlock()
	return nil
}

// Plugins lists the plugin transforms that are on, in the order they
// were set.
func Plugins() []*Spec {
	plugMu.RLock()
	defer plugMu.RUnlock()
	return slices.Clone(plugins)
}

// Lookup finds a transform by name: a built-in, or a plugin's that is
// switched on.
func Lookup(name string) (*Spec, bool) {
	if s, ok := byName[name]; ok {
		return s, true
	}
	if !strings.HasPrefix(name, PluginPrefix) {
		return nil, false
	}
	plugMu.RLock()
	defer plugMu.RUnlock()
	s, ok := plugName[name]
	return s, ok
}

// All lists the transforms: the built-ins in table order, then the
// plugins'.
func All() []*Spec { return append(slices.Clone(specs), Plugins()...) }

// Names lists the transform names in the order of All.
func Names() []string {
	all := All()
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.Name
	}
	return out
}

// --- helpers ---

func paramErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrParam, fmt.Sprintf(format, args...))
}

func inputErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInput, fmt.Sprintf(format, args...))
}

// num is an Int parameter, or def when it was not given.
func (p Params) num(name string, def int64) int64 {
	if v, ok := p[name]; ok {
		return v.N
	}
	return def
}

// word is a Word parameter, or def when it was not given.
func (p Params) word(name, def string) string {
	if v, ok := p[name]; ok && v.W != "" {
		return v.W
	}
	return def
}

// key is a required, non-empty Bytes parameter.
func (p Params) key(name string) ([]byte, error) {
	v, ok := p[name]
	if !ok || len(v.B) == 0 {
		return nil, paramErr("%s is needed and cannot be empty", name)
	}
	return v.B, nil
}

// readCapped reads all of r, failing with ErrTooLarge past MaxOutput.
func readCapped(ctx context.Context, r io.Reader) ([]byte, error) {
	out, err := readAll(ctx, r)
	if len(out) > MaxOutput {
		return nil, ErrTooLarge
	}
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	return out, nil
}

// readAll is io.ReadAll of at most MaxOutput+1 bytes of r that stops
// when ctx ends, looked at every StreamCheck bytes: a decompression that
// is slow by design (a bzip2 bomb of tiny blocks) ends at the deadline,
// not at the cap.
func readAll(ctx context.Context, r io.Reader) ([]byte, error) {
	lr := io.LimitReader(r, int64(MaxOutput)+1)
	if ctx.Done() == nil {
		return io.ReadAll(lr)
	}
	out := make([]byte, 0, 512)
	next := StreamCheck
	for {
		if len(out) == cap(out) {
			out = append(out, 0)[:len(out)]
		}
		n, err := lr.Read(out[len(out):cap(out)])
		out = out[:len(out)+n]
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if len(out) >= next {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			next = len(out) + StreamCheck
		}
	}
}

// copyBack appends n bytes starting dist back from the end of dst, byte
// by byte so an overlapping match repeats (every LZ77 format here).
func copyBack(dst []byte, dist, n int) ([]byte, error) {
	if dist <= 0 || dist > len(dst) {
		return nil, inputErr("a match reaches %d bytes back with %d decoded", dist, len(dst))
	}
	if n < 0 || len(dst)+n > MaxOutput {
		return nil, ErrTooLarge
	}
	for ; n > 0; n-- {
		dst = append(dst, dst[len(dst)-dist])
	}
	return dst, nil
}

var errTruncated = fmt.Errorf("%w: the data ends in the middle of the stream", ErrInput)
