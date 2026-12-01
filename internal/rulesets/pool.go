package rulesets

import (
	"context"
	"errors"
	"io"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// ErrPoolClosed is returned by Scan after Close.
var ErrPoolClosed = errors.New("rulesets: scanner pool closed")

// Pool scans with one compiled rule set from many goroutines. Compiled
// Rules are shared; a Scanner is not, so each Scan checks one out for its
// exclusive use and returns it afterwards.
// Up to size idle scanners are kept; extra ones made under a burst are
// destroyed when they come back.
//
// A pool owns the Rules it is given: Close waits for the
// scans in use, destroys the scanners and then the Rules, once. A caller
// never calls Rules.Destroy on rules it gave a pool, and gives one set
// of Rules to one pool.
type Pool struct {
	rules *yara_x.Rules
	opts  PoolOptions
	idle  chan *yara_x.Scanner

	mu     sync.Mutex
	closed bool
	busy   sync.WaitGroup // scanners checked out
	done   sync.Once

	idOnce sync.Once
	id     uint64
}

// NewPool pools scanners over rules. size 0 means GOMAXPROCS; timeout 0
// means no scan timeout (YARA-X rounds timeouts up to whole seconds).
func NewPool(rules *yara_x.Rules, size int, timeout time.Duration) *Pool {
	return NewPoolWith(rules, PoolOptions{Size: size, Timeout: timeout})
}

// PoolOptions configure every scanner of a pool.
type PoolOptions struct {
	Size    int           // idle scanners kept; 0 means GOMAXPROCS
	Timeout time.Duration // per scan; 0 means none (YARA-X rounds up to whole seconds)
	// FastScan turns on YARA-X's fast-scan mode: a pattern is searched
	// only until the rule's result is known, so pattern matches are
	// partial. For corpus passes that need only which rules match.
	FastScan bool
	// MaxMatchesPerPattern caps the matches kept per pattern (0:
	// DefaultMaxMatchesPerPattern).
	MaxMatchesPerPattern int
}

// DefaultMaxMatchesPerPattern is a pool's per-pattern match cap.
// YARA-X's own is 1,000,000: a hostile file that
// repeats one short pattern a million times would hold that many
// matches per pattern in every scan. The most any reader keeps is
// 4,096 (the rules adapter's MaxSpansPerPattern, the rule test's
// reference offsets; scan.trim keeps 8 by default), so 10,000 loses
// nothing anyone shows but a count past 10,000.
const DefaultMaxMatchesPerPattern = 10_000

// NewPoolWith pools scanners configured by o.
func NewPoolWith(rules *yara_x.Rules, o PoolOptions) *Pool {
	if o.Size <= 0 {
		o.Size = runtime.GOMAXPROCS(0)
	}
	return &Pool{rules: rules, opts: o, idle: make(chan *yara_x.Scanner, o.Size)}
}

func (p *Pool) get() (*yara_x.Scanner, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrPoolClosed
	}
	p.busy.Add(1)
	p.mu.Unlock()
	select {
	case s := <-p.idle:
		return s, nil
	default:
	}
	s, err := p.newScanner()
	if err != nil {
		p.busy.Done() // nothing is checked out: Close must not wait for it
		return nil, err
	}
	return s, nil
}

// ErrScanner is returned by Scan when YARA-X cannot make a scanner. The
// C API's yrx_scanner_create fails only on a null rules pointer, so it
// means the pool's Rules were destroyed under it: Rules.Destroy called
// on rules given to a pool, or one set of Rules given to two pools and
// the other one closed.
var ErrScanner = errors.New("rulesets: cannot create a YARA-X scanner (the pool's rules were destroyed)")

// newScanner makes and configures a scanner. The binding panics when
// yrx_scanner_create fails; that panic is the pool's error here, so a
// get that counted itself busy always undoes it (a lost busy.Done is a
// Close that never returns).
func (p *Pool) newScanner() (s *yara_x.Scanner, err error) {
	defer func() {
		if r := recover(); r != nil {
			s, err = nil, ErrScanner
		}
	}()
	s = yara_x.NewScanner(p.rules)
	if p.opts.Timeout > 0 {
		s.SetTimeout(p.opts.Timeout)
	}
	if p.opts.FastScan {
		s.FastScan(true)
	}
	if p.opts.MaxMatchesPerPattern > 0 {
		s.MaxMatchesPerPattern(p.opts.MaxMatchesPerPattern)
	} else {
		s.MaxMatchesPerPattern(DefaultMaxMatchesPerPattern)
	}
	return s, nil
}

func (p *Pool) put(s *yara_x.Scanner) {
	defer p.busy.Done()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		select {
		case p.idle <- s:
			return
		default:
		}
	}
	s.Destroy()
}

// ErrTimeout is the error of a scan that hit the pool's timeout.
var ErrTimeout = yara_x.ErrTimeout

// Scan scans data and returns the matching rules. A cancelled ctx stops a
// scan from starting; a running YARA-X scan stops only at its timeout,
// with ErrTimeout.
func (p *Pool) Scan(ctx context.Context, data []byte) ([]*yara_x.Rule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := p.get()
	if err != nil {
		return nil, err
	}
	defer p.put(s)
	res, err := s.Scan(data)
	if err != nil {
		return nil, err
	}
	return res.MatchingRules(), nil
}

// ScanNames scans data like Scan and returns the matching rules' names
// (rule profiles: no pattern offsets are copied out).
func (p *Pool) ScanNames(ctx context.Context, data []byte) ([]string, error) {
	rules, err := p.Scan(ctx, data)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.Identifier()
	}
	return out, nil
}

// Match is one matching rule with the offsets of its pattern matches, in
// plain Go values detached from the YARA-X binding.
type Match struct {
	Namespace string // the rule set
	Rule      string
	Tags      []string
	Meta      []MetaValue // in declaration order; identifiers may repeat
	Patterns  []PatternMatch
}

// MetaValue is one meta entry. Value is int64, float64, bool, string or
// []byte.
type MetaValue struct {
	Name  string
	Value any
}

// PatternMatch is a pattern ($s1) that matched, with every match YARA-X
// reported for it (up to its per-pattern limit). Patterns that did not
// match are left out.
type PatternMatch struct {
	ID      string
	Matches []Hit
}

// Hit is one match of a pattern. Xor is the key of an xor-modified match,
// or -1.
type Hit struct {
	Offset, Length int64
	Xor            int
}

// ScanMatches scans data like Scan and returns each matching rule with its
// meta, tags and pattern match offsets.
func (p *Pool) ScanMatches(ctx context.Context, data []byte) ([]Match, error) {
	rules, err := p.Scan(ctx, data)
	if err != nil {
		return nil, err
	}
	out := make([]Match, 0, len(rules))
	for _, r := range rules {
		m := Match{Namespace: r.Namespace(), Rule: r.Identifier(), Tags: r.Tags()}
		for _, md := range r.Metadata() {
			m.Meta = append(m.Meta, MetaValue{Name: md.Identifier(), Value: md.Value()})
		}
		for _, pt := range r.Patterns() {
			ms := pt.Matches()
			if len(ms) == 0 {
				continue
			}
			pm := PatternMatch{ID: pt.Identifier(), Matches: make([]Hit, len(ms))}
			for i, h := range ms {
				x := -1
				if k, ok := h.XorKey(); ok {
					x = int(k)
				}
				pm.Matches[i] = Hit{Offset: clampI64(h.Offset()), Length: clampI64(h.Length()), Xor: x}
			}
			m.Patterns = append(m.Patterns, pm)
		}
		out = append(out, m)
	}
	return out, nil
}

func clampI64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// CloseLater stops new scans at once and closes the pool (Close) on its
// own goroutine: for a set replaced while a scan may still use it.
func (p *Pool) CloseLater() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	go p.Close()
}

// Close stops new scans, waits for the scans in use (a running YARA-X
// scan stops only at its timeout), destroys the scanners and then the
// pool's Rules. It is safe to call more than once and from more than one
// goroutine; every call returns once the Rules are destroyed.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.busy.Wait() // a scanner that comes back now is destroyed by put
	p.done.Do(func() {
		for {
			select {
			case s := <-p.idle:
				s.Destroy()
				continue
			default:
			}
			break
		}
		if p.rules != nil {
			p.rules.Destroy()
		}
	})
}

// poolIDs numbers pools for the scan worker (internal/worker), which
// loads each pool's rules once and knows them by this number.
var poolIDs atomic.Uint64

// ID is the pool's number, unique in the process.
func (p *Pool) ID() uint64 {
	p.idOnce.Do(func() { p.id = poolIDs.Add(1) })
	return p.id
}

// Options are what the pool's scanners are configured with.
func (p *Pool) Options() PoolOptions { return p.opts }

// WriteRules writes the pool's compiled rules in YARA-X's serialized
// form (the .yrx cache's): the scan worker reads them back with
// ReadRules and scans with them as this pool would. It fails once the
// pool is closed.
func (p *Pool) WriteRules(w io.Writer) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrPoolClosed
	}
	p.busy.Add(1) // Close waits for it, as for a scan
	p.mu.Unlock()
	defer p.busy.Done()
	_, err := p.rules.WriteTo(w)
	return err
}

// ReadRules reads rules WriteRules wrote (or a .yrx cache entry), and
// refuses any that import a module that is not approved: the scan worker
// compiles nothing, so this is its check.
func ReadRules(r io.Reader) (*yara_x.Rules, error) {
	rules, err := yara_x.ReadFrom(r)
	if err != nil {
		return nil, err
	}
	if err := checkImports("compiled rules", rules); err != nil {
		rules.Destroy()
		return nil, err
	}
	return rules, nil
}

// FileScan is one scan of a stored file with a pool's rules somewhere
// other than this process: in the scan worker (internal/worker).
type FileScan struct {
	Path      string
	Guard     *Guard // the file is scanned only when it admits it; nil: always
	Keep      int    // matches kept per pattern; 0: all
	NamesOnly bool   // the matching rules' names only (ScanNames)
}

// FileResult is a FileScan's outcome.
type FileResult struct {
	Matches []Match
	Names   []string
	Elapsed time.Duration // the scan's own time, measured where it ran
	Skipped bool          // the guard did not admit the file
}

// FileScanner scans files out of process. An error is ErrTimeout for a
// scan that hit the pool's timeout, the open's error (a missing file),
// or the worker's fault (it crashed or was killed on the file).
type FileScanner interface {
	ScanFile(ctx context.Context, p *Pool, f FileScan) (FileResult, error)
}
