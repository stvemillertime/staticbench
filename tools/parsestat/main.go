// Command parsestat runs the native parsers (internal/parsers.Any, what
// the features adapter and Structure run) over files and reports, for
// each, what parsing it cost against its size: the bytes allocated, the
// time, and the size of what the parser made (the obj.File as JSON),
// with the counts of features, regions, anomalies and parts. It is how
// the hostile-parse work found the files whose malformed tables made the
// parsers do far more work than their bytes justify (one was a 353
// KB PE whose resource directory points at its .rdata made 15,554
// resources and 700 MB of labels).
//
// Files are mapped read-only (buffer.Open) and parsed, never executed.
// Paths are read from stdin, one per line, and parsed one at a time, so
// each file's allocation count is its own; run several processes over
// parts of a list to go faster. A parser panic is reported as the
// file's error, and the run goes on.
//
//	find ~/.staticbench/store -type f | go run ./tools/parsestat > stat.tsv
//
// Each line is tab-separated: sha256-or-path, size, format, out bytes,
// alloc bytes, ms, features, regions, anomalies, parts, the tables the
// parser capped (obj.File.Capped: "output" when it made its MaxCost), error.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
)

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer func() { _ = out.Flush() }()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<16), 1<<20)
	for in.Scan() {
		p := strings.TrimSpace(in.Text())
		if p == "" {
			continue
		}
		fmt.Fprintln(out, stat(p))
	}
}

type row struct {
	name                   string
	size                   int64
	format                 string
	out, alloc             uint64
	ms                     float64
	feat, reg, anom, parts int
	capped                 string
	err                    string
}

func (r row) String() string {
	return fmt.Sprintf("%s\t%d\t%s\t%d\t%d\t%.1f\t%d\t%d\t%d\t%d\t%s\t%s",
		r.name, r.size, r.format, r.out, r.alloc, r.ms, r.feat, r.reg, r.anom, r.parts, r.capped, strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(r.err))
}

func stat(path string) (r row) {
	r.name = filepath.Base(path)
	buf, err := buffer.Open(path)
	if err != nil {
		r.err = "open: " + err.Error()
		return r
	}
	defer func() { _ = buf.Close() }()
	r.size = int64(len(buf.Data))
	r.format = buf.Format.Format
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	f, perr := parse(buf.Data)
	r.ms = float64(time.Since(start).Microseconds()) / 1000
	runtime.ReadMemStats(&after)
	r.alloc = after.TotalAlloc - before.TotalAlloc
	if perr != nil {
		r.err = perr.Error()
	}
	if f != nil {
		r.feat, r.reg, r.anom = len(f.Features), len(f.Regions), len(f.Anomalies)
		r.parts = countParts(f.Parts)
		r.capped = strings.Join(f.Capped, ",")
		if b, err := json.Marshal(f); err == nil {
			r.out = uint64(len(b))
		}
	}
	return r
}

// parse is parsers.Any with a panic turned into an error.
func parse(data []byte) (f *obj.File, err error) {
	defer func() {
		if p := recover(); p != nil {
			f, err = nil, fmt.Errorf("PANIC %v: %s", p, firstFrames(debug.Stack()))
		}
	}()
	return parsers.Any(data)
}

func firstFrames(st []byte) string {
	lines := strings.Split(string(st), "\n")
	var keep []string
	for _, l := range lines {
		if strings.Contains(l, "staticbench/internal/parsers") {
			keep = append(keep, strings.TrimSpace(l))
		}
		if len(keep) == 4 {
			break
		}
	}
	return strings.Join(keep, " | ")
}

func countParts(ps []obj.Part) int {
	n := len(ps)
	for _, p := range ps {
		n += countParts(p.Children)
	}
	return n
}
