package bench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"sort"
	"sync"
	"testing"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/derive"
	"staticbench/internal/derive/carve"
	"staticbench/internal/derive/transform"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
)

// TestGateM3bScout is step 1 of the M3b gate:
// it reads every malware PE of the real home once and lists
// the samples a derived buffer can be made from, so the gate's packed
// sample is picked from what the tool finds and not by hand. Per sample:
// the XOR-encoded images of the whole-file scan, the
// carver's embedded files and every "AP32" aPLib container,
// which is decompressed and checked against the size and CRC-32 its own
// header states (the aPLib transform confirmed on a real blob).
//
// Opt-in (STATICBENCH_GATE_M3B_SCOUT=1). Samples are mapped read-only and
// parsed; nothing is executed and nothing is written to the home.
const (
	gateM3bScoutEnv = "STATICBENCH_GATE_M3B_SCOUT"
	scoutMaxSize    = 16 << 20
)

type scoutRow struct {
	sha     evidence.BufferID
	size    int64
	line    string
	derived int64 // the derived buffer's size: the sort key
}

func TestGateM3bScout(t *testing.T) {
	if os.Getenv(gateM3bScoutEnv) != "1" {
		t.Skip("set " + gateM3bScoutEnv + "=1 to list the real home's derived-buffer candidates")
	}
	ctx := context.Background()
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	all, err := db.ScanTargets(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var targets []index.ScanTarget
	for _, s := range all {
		if s.Mal && s.Format == "pe" && s.Size <= scoutMaxSize {
			targets = append(targets, s)
		}
	}
	t.Logf("GATE M3b scout: %d malware PEs of at most %d MiB", len(targets), scoutMaxSize>>20)

	aplib, _ := transform.Lookup("aplib")
	var (
		mu                      sync.Mutex
		xors, carved, ap        []scoutRow
		apSeen, apOK, apBad     int
		nXor, nCarve, unreadble int
	)
	work := make(chan index.ScanTarget)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				data, closeFn, err := buffer.Map(st.Path(s.SHA256))
				if err != nil {
					mu.Lock()
					unreadble++
					mu.Unlock()
					continue
				}
				var rowsX, rowsC, rowsA []scoutRow
				seen, ok, bad := 0, 0, 0
				_ = buffer.Guard(func() {
					var f *obj.File
					f, _ = parsers.Parse(data)
					parent := evidence.NewBuffer(s.SHA256, data, nil)
					for _, h := range scanXOR(data) {
						b, err := derive.Run(context.Background(), parent, h.Recipe())
						if err != nil || b.Format.Format != "pe" {
							continue
						}
						_, perr := parsers.Parse(b.Data)
						rowsX = append(rowsX, scoutRow{s.SHA256, s.Size, fmt.Sprintf("xor  %s %8d B  %s → %s %d B sha256 %s parse-err=%v stub=%d",
							s.SHA256, s.Size, h.Recipe(), b.Format.Format, b.Size, b.ID, perr != nil, h.Stub), b.Size})
					}
					for _, o := range carve.Scan(context.Background(), data, f).Objects {
						if o.Self || !o.File() || o.Format.Format != "pe" || o.Cut || o.Length < 8<<10 {
							continue
						}
						b, err := derive.Run(context.Background(), parent, o.Recipe())
						if err != nil {
							continue
						}
						rowsC = append(rowsC, scoutRow{s.SHA256, s.Size, fmt.Sprintf("carve %s %8d B  %s (%s; %s) → %d B sha256 %s",
							s.SHA256, s.Size, o.Recipe(), o.Name(), o.Region, b.Size, b.ID), b.Size})
					}
					for off := 0; ; {
						i := bytes.Index(data[off:], []byte("AP32"))
						if i < 0 {
							break
						}
						p := off + i
						off = p + 4
						if p+24 > len(data) {
							break
						}
						hdr := binary.LittleEndian.Uint32(data[p+4:])
						packed := int(binary.LittleEndian.Uint32(data[p+8:]))
						pcrc := binary.LittleEndian.Uint32(data[p+12:])
						orig := int(binary.LittleEndian.Uint32(data[p+16:]))
						ocrc := binary.LittleEndian.Uint32(data[p+20:])
						if hdr != 24 || packed < 16 || p+24+packed > len(data) || orig < packed/2 || orig > 64<<20 {
							continue
						}
						if crc32.ChecksumIEEE(data[p+24:p+24+packed]) != pcrc {
							continue // not a container: the packed CRC is the header's own check
						}
						seen++
						out, err := aplib.Fn(data[p:p+24+packed], nil)
						good := err == nil && len(out) == orig && crc32.ChecksumIEEE(out) == ocrc
						if good {
							ok++
						} else {
							bad++
						}
						rowsA = append(rowsA, scoutRow{s.SHA256, s.Size, fmt.Sprintf("aplib %s %8d B  slice(%#x,%#x) | aplib: packed %d → %d B (header says %d), crc ok=%v err=%v, output %s sha256 %s",
							s.SHA256, s.Size, p, 24+packed, packed, len(out), orig, good, err, format.Sniff(out).Format, evidence.BufferID(sha256.Sum256(out))), int64(orig)})
					}
				})
				_ = closeFn()
				mu.Lock()
				if len(rowsX) > 0 {
					nXor++
				}
				if len(rowsC) > 0 {
					nCarve++
				}
				xors, carved, ap = append(xors, rowsX...), append(carved, rowsC...), append(ap, rowsA...)
				apSeen, apOK, apBad = apSeen+seen, apOK+ok, apBad+bad
				mu.Unlock()
			}
		}()
	}
	for _, s := range targets {
		work <- s
	}
	close(work)
	wg.Wait()

	show := func(what string, rows []scoutRow, max int) {
		sort.Slice(rows, func(i, j int) bool { return rows[i].derived > rows[j].derived })
		for i, r := range rows {
			if i == max {
				t.Logf("GATE M3b scout %s: … %d more", what, len(rows)-max)
				break
			}
			inCorpus := ""
			var id evidence.BufferID
			if n, _ := fmt.Sscanf(r.line[len(r.line)-64:], "%x", &id); n == 1 {
				if _, err := db.SampleBySHA256(ctx, id); err == nil {
					inCorpus = "  [derived is in the corpus]"
				}
			}
			t.Logf("GATE M3b scout %s%s", r.line, inCorpus)
		}
	}
	t.Logf("GATE M3b scout: %d unreadable; XOR-encoded PE in %d samples (%d hits); carved PE in %d samples (%d objects); aPLib containers %d (decompressed to the header's size and CRC: %d, not: %d)",
		unreadble, nXor, len(xors), nCarve, len(carved), apSeen, apOK, apBad)
	show("", xors, 60)
	show("", carved, 40)
	show("", ap, 40)
}
