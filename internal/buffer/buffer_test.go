package buffer

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/glaslos/tlsh"
	"golang.org/x/sys/unix"

	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenFixtures(t *testing.T) {
	for _, v := range gen.Wellformed() {
		t.Run(v.Name, func(t *testing.T) {
			b, err := Open(writeFile(t, "sample", v.Data))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = b.Close() }()
			if b.ID != evidence.BufferID(sha256.Sum256(v.Data)) {
				t.Error("BufferID is not the sha256")
			}
			if b.Size != int64(len(v.Data)) || !bytes.Equal(b.Data, v.Data) {
				t.Error("mapped bytes differ")
			}
			if b.Format.Format != v.Format {
				t.Errorf("format %q, want %q", b.Format.Format, v.Format)
			}
			if b.Parent != nil || b.Lineage != nil {
				t.Error("raw file has lineage")
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if err := b.Close(); err != nil {
				t.Errorf("second Close: %v", err)
			}
		})
	}
}

func TestOpenZeroLength(t *testing.T) {
	b, err := Open(writeFile(t, "empty", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if b.Size != 0 || len(b.Data) != 0 {
		t.Errorf("size %d", b.Size)
	}
	if b.ID != evidence.BufferID(sha256.Sum256(nil)) {
		t.Error("empty-file id")
	}
	if b.Format != (evidence.FormatInfo{Format: "unknown"}) {
		t.Errorf("format %+v", b.Format)
	}
	d, err := ComputeDigests(context.Background(), b.Data, true)
	if err != nil || d.TLSH != "" || d.MD5 != md5.Sum(nil) {
		t.Errorf("digests %+v %v", d, err)
	}
}

func TestOpenRejects(t *testing.T) {
	dir := t.TempDir()
	target := writeFile(t, "real", []byte("data"))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := writeFile(t, "noperm", []byte("secret"))
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		path string
		want error
	}{
		{"symlink", link, ErrSymlink},
		{"directory", dir, ErrNotRegular},
		{"fifo", fifo, ErrNotRegular},
		{"missing", filepath.Join(dir, "nope"), fs.ErrNotExist},
	}
	if os.Geteuid() != 0 {
		cases = append(cases, struct {
			name string
			path string
			want error
		}{"unreadable", unreadable, fs.ErrPermission})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				b, err := Open(tc.path)
				if b != nil {
					_ = b.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, tc.want) {
					t.Errorf("err = %v, want %v", err, tc.want)
				}
				var pe *fs.PathError
				if !errors.As(err, &pe) || pe.Path != tc.path {
					t.Errorf("err %v does not name the path", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Open blocked")
			}
		})
	}
}

func TestTruncatedMappingFaultsCleanly(t *testing.T) {
	const size = 1 << 20
	p := writeFile(t, "shrinks", gen.Random(size, 1))
	b, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}

	var fe *FaultError
	if _, err := SHA256(b.Data); !errors.As(err, &fe) {
		t.Fatalf("SHA256 on truncated mapping: %v, want *FaultError", err)
	}
	if _, err := ComputeDigests(context.Background(), b.Data, true); !errors.As(err, &fe) {
		t.Fatalf("ComputeDigests: %v", err)
	}
	r := <-StartDigests(context.Background(), b)
	if !errors.As(r.Err, &fe) {
		t.Fatalf("StartDigests: %v", r.Err)
	}
	if !strings.Contains(fe.Error(), "truncated") {
		t.Errorf("message %q", fe.Error())
	}
	// Guard restores the goroutine's previous setting.
	if prev := debug.SetPanicOnFault(false); prev {
		t.Error("SetPanicOnFault left enabled")
	}
}

func TestGuardRepanicsOtherPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "boom" {
			t.Errorf("recovered %v, want boom", r)
		}
	}()
	_ = Guard(func() { panic("boom") })
	t.Error("Guard swallowed a non-fault panic")
}

func TestDigests(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".data", gen.Random(9000, 4)))
	d, err := ComputeDigests(context.Background(), data, true)
	if err != nil {
		t.Fatal(err)
	}
	if d.SHA256 != evidence.BufferID(sha256.Sum256(data)) || d.MD5 != md5.Sum(data) || d.SHA1 != sha1.Sum(data) {
		t.Error("digest mismatch")
	}
	ref, err := tlsh.HashBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if want := "T1" + strings.ToUpper(ref.String()); d.TLSH != want {
		t.Errorf("tlsh %s, want %s", d.TLSH, want)
	}
	if len(d.TLSH) != 72 {
		t.Errorf("tlsh length %d", len(d.TLSH))
	}
	if len(d.MD5Hex()) != 32 || len(d.SHA1Hex()) != 40 {
		t.Error("hex helpers")
	}

	for _, tc := range []struct {
		name string
		data []byte
	}{{"short", []byte("49 bytes is too short for tlsh, so no digest..")}, {"uniform", make([]byte, 4096)}} {
		d, err := ComputeDigests(context.Background(), tc.data, false)
		if err != nil || d.TLSH != "" {
			t.Errorf("%s: tlsh %q err %v", tc.name, d.TLSH, err)
		}
		if d.SHA256 != (evidence.BufferID{}) {
			t.Errorf("%s: sha256 computed when not requested", tc.name)
		}
	}
}

func TestDigestsChunkingMatchesOneShot(t *testing.T) {
	data := gen.Random(70000, 9)
	want, err := ComputeDigests(context.Background(), data, true)
	if err != nil {
		t.Fatal(err)
	}
	old := chunkSize
	defer func() { chunkSize = old }()
	for _, cs := range []int{1, 3, 4, 5, 7, 4096, 65537} {
		chunkSize = cs
		got, err := ComputeDigests(context.Background(), data, true)
		if err != nil || got != want {
			t.Errorf("chunk %d: %+v vs %+v (%v)", cs, got, want, err)
		}
	}
}

func TestDigestsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ComputeDigests(ctx, gen.Random(4096, 1), false); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	b := evidence.NewBuffer(evidence.BufferID{1}, gen.Random(4096, 1), nil)
	if r := <-StartDigests(ctx, b); !errors.Is(r.Err, context.Canceled) {
		t.Errorf("async err %v", r.Err)
	}
}

func TestStartDigests(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.Section(".rodata", gen.Random(5000, 2)))
	b, err := Open(writeFile(t, "elf", data))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	r := <-StartDigests(context.Background(), b)
	if r.Err != nil {
		t.Fatal(r.Err)
	}
	if r.ID != b.ID || r.Digests.SHA256 != b.ID || r.Digests.MD5 != md5.Sum(data) || r.Digests.TLSH == "" {
		t.Errorf("result %+v", r)
	}
}

func TestOpenViewProvisional(t *testing.T) {
	data := gen.PE(gen.PE64)
	p := writeFile(t, "sample", data)
	// Under the threshold: a real, synchronous sha256.
	b, prov, err := OpenView(p)
	if err != nil || prov || b.ID != sha256.Sum256(data) || b.Format.Format != "pe" {
		t.Fatalf("small: prov=%v err=%v id=%x", prov, err, b.ID)
	}
	_ = b.Close()

	old := provisionalThreshold
	provisionalThreshold = int64(len(data) - 1)
	t.Cleanup(func() { provisionalThreshold = old })
	b, prov, err = OpenView(p)
	if err != nil || !prov {
		t.Fatalf("large: prov=%v err=%v", prov, err)
	}
	defer b.Close()
	if b.ID == sha256.Sum256(data) || b.Format.Format != "pe" || !bytes.Equal(b.Data, data) {
		t.Errorf("provisional buffer: id %x format %+v", b.ID, b.Format)
	}
	b2, _, err := OpenView(p)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if b2.ID != b.ID {
		t.Error("provisional ID is not stable for an unchanged file")
	}
	// Symlinks are still refused on the provisional path.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	provisionalThreshold = -1
	if _, _, err := OpenView(link); !errors.Is(err, ErrSymlink) {
		t.Errorf("symlink: %v", err)
	}
}
