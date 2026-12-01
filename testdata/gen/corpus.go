package gen

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CorpusFile is one regular file Corpus wrote.
type CorpusFile struct {
	Path   string // slash-separated, relative to the corpus dir
	SHA256 string
	Size   int64
	Corpus string // "mal" or "good"
	OS     string // goodware OS dir ("" for malware and the stray root file)
	Strain string // the fake malware strain it is a build of ("" for the loose malware and goodware)
}

// Manifest describes a synthetic corpus tree, so tests can assert against it.
type Manifest struct {
	Dir        string
	Files      []CorpusFile // sorted by Path; excludes symlinks
	Strains    []string     // the fake malware strains' names
	Symlinks   []string     // relative paths of symlinks (never followed by ingest)
	Empty      []string     // zero-length files
	Zips       []string     // opaque archive samples
	Stray      []string     // goodware files sitting directly in good/ (no OS dir)
	Duplicates [][]string   // groups of paths with identical bytes
}

// Unique returns the number of distinct sha256 values among m.Files.
func (m *Manifest) Unique() int {
	seen := map[string]bool{}
	for _, f := range m.Files {
		seen[f.SHA256] = true
	}
	return len(seen)
}

// strain is a fake group of related malware: a format plus planted
// strings and a shared section that every member carries.
type strain struct {
	name   string
	format string // "pe", "elf", "macho"
	class  Option
}

func (f strain) build(opts ...Option) []byte {
	switch f.format {
	case "pe":
		return PE(opts...)
	case "elf":
		return ELF(opts...)
	}
	return MachO(opts...)
}

var strains = []strain{
	{"alpha", "pe", PE32},
	{"bravo", "pe", PE64},
	{"charlie", "elf", ELF64},
	{"delta", "elf", AArch64},
	{"echo", "macho", ARM64},
	{"foxtrot", "elf", ELF32},
}

const (
	perStrain = 9
	loose     = 6 // malware files of no strain
)

// commonStrings appear in both corpora so the chaff filter has something to
// remove.
var commonStrings = []string{
	"GetLastError", "Copyright (C) sbgen synthetic", "libc.so.6", "/usr/lib/libSystem.B.dylib",
	"invalid argument", "out of memory",
}

// Corpus writes a synthetic corpus under dir (created if missing; it must be
// empty if it exists):
//
//	mal/          ~60 samples named by sha256 across 6 fake strains,
//	              an intra-corpus duplicate, a symlink, an empty file and a .zip
//	good/win11/, good/ubuntu-24.04/, good/macos-15/
//	              goodware per OS, including copies of two malware samples
//	good/stray.bin  a file with no OS dir
//
// Everything is derived from seed, so the same seed gives the same tree.
func Corpus(dir string, seed uint64) (*Manifest, error) {
	if err := ensureEmptyDir(dir); err != nil {
		return nil, err
	}
	m := &Manifest{Dir: dir}
	byHash := map[string][]string{}
	write := func(rel string, data []byte, f CorpusFile) error {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		f.Path, f.SHA256, f.Size = rel, hex.EncodeToString(sum[:]), int64(len(data))
		m.Files = append(m.Files, f)
		byHash[f.SHA256] = append(byHash[f.SHA256], rel)
		return nil
	}

	var malPaths []string
	n := uint64(0)
	for fi, fam := range strains {
		m.Strains = append(m.Strains, fam.name)
		shared := Strings(
			[]string{"sbgen/" + fam.name + "/marker", "SBGEN-" + strings.ToUpper(fam.name) + "-CFG"},
			[]string{"sbgen " + fam.name + " wide marker"})
		famSec := Random(1024, seed*1000+uint64(fi))
		for i := range perStrain {
			n++
			s := seed*100000 + n
			uniq := Strings(append([]string{fmt.Sprintf("sbgen sample %s %02d %d", fam.name, i, seed)}, commonStrings...), nil)
			opts := []Option{fam.class, Seed(s), Section(".rdata", shared.Data), Section(".fam", famSec),
				Section(".str", uniq.Data)}
			if i%3 == 2 {
				opts = append(opts, DLL)
			}
			if i%4 == 1 {
				opts = append(opts, Overlay(256+i*32))
			}
			if fam.format == "pe" {
				opts = append(opts, Imports("kernel32.dll", "GetLastError", "VirtualAlloc", "Sleep"))
			}
			data := fam.build(opts...)
			sum := sha256.Sum256(data)
			h := hex.EncodeToString(sum[:])
			rel := "mal/" + h
			if err := write(rel, data, CorpusFile{Corpus: "mal", Strain: fam.name}); err != nil {
				return nil, err
			}
			malPaths = append(malPaths, rel)
		}
	}
	for i := range loose {
		n++
		data := PE(PE64, Seed(seed*100000+n), Section(".data", Random(512+i*64, seed+uint64(i))))
		sum := sha256.Sum256(data)
		rel := "mal/" + hex.EncodeToString(sum[:])
		if err := write(rel, data, CorpusFile{Corpus: "mal"}); err != nil {
			return nil, err
		}
		malPaths = append(malPaths, rel)
	}

	// Intra-corpus duplicate, empty file, zip, symlink.
	dupSrc := malPaths[0]
	if err := write("mal/nested/dup-copy", readBack(dir, dupSrc), CorpusFile{Corpus: "mal"}); err != nil {
		return nil, err
	}
	if err := write("mal/empty", nil, CorpusFile{Corpus: "mal"}); err != nil {
		return nil, err
	}
	m.Empty = append(m.Empty, "mal/empty")
	zb, err := makeZip(readBack(dir, malPaths[1]))
	if err != nil {
		return nil, err
	}
	if err := write("mal/archive.zip", zb, CorpusFile{Corpus: "mal"}); err != nil {
		return nil, err
	}
	m.Zips = append(m.Zips, "mal/archive.zip")
	// Relative target so the link never points outside dir.
	if err := os.Symlink(filepath.Base(malPaths[2]), filepath.Join(dir, "mal", "link")); err != nil {
		return nil, err
	}
	m.Symlinks = append(m.Symlinks, "mal/link")

	// Goodware.
	g := uint64(0)
	next := func() uint64 { g++; return seed*100000 + 50000 + g }
	common := Strings(commonStrings, []string{"Copyright (C) sbgen synthetic"})
	for i := range 8 {
		opts := []Option{PE64, Seed(next()), Section(".rdata", common.Data),
			Imports("kernel32.dll", "GetLastError", "ExitProcess")}
		if i%2 == 1 {
			opts = append(opts, DLL)
		}
		name := fmt.Sprintf("good/win11/tool-%02d.exe", i)
		if i%2 == 1 {
			name = fmt.Sprintf("good/win11/lib-%02d.dll", i)
		}
		if err := write(name, PE(opts...), CorpusFile{Corpus: "good", OS: "win11"}); err != nil {
			return nil, err
		}
	}
	for i, p := range malPaths[3:5] { // cross-corpus duplicates
		if err := write(fmt.Sprintf("good/win11/also-mal-%d.exe", i), readBack(dir, p), CorpusFile{Corpus: "good", OS: "win11"}); err != nil {
			return nil, err
		}
	}
	for i := range 6 {
		arch := []Option{X86_64, AArch64}[i%2]
		if err := write(fmt.Sprintf("good/ubuntu-24.04/bin-%02d", i),
			ELF(ELF64, arch, Seed(next()), Section(".rodata", common.Data)), CorpusFile{Corpus: "good", OS: "ubuntu-24.04"}); err != nil {
			return nil, err
		}
	}
	for i := range 4 {
		arch := []Option{X86_64, ARM64}[i%2]
		if err := write(fmt.Sprintf("good/macos-15/app-%02d", i),
			MachO(arch, Seed(next()), Section(".cstring", common.Data)), CorpusFile{Corpus: "good", OS: "macos-15"}); err != nil {
			return nil, err
		}
	}
	for i := range 2 {
		f := Fat(MachO(X86_64, Seed(next()), Section(".cstring", common.Data)),
			MachO(ARM64, Seed(next()), Section(".cstring", common.Data)))
		if err := write(fmt.Sprintf("good/macos-15/universal-%02d", i), f, CorpusFile{Corpus: "good", OS: "macos-15"}); err != nil {
			return nil, err
		}
	}
	if err := write("good/stray.bin", ELF(ELF64, Seed(next())), CorpusFile{Corpus: "good"}); err != nil {
		return nil, err
	}
	m.Stray = append(m.Stray, "good/stray.bin")

	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	for _, paths := range byHash {
		if len(paths) > 1 {
			sort.Strings(paths)
			m.Duplicates = append(m.Duplicates, paths)
		}
	}
	sort.Slice(m.Duplicates, func(i, j int) bool { return m.Duplicates[i][0] < m.Duplicates[j][0] })
	return m, nil
}

func readBack(dir, rel string) []byte {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		panic("gen.Corpus: " + err.Error())
	}
	return b
}

// makeZip stores one synthetic sample and a note, with fixed timestamps.
func makeZip(member []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	stamp := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, e := range []struct {
		name string
		data []byte
	}{{"sample.bin", member}, {"README.txt", []byte("sbgen synthetic archive; contents are inert\n")}} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: stamp})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func ensureEmptyDir(dir string) error {
	ents, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return os.MkdirAll(dir, 0o750)
	case err != nil:
		return err
	case len(ents) > 0:
		return fmt.Errorf("gen: %s is not empty", dir)
	}
	return nil
}
