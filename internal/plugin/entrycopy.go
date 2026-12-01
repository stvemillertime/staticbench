package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The entry that runs is the one that was checked. Start
// checks the entry (inside the folder, a regular file, executable), opens
// it, holds the opened file to what the checks saw, and copies it into a
// private folder of its own (0700, in the temporary folder) as it reads
// it. The copy is what is run, so a swap of the entry between the checks
// and the exec runs nothing new; the copy's sha256 is the build that ran
// (Proc.Build), the one Settings compares with the build that was
// switched on. The folder is removed when the process ends.
//
// The copy is the one way on every OS: Linux could run /dev/fd/N, macOS
// cannot, and a program run from a copy behaves as it would from its
// folder (its working folder is still the plugin's).

// MaxEntry is the largest entry program that is copied and run.
const MaxEntry = 512 << 20

// openEntry opens the checked entry and holds the open file to it: the
// same file as the entry's path, with its links followed, still inside
// the plugin's folder.
func (m *Manifest) openEntry() (*os.File, fs.FileInfo, error) {
	if err := m.checkEntryFile(); err != nil {
		return nil, nil, err
	}
	f, err := os.Open(m.EntryPath()) //nolint:gosec // checked above, and held to it below
	if err != nil {
		return nil, nil, fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	fail := func(err error) (*os.File, fs.FileInfo, error) { _ = f.Close(); return nil, nil, err }
	root, err := filepath.EvalSymlinks(m.Dir)
	if err != nil {
		return fail(err)
	}
	real, err := filepath.EvalSymlinks(m.EntryPath())
	if err != nil {
		return fail(fmt.Errorf("the entry %s: %w", m.Entry, err))
	}
	if rel, err := filepath.Rel(root, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fail(fmt.Errorf("the entry %s is a link to a file outside the plugin's folder", m.Entry))
	}
	now, err := os.Stat(real) //nolint:gosec // inside the folder, checked above
	if err != nil || !os.SameFile(st, now) || !st.Mode().IsRegular() {
		return fail(fmt.Errorf("the entry %s changed while it was being started: start it again", m.Entry))
	}
	if st.Size() > MaxEntry {
		return fail(fmt.Errorf("the entry %s is %d MiB, and a program is %d MiB at most", m.Entry, st.Size()>>20, MaxEntry>>20))
	}
	return f, st, nil
}

// EntryBuild is the sha256 of the entry as it is now, in hex: the build
// Settings records when the plugin is switched on.
func (m *Manifest) EntryBuild() (string, error) {
	f, _, err := m.openEntry()
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, MaxEntry+1)); err != nil {
		return "", fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// privateEntry copies the checked entry into a private folder and gives
// its path, its sha256 and what removes the folder.
func (m *Manifest) privateEntry() (path, build string, remove func(), err error) {
	f, st, err := m.openEntry()
	if err != nil {
		return "", "", nil, err
	}
	defer func() { _ = f.Close() }()
	dir, err := os.MkdirTemp("", "staticbench-plugin-")
	if err != nil {
		return "", "", nil, fmt.Errorf("no private folder to run the entry from: %w", err)
	}
	remove = func() { _ = os.RemoveAll(dir) }
	path = filepath.Join(dir, filepath.Base(m.EntryPath()))
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // a new file in a folder of our own
	if err != nil {
		remove()
		return "", "", nil, fmt.Errorf("the entry %s could not be copied to run: %w", m.Entry, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, MaxEntry+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		remove()
		return "", "", nil, fmt.Errorf("the entry %s could not be copied to run: %w", m.Entry, err)
	case n != st.Size():
		remove()
		return "", "", nil, errors.New("the entry " + m.Entry + " changed while it was being started: start it again")
	}
	return path, hex.EncodeToString(h.Sum(nil)), remove, nil
}
