// Package fsutil is the one place a file is written in place (ADR 0004).
// A file is written to a temporary file with a unique name
// in its directory, synced (on darwin Go's File.Sync is F_FULLFSYNC),
// closed and renamed over the target; then the directory is synced. On
// any error the temporary file is removed and the target is untouched.
//
// A store that can be rebuilt (the result cache, the compiled-rule cache)
// may ask for NoSync: the rename is still atomic, so a reader never sees
// a part-written file, but after a power loss the file may be empty, and
// the store rebuilds it.
//
// A move of a file or folder that is already written (a draft installed,
// a build put in place) is Move: a rename and a sync of the folders.
//
// Writes into a folder somebody else may have made (a rule set cloned
// from another's repository) go through an os.Root with the *In forms,
// so a link in it never takes a write out of it.
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// TempPrefix starts every temporary file's name: a store's walk skips
// names that start with it (IsTemp), and a sweep may remove old ones.
const TempPrefix = ".tmp-"

// IsTemp reports whether a file name is one of fsutil's temporary files.
func IsTemp(name string) bool { return strings.HasPrefix(name, TempPrefix) }

// Option changes how a file is written.
type Option int

const (
	// NoSync skips the file's and the folder's sync: for stores that can
	// be rebuilt (R2: the result cache's packs, the compiled-rule cache).
	NoSync Option = 1 << iota
	// NoDirSync syncs the file but not its folder after the rename: for
	// a store of many small files where a folder sync each would cost
	// more than the file (the corpus store: 602 samples/s to 208 with
	// one). After a power loss the file may be missing, never partial.
	NoDirSync
)

func has(opts []Option, o Option) bool {
	for _, x := range opts {
		if x&o != 0 {
			return true
		}
	}
	return false
}

// File is a file being written in place. It is an *os.File (Write,
// WriteAt, Seek) under a temporary name until Commit renames it over its
// target. Abort, or a failed Commit, removes it.
type File struct {
	*os.File
	target string
	sync   bool
	noDir  bool
	root   *os.Root // nil: target and the temporary file are plain paths
	tmp    string   // the temporary file's name, relative to root when root is set
	done   bool
}

// Create starts a write of path with mode perm. Nothing is visible at
// path until Commit.
func Create(path string, perm fs.FileMode, opts ...Option) (*File, error) {
	f, err := os.CreateTemp(filepath.Dir(path), TempPrefix+filepath.Base(path)+"-*")
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return &File{File: f, target: path, sync: !has(opts, NoSync), noDir: has(opts, NoDirSync), tmp: f.Name()}, nil
}

// Target is the path Commit writes.
func (f *File) Target() string { return f.target }

// Commit syncs the file (unless NoSync), closes it, renames it over its
// target and syncs the folder.
func (f *File) Commit() (err error) {
	if f.done {
		return errors.New("fsutil: file already committed or aborted")
	}
	defer func() {
		if err != nil {
			f.Abort()
		}
	}()
	if f.sync {
		if err := f.Sync(); err != nil {
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if f.root != nil {
		if err := f.root.Rename(f.tmp, f.target); err != nil {
			return err
		}
	} else if err := os.Rename(f.tmp, f.target); err != nil {
		return err
	}
	f.done = true
	if f.sync && !f.noDir {
		return f.syncDir()
	}
	return nil
}

func (f *File) syncDir() error {
	if f.root != nil {
		return syncRootDir(f.root, filepath.Dir(f.target))
	}
	return SyncDir(filepath.Dir(f.target))
}

// Abort drops the write. It is safe to call after Commit (it does
// nothing then) and more than once.
func (f *File) Abort() {
	if f.done {
		return
	}
	f.done = true
	_ = f.Close()
	if f.root != nil {
		_ = f.root.Remove(f.tmp)
	} else {
		_ = os.Remove(f.tmp)
	}
}

// WriteAtomic writes data to path in place with mode perm.
func WriteAtomic(path string, data []byte, perm fs.FileMode, opts ...Option) error {
	return WriteAtomicFunc(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}, opts...)
}

// WriteAtomicFunc writes what fill writes to path in place with mode perm.
func WriteAtomicFunc(path string, perm fs.FileMode, fill func(io.Writer) error, opts ...Option) error {
	f, err := Create(path, perm, opts...)
	if err != nil {
		return err
	}
	if err := fill(f); err != nil {
		f.Abort()
		return err
	}
	return f.Commit()
}

// Install puts a file that is already written at tmp (a clone made by
// the file system, say) in place at path with mode perm: tmp is synced
// unless NoSync, given perm, renamed and the folder synced. The mode is
// set after the sync (a sync of a changed inode costs half again). tmp
// is removed on error.
func Install(tmp, path string, perm fs.FileMode, opts ...Option) (err error) {
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	sync := !has(opts, NoSync)
	if sync {
		t, err := os.Open(tmp)
		if err != nil {
			return err
		}
		err = t.Sync()
		if cerr := t.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if sync && !has(opts, NoDirSync) {
		return SyncDir(filepath.Dir(path))
	}
	return nil
}

// Move renames a file or folder that is already written from old to new
// and syncs both folders.
func Move(old, new string) error {
	if err := os.Rename(old, new); err != nil {
		return err
	}
	err := SyncDir(filepath.Dir(new))
	if d := filepath.Dir(old); d != filepath.Dir(new) {
		err = errors.Join(err, SyncDir(d))
	}
	return err
}

// SyncDir syncs a folder, so a rename into it survives a power loss.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// CreateIn starts a write of name (a path inside root, which no link can
// take out of it) with mode perm.
func CreateIn(root *os.Root, name string, perm fs.FileMode, opts ...Option) (*File, error) {
	dir := filepath.Dir(name)
	base := filepath.Base(name)
	var lastErr error
	for range 16 {
		tmp := filepath.Join(dir, TempPrefix+base+"-"+randSuffix())
		f, err := root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			lastErr = err
			continue
		}
		if err != nil {
			return nil, err
		}
		return &File{File: f, target: name, sync: !has(opts, NoSync), noDir: has(opts, NoDirSync), root: root, tmp: tmp}, nil
	}
	return nil, fmt.Errorf("fsutil: no temporary name for %s: %w", name, lastErr)
}

// WriteAtomicIn writes data to name inside root in place with mode perm.
func WriteAtomicIn(root *os.Root, name string, data []byte, perm fs.FileMode, opts ...Option) error {
	f, err := CreateIn(root, name, perm, opts...)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Abort()
		return err
	}
	return f.Commit()
}

// MoveIn renames old to new, both inside root, and syncs the folders.
func MoveIn(root *os.Root, old, new string) error {
	if err := root.Rename(old, new); err != nil {
		return err
	}
	err := syncRootDir(root, filepath.Dir(new))
	if d := filepath.Dir(old); d != filepath.Dir(new) {
		err = errors.Join(err, syncRootDir(root, d))
	}
	return err
}

func syncRootDir(root *os.Root, dir string) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func randSuffix() string {
	var b [6]byte
	_, _ = rand.Read(b[:]) // crypto/rand never fails on darwin or linux
	return hex.EncodeToString(b[:])
}
