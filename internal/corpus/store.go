package corpus

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
)

// Store is the content-addressed sample store, store/ab/cd/<sha256>.
// Stored files are 0400 and its
// directories 0700. Writes are atomic: a temp file in the final directory is
// renamed into place, so a reader never sees a partial sample.
type Store struct {
	root string
	dev  uint64
}

// PutResult says how Put satisfied a request.
type PutResult int

const (
	Present PutResult = iota // already stored; nothing written
	Cloned                   // clonefile(2): same APFS volume, no extra space
	Copied                   // copy + fsync + rename
)

func (r PutResult) String() string {
	return [...]string{"present", "cloned", "copied"}[r]
}

// OpenStore opens (creating 0700) the store rooted at root.
func OpenStore(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("corpus: store: %w", err)
	}
	dev, _ := deviceOf(root)
	return &Store{root: root, dev: dev}, nil
}

// ReadStore is the store at root for reading only (Path): it creates
// nothing, so a dry run over the analyst's home leaves it as it was.
func ReadStore(root string) *Store { return &Store{root: root} }

// Path is where sha's bytes live, whether or not they are stored yet.
func (s *Store) Path(sha evidence.BufferID) string {
	h := sha.String()
	return filepath.Join(s.root, h[0:2], h[2:4], h)
}

// Has reports whether sha is stored.
func (s *Store) Has(sha evidence.BufferID) bool {
	_, err := os.Lstat(s.Path(sha))
	return err == nil
}

// Put stores the bytes of src, whose mapped contents data hash to sha. A
// stored sha is never rewritten. On the store's own volume src is cloned;
// a clone of the wrong size (src changed since it was hashed) is discarded
// and data is copied instead, so the stored bytes are the hashed ones.
func (s *Store) Put(src string, data []byte, sha evidence.BufferID) (PutResult, error) {
	dst := s.Path(sha)
	if _, err := os.Lstat(dst); err == nil {
		return Present, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("corpus: store: %w", err)
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("corpus: store: %w", err)
	}
	tmp, err := tempName(dir, sha)
	if err != nil {
		return 0, err
	}
	res := Copied
	if dev, err := deviceOf(src); err == nil && dev == s.dev && cloneFile(src, tmp) == nil {
		if fi, err := os.Lstat(tmp); err == nil && fi.Mode().IsRegular() && fi.Size() == int64(len(data)) {
			res = Cloned
		} else {
			_ = os.Remove(tmp)
		}
	}
	if res == Copied {
		if err := writeCopy(tmp, data); err != nil {
			_ = os.Remove(tmp)
			return 0, err
		}
	}
	// Synced and renamed (ADR 0004); tmp is removed on error. The folder
	// is not synced: one sync per blob took ingest from 602 samples/s to
	// 208. A power loss can lose the rename, never leave a partial blob,
	// and a missing blob is a corpus-health count.
	if err := fsutil.Install(tmp, dst, 0o400, fsutil.NoDirSync); err != nil {
		return 0, fmt.Errorf("corpus: store: %w", err)
	}
	return res, nil
}

func tempName(dir string, sha evidence.BufferID) (string, error) {
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", fmt.Errorf("corpus: store: %w", err)
	}
	return filepath.Join(dir, fsutil.TempPrefix+sha.String()[:16]+"-"+hex.EncodeToString(r[:])), nil
}

// writeCopy writes data (mapped memory, so under Guard) to a new file;
// fsutil.Install syncs it.
func writeCopy(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("corpus: store: %w", err)
	}
	var werr error
	if gerr := buffer.Guard(func() { _, werr = f.Write(data) }); gerr != nil {
		werr = gerr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("corpus: store: %w", werr)
	}
	return nil
}
