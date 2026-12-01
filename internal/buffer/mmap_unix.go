//go:build unix

package buffer

import (
	"errors"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// mapFile opens path with O_NOFOLLOW (and O_NONBLOCK, so a FIFO cannot hang
// the open), refuses anything but a regular file, and maps it PROT_READ.
//
// MAP_SHARED, not MAP_PRIVATE: with PROT_READ both are read-only, but on
// macOS a private mapping silently keeps serving stale pages after the file
// is truncated, while a shared one faults (as on Linux). Faulting is the
// defined, testable behaviour, and Guard turns it into a *FaultError.
func mapFile(path string) ([]byte, func() error, error) {
	f, err := OpenFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }() // the mapping outlives the descriptor
	return MapFD(f)
}

// OpenFile opens path as mapFile does: read-only, with O_NOFOLLOW (a link
// is ErrSymlink) and O_NONBLOCK, and only a regular file. The scan worker
// is given what it opens (internal/worker), never the path.
func OpenFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				err = ErrSymlink
			}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: path, Err: ErrNotRegular}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// MapFD maps the regular file f read-only (PROT_READ, MAP_SHARED, as
// mapFile). f may be closed once it returns: the mapping outlives it.
func MapFD(f *os.File) ([]byte, func() error, error) {
	path := f.Name()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, &os.PathError{Op: "open", Path: path, Err: ErrNotRegular}
	}
	if st.Size == 0 {
		return []byte{}, func() error { return nil }, nil
	}
	if st.Size < 0 || uint64(st.Size) > math.MaxInt {
		return nil, nil, &os.PathError{Op: "mmap", Path: path, Err: ErrTooLarge}
	}
	data, err := unix.Mmap(int(f.Fd()), 0, int(st.Size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, &os.PathError{Op: "mmap", Path: path, Err: err}
	}
	var once sync.Once
	closer := func() error {
		var err error
		once.Do(func() { err = unix.Munmap(data) })
		return err
	}
	return data, closer, nil
}
