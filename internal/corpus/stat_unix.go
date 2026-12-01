//go:build unix

package corpus

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// fileStatter stats a directory's entries relative to the open directory
// (fstatat, not following a final symlink) into one reused Stat_t, so an
// unchanged file costs no allocation beyond its name's C string. os.Lstat
// allocated a FileInfo and the joined path for each of the 539,000 files
// of the real goodware corpus.
type fileStatter struct{ st unix.Stat_t }

func (s *fileStatter) stat(dir *os.File, _ string, name string) (size, mtimeNS int64, mode fs.FileMode, err error) {
	for {
		err = unix.Fstatat(int(dir.Fd()), name, &s.st, unix.AT_SYMLINK_NOFOLLOW) //nolint:gosec // an fd fits an int
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return 0, 0, 0, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	switch s.st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		mode = fs.ModeSymlink
	case unix.S_IFDIR:
		mode = fs.ModeDir
	default:
		mode = fs.ModeIrregular
	}
	return s.st.Size, s.st.Mtim.Nano(), mode, nil
}
