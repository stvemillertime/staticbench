//go:build !unix

package corpus

import (
	"io/fs"
	"os"
	"path/filepath"
)

// fileStatter is os.Lstat where there is no fstatat.
type fileStatter struct{}

func (fileStatter) stat(_ *os.File, dir, name string) (size, mtimeNS int64, mode fs.FileMode, err error) {
	fi, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return 0, 0, 0, err
	}
	return fi.Size(), fi.ModTime().UnixNano(), fi.Mode(), nil
}
