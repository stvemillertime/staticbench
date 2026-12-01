//go:build unix

package corpus

import "golang.org/x/sys/unix"

// deviceOf is the st_dev of path (not following a final symlink).
func deviceOf(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil //nolint:unconvert,gosec // Dev is int32 on darwin, uint64 on linux; only compared for equality
}
