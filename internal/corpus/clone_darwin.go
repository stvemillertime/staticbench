package corpus

import "golang.org/x/sys/unix"

// cloneFile makes dst a copy-on-write clone of src (APFS). It never follows
// a symlink at src, and fails when dst exists or the volumes differ.
func cloneFile(src, dst string) error {
	return unix.Clonefile(src, dst, unix.CLONE_NOFOLLOW)
}
