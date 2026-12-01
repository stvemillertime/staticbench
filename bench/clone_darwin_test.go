package bench

import "golang.org/x/sys/unix"

// cloneNoFollow is clonefile(2)'s flag: a link at src is cloned as a link.
const cloneNoFollow = unix.CLONE_NOFOLLOW

// clonefile makes dst a copy-on-write clone of src (APFS), a file or a
// folder's whole tree. It fails when dst exists or the volumes differ.
func clonefile(src, dst string, flags int) error {
	return unix.Clonefile(src, dst, flags)
}
