package main

/*
#define _XOPEN_SOURCE 600
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

static int sb_openpt(char *name, int n) {
	int fd = posix_openpt(O_RDWR | O_NOCTTY);
	if (fd < 0) return -1;
	if (grantpt(fd) != 0 || unlockpt(fd) != 0) return -1;
	char *p = ptsname(fd);
	if (p == NULL) return -1;
	strncpy(name, p, n - 1);
	name[n - 1] = 0;
	return fd;
}
*/
import "C"

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair: the controller (ours) and the
// terminal the child gets as its stdin, stdout and stderr.
func openPTY() (ctl, term *os.File, err error) {
	var buf [128]C.char
	fd := C.sb_openpt(&buf[0], C.int(len(buf)))
	if fd < 0 {
		return nil, nil, errors.New("keylat: posix_openpt failed")
	}
	name := C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
	ctl = os.NewFile(uintptr(fd), "ptmx")
	term, err = os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = ctl.Close()
		return nil, nil, err
	}
	return ctl, term, nil
}

// setSize sets the terminal's size, which the child reads at start and on
// SIGWINCH.
func setSize(f *os.File, cols, rows int) error {
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)})
}
