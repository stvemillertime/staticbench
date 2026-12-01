//go:build unix

package worker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// A descriptor travels as one datagram: its token (8 bytes, little
// endian) and the descriptor in SCM_RIGHTS. A datagram socket keeps the
// two together; a stream could join two tokens under one descriptor.

// socketPair makes the connected pair: the host keeps one end, the child
// is given the other.
func socketPair() (host, child *os.File, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("worker: socketpair: %w", err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return os.NewFile(uintptr(fds[0]), "worker-host"), os.NewFile(uintptr(fds[1]), "worker-child"), nil
}

// sender is the host's end: it sends descriptors, each with a new token.
type sender struct {
	mu   sync.Mutex
	c    *net.UnixConn
	next uint64
}

func newSender(f *os.File) (*sender, error) {
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("worker: the socket is not a unix socket")
	}
	return &sender{c: uc}, nil
}

// send sends f and returns its token. The receiver owns a copy; the
// caller still closes f.
func (s *sender) send(f *os.File) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	tok := s.next
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], tok)
	_ = s.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _, err := s.c.WriteMsgUnix(b[:], syscall.UnixRights(int(f.Fd())), nil)
	runtime.KeepAlive(f)
	if err != nil {
		return 0, fmt.Errorf("worker: sending a descriptor: %w", err)
	}
	return tok, nil
}

func (s *sender) close() { _ = s.c.Close() }

// receiver is the child's end: a goroutine reads every datagram and
// keeps its descriptor under its token until a call takes it.
type receiver struct {
	mu    sync.Mutex
	cond  *sync.Cond
	files map[uint64]*os.File
	err   error
}

// keepFiles is how many descriptors no call has taken are kept: a call
// the host gave up on before it was sent leaves its descriptor behind.
const keepFiles = 16

func newReceiver(f *os.File) (*receiver, error) {
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("worker: fd 3 is not a unix socket")
	}
	r := &receiver{files: map[uint64]*os.File{}}
	r.cond = sync.NewCond(&r.mu)
	go r.loop(uc)
	return r, nil
}

func (r *receiver) loop(c *net.UnixConn) {
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	for {
		n, oobn, flags, _, err := c.ReadMsgUnix(buf, oob)
		if err != nil {
			r.mu.Lock()
			r.err = err
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}
		var fds []int
		if msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn]); perr == nil {
			for _, m := range msgs {
				if got, err := syscall.ParseUnixRights(&m); err == nil {
					fds = append(fds, got...)
				}
			}
		}
		if n != 8 || len(fds) != 1 || flags&syscall.MSG_CTRUNC != 0 {
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
			continue
		}
		syscall.CloseOnExec(fds[0])
		tok := binary.LittleEndian.Uint64(buf[:8])
		r.mu.Lock()
		r.files[tok] = os.NewFile(uintptr(fds[0]), fmt.Sprintf("sample-%d", tok))
		for old, f := range r.files {
			if old+keepFiles < tok {
				_ = f.Close()
				delete(r.files, old)
			}
		}
		r.cond.Broadcast()
		r.mu.Unlock()
	}
}

// take waits for the descriptor of tok (it is sent before the call that
// names it, but on another channel) and hands it over.
func (r *receiver) take(tok uint64, wait time.Duration) (*os.File, error) {
	timer := time.AfterFunc(wait, func() {
		r.mu.Lock()
		r.cond.Broadcast()
		r.mu.Unlock()
	})
	defer timer.Stop()
	end := time.Now().Add(wait)
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		if f, ok := r.files[tok]; ok {
			delete(r.files, tok)
			return f, nil
		}
		if r.err != nil {
			return nil, fmt.Errorf("worker: the descriptor socket: %w", r.err)
		}
		if !time.Now().Before(end) {
			return nil, fmt.Errorf("worker: descriptor %d never arrived", tok)
		}
		r.cond.Wait()
	}
}
