package buffer

import (
	"fmt"
	"runtime/debug"
)

// FaultError is a memory fault while reading mapped bytes, almost always
// because the file was truncated (or the buffer closed) while mapped.
type FaultError struct {
	Addr uintptr
}

func (e *FaultError) Error() string {
	return fmt.Sprintf("buffer: memory fault at %#x reading a mapped file (truncated while open?)", e.Addr)
}

// Guard runs fn with debug.SetPanicOnFault enabled on the calling goroutine
// and turns a memory fault inside fn into a *FaultError. Any other panic is
// re-raised. The previous SetPanicOnFault setting is restored.
func Guard(fn func()) (err error) {
	prev := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(prev)
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if f, ok := r.(interface{ Addr() uintptr }); ok {
			err = &FaultError{Addr: f.Addr()}
			return
		}
		panic(r)
	}()
	fn()
	return nil
}
