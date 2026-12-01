//go:build yrx_fork

package yarax

// The fork's C library is a superset of the stock one, so with this tag the
// upstream Go binding links against it too (one libyara_x_capi per binary).
// Point PKG_CONFIG_PATH at the fork prefix: make check-fork does.
//
// The static_link tag is the upstream binding's: with it both ask
// pkg-config for what the static library needs (make bin).

// #cgo !static_link pkg-config: yara_x_capi
// #cgo static_link pkg-config: --static yara_x_capi
// #include <stdlib.h>
// #include <yara_x.h>
//
// static inline enum YRX_RESULT sb_iter_module_outputs(
//     struct YRX_SCANNER *s, YRX_MODULE_OUTPUT_CALLBACK cb, uintptr_t h) {
//   return yrx_scanner_iter_module_outputs(s, cb, (void*) h);
// }
//
// extern void sbModuleOutput(char*, char*, uint8_t*, size_t, uintptr_t);
import "C"

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/cgo"
	"sort"
	"time"
	"unsafe"
)

type rawOutput struct {
	module, message string
	data            []byte
}

//export sbModuleOutput
func sbModuleOutput(module, message *C.char, data *C.uint8_t, n C.size_t, h C.uintptr_t) {
	outs, ok := cgo.Handle(h).Value().(*[]rawOutput)
	if !ok {
		return
	}
	*outs = append(*outs, rawOutput{
		module:  C.GoString(module),
		message: C.GoString(message),
		data:    C.GoBytes(unsafe.Pointer(data), C.int(n)),
	})
}

// CAPI is the in-process ModuleOutput over the forked C API.
type CAPI struct {
	rules *C.YRX_RULES
	free  chan *C.YRX_SCANNER // idle scanners; one scanner per goroutine
}

// NewCAPI compiles the module driver rules. Call Close when done.
func NewCAPI() (*CAPI, error) {
	if _, err := descriptors(); err != nil {
		return nil, err
	}
	src := C.CString(driverSource())
	defer C.free(unsafe.Pointer(src))
	c := &CAPI{free: make(chan *C.YRX_SCANNER, runtime.GOMAXPROCS(0))}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if C.yrx_compile(src, &c.rules) != C.YRX_SUCCESS { //nolint:gocritic // cgo rewrite false positive
		return nil, fmt.Errorf("yarax: compiling module driver: %s", C.GoString(C.yrx_last_error()))
	}
	return c, nil
}

// Name implements ModuleOutput.
func (*CAPI) Name() string { return "capi" }

func (c *CAPI) scanner() (*C.YRX_SCANNER, error) {
	select {
	case s := <-c.free:
		return s, nil
	default:
	}
	var s *C.YRX_SCANNER
	if C.yrx_scanner_create(c.rules, &s) != C.YRX_SUCCESS { //nolint:gocritic // cgo rewrite false positive
		return nil, fmt.Errorf("yarax: scanner: %s", C.GoString(C.yrx_last_error()))
	}
	C.yrx_scanner_keep_module_outputs(s, C.bool(true))
	// A scan that runs past ScanTimeout ends with YRX_SCAN_TIMEOUT:
	// the driver rules have no patterns, so this bounds
	// the modules' parse of a hostile file, which ctx cannot stop inside
	// the C call. yrx_scanner_set_timeout is in the fork's yara_x.h (and
	// the stock 1.25.0 one); it takes whole seconds.
	C.yrx_scanner_set_timeout(s, C.uint64_t(ScanTimeout/time.Second))
	return s, nil
}

func (c *CAPI) release(s *C.YRX_SCANNER) {
	select {
	case c.free <- s:
	default: // pool full
		C.yrx_scanner_destroy(s)
	}
}

// Outputs implements ModuleOutput. Only in.Data is used.
func (c *CAPI) Outputs(ctx context.Context, in Input) ([]Output, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// yrx_last_error is thread-local: stay on one OS thread from each call
	// to the error read that follows it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	s, err := c.scanner()
	if err != nil {
		return nil, err
	}
	defer c.release(s)

	var ptr *C.uint8_t
	if len(in.Data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&in.Data[0]))
	}
	// The C API runs on this goroutine; YARA-X module output for a 2 MB PE
	// is a few ms, so ctx is checked between calls only, and the scanner's
	// timeout bounds the call itself.
	if r := C.yrx_scanner_scan(s, ptr, C.size_t(len(in.Data))); r != C.YRX_SUCCESS {
		if r == C.YRX_SCAN_TIMEOUT {
			return nil, fmt.Errorf("yarax: scan: %w after %s", ErrScanTimeout, ScanTimeout)
		}
		return nil, fmt.Errorf("yarax: scan: %s", C.GoString(C.yrx_last_error()))
	}
	var raws []rawOutput
	h := cgo.NewHandle(&raws)
	defer h.Delete()
	if C.sb_iter_module_outputs(s, C.YRX_MODULE_OUTPUT_CALLBACK(C.sbModuleOutput), C.uintptr_t(h)) != C.YRX_SUCCESS {
		return nil, fmt.Errorf("yarax: module outputs: %s", C.GoString(C.yrx_last_error()))
	}
	runtime.KeepAlive(in.Data)

	outs := make([]Output, 0, len(raws))
	for _, r := range raws {
		t, err := decodeProto(r.message, r.data)
		if err != nil {
			return nil, fmt.Errorf("yarax: %s: %w", r.module, err)
		}
		if len(t) == 0 {
			continue // module did not recognize the file at all
		}
		outs = append(outs, Output{Module: r.module, Tree: t})
	}
	sort.Slice(outs, func(i, j int) bool { return outs[i].Module < outs[j].Module })
	return outs, nil
}

// Close frees the scanners and rules. Outputs must not be running.
func (c *CAPI) Close() error {
	if c.rules == nil {
		return errors.New("yarax: CAPI already closed")
	}
	for {
		select {
		case s := <-c.free:
			C.yrx_scanner_destroy(s)
			continue
		default:
		}
		break
	}
	C.yrx_rules_destroy(c.rules)
	c.rules = nil
	return nil
}
