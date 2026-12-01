//go:build darwin && cgo

package worker

// #include <mach-o/dyld.h>
import "C"

// loadedImages is the path of every image the loader has mapped into
// this process: the program first, then its libraries.
func loadedImages() []string {
	n := uint32(C._dyld_image_count())
	out := make([]string, 0, n)
	for i := uint32(0); i < n; i++ {
		if name := C._dyld_get_image_name(C.uint32_t(i)); name != nil {
			out = append(out, C.GoString(name))
		}
	}
	return out
}
