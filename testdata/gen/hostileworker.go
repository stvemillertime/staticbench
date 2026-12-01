package gen

// The scan worker's hostile samples: a PE whose
// overlay holds a marker that a test's worker (internal/worker/
// workertest) acts on as a real hostile file would act on staticbench:
// a fault no recover catches, an exit, a hang no context reaches, memory
// that runs away. Only a test binary serving as its own worker looks for
// the markers; staticbench's worker never does.

// Worker markers.
const (
	WorkerCrash = "SBWORKER:CRASH" // a SIGSEGV, as a fault in YARA-X's C code would be
	WorkerExit  = "SBWORKER:EXIT"  // the process exits
	WorkerHang  = "SBWORKER:HANG"  // a loop that never looks at its context
	WorkerOOM   = "SBWORKER:OOM"   // memory grows until the worker is killed
	// WorkerProbe tries a connection to 127.0.0.1 and a write outside the
	// worker's folder, and reports both as its error: the sandbox test.
	WorkerProbe = "SBWORKER:PROBE"
)

// WorkerHostile is a small PE with marker in its overlay, padded so
// that each call makes a distinct sample (seed). A marker acts in every
// worker method; "<marker>@<method>" ("parse", "engine", "scan") only
// in that one.
func WorkerHostile(marker string, seed byte) []byte {
	b := PE()
	b = append(b, marker...)
	return append(b, '\n', seed)
}
