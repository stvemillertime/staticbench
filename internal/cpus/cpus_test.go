package cpus

import (
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Performance is between 1 and the CPU count, and on a Mac it is what
// sysctl prints.
func TestPerformance(t *testing.T) {
	got := Performance()
	if got < 1 || got > runtime.NumCPU() {
		t.Fatalf("Performance() = %d with %d CPUs", got, runtime.NumCPU())
	}
	if runtime.GOOS != "darwin" {
		return
	}
	out, err := exec.Command("/usr/sbin/sysctl", "-n", "hw.perflevel0.physicalcpu").Output()
	if err != nil {
		t.Skip("no hw.perflevel0.physicalcpu: an Intel Mac")
	}
	want, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	if want = min(want, runtime.NumCPU()); got != want {
		t.Errorf("Performance() = %d, sysctl says %d", got, want)
	}
}
