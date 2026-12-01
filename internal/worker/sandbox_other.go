//go:build !darwin

package worker

// SandboxName says how the worker is confined on this system.
const SandboxName = sandboxNameOS

// sandboxed is argv: off macOS the worker confines itself (limitSelf).
func sandboxed(argv []string, _ string) ([]string, bool) { return argv, sandboxOS }

// Sandbox says how the worker is confined here and whether it is
// (staticbench doctor).
func Sandbox() (how string, ok bool) { return sandboxNameOS, sandboxOS }
