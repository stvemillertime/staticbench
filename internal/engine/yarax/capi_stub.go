//go:build !yrx_fork

package yarax

import "context"

// ForkBuild reports whether this binary was built against the C API fork
// (the yrx_fork tag): module outputs then come from one C call per scan,
// not a yr dump process.
const ForkBuild = false

// CAPI is unavailable without the yrx_fork build tag.
type CAPI struct{}

// NewCAPI always returns ErrForkNotBuilt in this build.
func NewCAPI() (*CAPI, error) { return nil, ErrForkNotBuilt }

// Name implements ModuleOutput.
func (*CAPI) Name() string { return "capi" }

// Outputs implements ModuleOutput.
func (*CAPI) Outputs(context.Context, Input) ([]Output, error) { return nil, ErrForkNotBuilt }

// Close is a no-op.
func (*CAPI) Close() error { return nil }
