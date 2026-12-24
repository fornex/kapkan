//go:build !unix

// The edge role runs on Linux only. These stubs exist because the package is
// in the import graph of internal/config (through internal/edge/steer), which
// cmd/kapkan-validate compiles to js/wasm.

package apply

import (
	"errors"
	"os"
)

// sighup stands in for SIGHUP, which not every platform has.
var sighup os.Signal = os.Interrupt

// lockRoot refuses: without the lock, two Appliers could interleave.
func (a *Applier) lockRoot() (func(), error) {
	return nil, errors.New("apply: installing a generation is not supported on this platform")
}
