//go:build !linux && !windows

package secmem

import (
	"errors"
	"fmt"
	"runtime"
)

// hardenProcess applies nothing on platforms without process-mitigation
// primitives (Darwin has neither prctl nor SetProcessMitigationPolicy), and
// says so.
func hardenProcess() (HardenLevel, error) {
	return HardenNone, fmt.Errorf("secmem.HardenProcess: no process hardening on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
