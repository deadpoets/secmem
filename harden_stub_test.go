//go:build !linux && !windows

package secmem

import (
	"errors"
	"runtime"
	"testing"
)

// TestHardenProcess_Unsupported: where nothing is applied, a caller that looks
// only at the error must not conclude that the process is hardened.
func TestHardenProcess_Unsupported(t *testing.T) {
	t.Parallel()
	level, err := HardenProcess()
	if level != HardenNone || !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("HardenProcess on %s = %v, %v; want none and ErrUnsupported", runtime.GOOS, level, err)
	}
}
