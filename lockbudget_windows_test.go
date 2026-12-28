package secmem

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	relocksPages      = true
	errOverLockBudget = windows.ERROR_WORKING_SET_QUOTA
)

// lockBudgetControls returns a function that lowers the minimum working set to
// the smallest Windows accepts, 20 pages, and one that restores the old one.
// The caller is a process of its own.
func lockBudgetControls(t *testing.T) (limit, restore func()) {
	t.Helper()
	h := windows.CurrentProcess()
	var oldMin, oldMax uintptr
	var flags uint32
	windows.GetProcessWorkingSetSizeEx(h, &oldMin, &oldMax, &flags)
	set := func(size uintptr) {
		if err := windows.SetProcessWorkingSetSizeEx(h, size, oldMax, workingSetFlags(flags)); err != nil {
			t.Fatalf("SetProcessWorkingSetSizeEx(min=%d): %v", size, err)
		}
	}
	return func() { set(uintptr(20 * os.Getpagesize())) }, func() { set(oldMin) }
}
