package secmem

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// lockRefused wraps an error of VirtualLock for size bytes, and names the size.
// When the lock budget is the cause, the error matches ErrLockBudget and the
// message carries the budget, counted as EnsureMemlockLimit counts it, and the call that raises it: the
// system's own text ("Insufficient quota to complete the requested service")
// names neither.
func lockRefused(err error, size int) error {
	if !errors.Is(err, windows.ERROR_WORKING_SET_QUOTA) {
		return fmt.Errorf("VirtualLock: %w (asked to lock %d bytes)", err, size)
	}
	var minSize, maxSize uintptr
	var flags uint32
	windows.GetProcessWorkingSetSizeEx(windows.CurrentProcess(), &minSize, &maxSize, &flags)
	return lockBudgetError{fmt.Errorf("VirtualLock: %w (asked to lock %d bytes; the minimum working set allows this process about %d bytes of locked memory; secmem.EnsureMemlockLimit raises it)",
		err, size, lockBudget(minSize))}
}

// lockOverheadPages is the part of the minimum working set that is not counted
// as available for locked memory.
const lockOverheadPages = 8

// lockBudget is how much VirtualLock'd memory a minimum working set of minSize
// bytes is taken to allow.
func lockBudget(minSize uintptr) uint64 {
	overhead := uintptr(lockOverheadPages * os.Getpagesize())
	if minSize <= overhead {
		return 0
	}
	return uint64(minSize - overhead)
}
