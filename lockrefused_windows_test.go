package secmem

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A buffer larger than the lock budget is refused for real here, and the
// error must say what the budget is and what raises it.
func TestLockRefused_NamesTheBudgetWhenItIsTheCause(t *testing.T) {
	var minSize, maxSize uintptr
	var flags uint32
	windows.GetProcessWorkingSetSizeEx(windows.CurrentProcess(), &minSize, &maxSize, &flags)
	page := os.Getpagesize()
	size := (int(minSize)/page)*page + 1<<20 // whole pages
	buf, err := NewEmptyBuffer(size)
	if err == nil {
		_ = buf.Destroy()
		t.Fatalf("a buffer 1 MiB over the minimum working set (%d bytes) was locked", minSize)
	}
	if !errors.Is(err, windows.ERROR_WORKING_SET_QUOTA) {
		t.Fatalf("err = %v, want ERROR_WORKING_SET_QUOTA", err)
	}
	if !errors.Is(err, ErrLockBudget) {
		t.Errorf("does not match ErrLockBudget: %v", err)
	}
	if !isLockRefused(err) {
		t.Errorf("not recognised as a lock refusal: %v", err)
	}
	for _, want := range []string{"secmem.EnsureMemlockLimit", fmt.Sprintf("%d bytes of locked memory", lockBudget(minSize)), fmt.Sprintf("asked to lock %d bytes", size)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
}

func TestLockRefused_OtherCausesDoNotNameTheBudget(t *testing.T) {
	t.Parallel()
	err := lockRefused(windows.ERROR_ACCESS_DENIED, 4096)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) || !isLockRefused(err) {
		t.Errorf("lost the cause or the stage: %v", err)
	}
	if errors.Is(err, ErrLockBudget) || strings.Contains(err.Error(), "EnsureMemlockLimit") {
		t.Errorf("sends the reader to the lock budget for another cause: %v", err)
	}
}
