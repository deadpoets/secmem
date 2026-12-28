package secmem

import (
	"testing"

	"golang.org/x/sys/unix"
)

const (
	relocksPages      = false
	errOverLockBudget = unix.EAGAIN
)

// lockBudgetControls returns a function that sets a lock budget of 64 KiB and
// one that restores the old one. The caller is a process of its own.
func lockBudgetControls(t *testing.T) (limit, restore func()) {
	t.Helper()
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &old); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	set := func(cur uint64) {
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: cur, Max: old.Max}); err != nil {
			t.Fatalf("setrlimit(%d): %v", cur, err)
		}
	}
	return func() { set(min(64<<10, old.Max)) }, func() { set(old.Cur) }
}
