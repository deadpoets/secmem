package secmem

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	relocksPages      = false
	errOverLockBudget = unix.ENOMEM
)

// lockBudgetControls returns a function that sets a lock budget of 64 KiB and
// one that restores the old one. The caller is a process of its own.
func lockBudgetControls(t *testing.T) (limit, restore func()) {
	t.Helper()
	// CAP_IPC_LOCK is exempt from the limit and belongs to a thread.
	runtime.LockOSThread()
	if err := dropCapIPCLock(); err != nil {
		t.Skipf("cannot drop CAP_IPC_LOCK, so no lock budget is enforced here: %v", err)
	}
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
