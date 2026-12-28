//go:build linux || darwin

package secmem

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// lockRefused wraps an error of mlock for size bytes, and names the size. When
// the lock budget can be the cause, the error matches ErrLockBudget and the
// message carries the budget and what raises it, because the errno alone ("cannot allocate memory") reads
// as a machine out of memory.
func lockRefused(err error, size int) error {
	var rl unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rl) != nil {
		return fmt.Errorf("mlock: %w (asked to lock %d bytes)", err, size)
	}
	return lockRefusedUnder(err, size, rl.Cur, rl.Max)
}

func lockRefusedUnder(err error, size int, limit, hard uint64) error {
	// An unlimited budget is never the cause. Neither is EPERM, except with a
	// limit of zero: otherwise it comes from a policy such as seccomp.
	budget := limit < unix.RLIM_INFINITY &&
		(errors.Is(err, unix.ENOMEM) || errors.Is(err, unix.EAGAIN) || (errors.Is(err, unix.EPERM) && limit == 0))
	if !budget {
		return fmt.Errorf("mlock: %w (asked to lock %d bytes)", err, size)
	}
	// At the hard limit EnsureMemlockLimit still works for a privileged process,
	// and whether this one is cannot be told without trying. So the text gives
	// the condition. In a container's user namespace even root does not meet it.
	advice := "secmem.EnsureMemlockLimit raises it"
	if limit >= hard {
		advice = "that is also the hard limit, so secmem.EnsureMemlockLimit cannot raise it" +
			" unless the process is privileged (CAP_SYS_RESOURCE on Linux, root on macOS):" +
			" raise the limit where the process is started"
	}
	return lockBudgetError{fmt.Errorf("mlock: %w (asked to lock %d bytes; RLIMIT_MEMLOCK allows this process %d bytes of locked memory; %s)",
		err, size, limit, advice)}
}
