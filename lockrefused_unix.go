//go:build linux || darwin

package secmem

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// lockRefused wraps an error of mlock. When the lock budget can be the cause,
// the error matches ErrLockBudget and the message carries the budget and the
// call that raises it, because the errno alone ("cannot allocate memory") reads
// as a machine out of memory.
func lockRefused(err error) error {
	var rl unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rl) != nil {
		return fmt.Errorf("mlock: %w", err)
	}
	return lockRefusedUnder(err, rl.Cur)
}

func lockRefusedUnder(err error, limit uint64) error {
	// An unlimited budget is never the cause. Neither is EPERM, except with a
	// limit of zero: otherwise it comes from a policy such as seccomp.
	budget := limit < unix.RLIM_INFINITY &&
		(errors.Is(err, unix.ENOMEM) || errors.Is(err, unix.EAGAIN) || (errors.Is(err, unix.EPERM) && limit == 0))
	if !budget {
		return fmt.Errorf("mlock: %w", err)
	}
	return lockBudgetError{fmt.Errorf("mlock: %w (RLIMIT_MEMLOCK allows this process %d bytes of locked memory; secmem.EnsureMemlockLimit raises it)", err, limit)}
}
