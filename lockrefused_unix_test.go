//go:build linux || darwin

package secmem

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A lock refused over the budget must say what the budget is and what raises
// it. A refusal the budget did not cause must not send the reader there.
func TestLockRefused_NamesTheBudgetWhenItIsTheCause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		err   error
		limit uint64
		named bool
	}{
		{"ENOMEM over a finite limit", unix.ENOMEM, 65536, true},
		{"EAGAIN over a finite limit", unix.EAGAIN, 65536, true},
		{"EPERM with no budget at all", unix.EPERM, 0, true},
		{"EPERM within a budget is a policy", unix.EPERM, 65536, false},
		{"ENOMEM without a limit", unix.ENOMEM, unix.RLIM_INFINITY, false},
		{"EINVAL", unix.EINVAL, 65536, false},
	} {
		got := lockRefusedUnder(tc.err, tc.limit)
		if !errors.Is(got, tc.err) {
			t.Errorf("%s: errors.Is lost the errno: %v", tc.name, got)
		}
		if !isLockRefused(got) {
			t.Errorf("%s: not recognised as a lock refusal: %v", tc.name, got)
		}
		if named := strings.Contains(got.Error(), "secmem.EnsureMemlockLimit"); named != tc.named {
			t.Errorf("%s: names EnsureMemlockLimit = %v, want %v: %v", tc.name, named, tc.named, got)
		}
		if matches := errors.Is(got, ErrLockBudget); matches != tc.named {
			t.Errorf("%s: matches ErrLockBudget = %v, want %v: %v", tc.name, matches, tc.named, got)
		}
		if tc.named && tc.limit > 0 && !strings.Contains(got.Error(), "65536 bytes") {
			t.Errorf("%s: does not give the budget: %v", tc.name, got)
		}
	}
}
