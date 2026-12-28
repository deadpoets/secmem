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
		name        string
		err         error
		limit, hard uint64
		named       bool
	}{
		{"ENOMEM over a finite limit", unix.ENOMEM, 65536, 1 << 20, true},
		{"EAGAIN over a finite limit", unix.EAGAIN, 65536, unix.RLIM_INFINITY, true},
		{"EPERM with no budget at all", unix.EPERM, 0, 1 << 20, true},
		{"ENOMEM at the hard limit", unix.ENOMEM, 65536, 65536, true},
		{"EPERM at a hard limit of zero", unix.EPERM, 0, 0, true},
		{"EPERM within a budget is a policy", unix.EPERM, 65536, 65536, false},
		{"ENOMEM without a limit", unix.ENOMEM, unix.RLIM_INFINITY, unix.RLIM_INFINITY, false},
		{"EINVAL", unix.EINVAL, 65536, 1 << 20, false},
	} {
		got := lockRefusedUnder(tc.err, 98304, tc.limit, tc.hard)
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
		if !strings.Contains(got.Error(), "asked to lock 98304 bytes") {
			t.Errorf("%s: does not give the size asked for: %v", tc.name, got)
		}
		// At the hard limit the call helps only a privileged process, and the
		// text must not recommend it to the others.
		atHard := tc.named && tc.limit == tc.hard
		if says := strings.Contains(got.Error(), "cannot raise it unless the process is privileged"); says != atHard {
			t.Errorf("%s: says that EnsureMemlockLimit cannot raise it = %v, want %v: %v", tc.name, says, atHard, got)
		}
		if recommends := strings.Contains(got.Error(), "secmem.EnsureMemlockLimit raises it"); recommends != (tc.named && !atHard) {
			t.Errorf("%s: recommends EnsureMemlockLimit = %v: %v", tc.name, recommends, got)
		}
	}
}
