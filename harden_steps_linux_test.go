//go:build linux

package secmem

import (
	"errors"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHardenProcess_TriesEveryStep: a step that fails must not cost the caller
// the ones after it. The system calls are replaced, so this process is not
// hardened, and a failure that no test machine produces can be forced. Not
// parallel: it swaps package variables.
func TestHardenProcess_TriesEveryStep(t *testing.T) {
	const dumpable, nnpThread, nnpAll = "dumpable", "no-new-privs on this thread", "no-new-privs on all threads"
	defer func(p func(int, uintptr) error, a func() syscall.Errno) {
		hardenPrctl, noNewPrivsAllThreads = p, a
	}(hardenPrctl, noNewPrivsAllThreads)

	for _, tc := range []struct {
		name                 string
		dump, all, thread    error // what each call returns; nil is success
		level                HardenLevel
		calls                []string
		wantErrs, unexpected []error
	}{
		{name: "all succeed", level: HardenNoDump | HardenNoNewPriv, calls: []string{dumpable, nnpAll}},
		{name: "no-dump fails", dump: unix.EPERM, level: HardenNoNewPriv, calls: []string{dumpable, nnpAll},
			wantErrs: []error{unix.EPERM}},
		{name: "no-new-privs fails", all: unix.EINVAL, level: HardenNoDump, calls: []string{dumpable, nnpAll},
			wantErrs: []error{unix.EINVAL}},
		{name: "both fail", dump: unix.EPERM, all: unix.EINVAL, level: HardenNone, calls: []string{dumpable, nnpAll},
			wantErrs: []error{unix.EPERM, unix.EINVAL}},
		{name: "cgo", all: unix.ENOTSUP, level: HardenNoDump, calls: []string{dumpable, nnpAll, nnpThread}},
		{name: "cgo, no-dump fails", dump: unix.EPERM, all: unix.ENOTSUP, level: HardenNone,
			calls: []string{dumpable, nnpAll, nnpThread}, wantErrs: []error{unix.EPERM}, unexpected: []error{unix.ENOTSUP}},
		{name: "cgo, both fail", dump: unix.EPERM, all: unix.ENOTSUP, thread: unix.EINVAL, level: HardenNone,
			calls: []string{dumpable, nnpAll, nnpThread}, wantErrs: []error{unix.EPERM, unix.EINVAL}, unexpected: []error{unix.ENOTSUP}},
	} {
		var calls []string
		hardenPrctl = func(option int, value uintptr) error {
			switch {
			case option == unix.PR_SET_DUMPABLE && value == 0:
				calls = append(calls, dumpable)
				return tc.dump
			case option == unix.PR_SET_NO_NEW_PRIVS && value == 1:
				calls = append(calls, nnpThread)
				return tc.thread
			}
			t.Errorf("%s: unexpected prctl(%d, %d)", tc.name, option, value)
			return nil
		}
		noNewPrivsAllThreads = func() syscall.Errno {
			calls = append(calls, nnpAll)
			errno, _ := tc.all.(syscall.Errno) //nolint:errorlint // the table holds bare errnos.
			return errno
		}

		level, err := HardenProcess()
		if level != tc.level {
			t.Errorf("%s: level = %v, want %v", tc.name, level, tc.level)
		}
		if !slices.Equal(calls, tc.calls) {
			t.Errorf("%s: tried %q, want %q", tc.name, calls, tc.calls)
		}
		if (err == nil) != (len(tc.wantErrs) == 0) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErrs)
		}
		for _, want := range tc.wantErrs {
			if !errors.Is(err, want) {
				t.Errorf("%s: err = %v, does not match %v", tc.name, err, want)
			}
		}
		for _, not := range tc.unexpected {
			if errors.Is(err, not) {
				t.Errorf("%s: err = %v matches %v, which was handled", tc.name, err, not)
			}
		}
	}
}
