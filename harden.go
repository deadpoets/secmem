package secmem

import (
	"fmt"
	"strings"
	"sync"
)

// HardenLevel is a bitmask describing which hardening mitigations were applied.
// Each mitigation has a fixed bit; the values are part of the API.
type HardenLevel int

const (
	// HardenNone means no hardening was applied.
	HardenNone HardenLevel = 0

	// HardenNoDump indicates Linux PR_SET_DUMPABLE=0 was set: the kernel writes
	// no core dump of the process, and other processes of the same user can
	// neither attach with ptrace nor read /proc/<pid>/mem.
	HardenNoDump HardenLevel = 1 << 0

	// HardenNoNewPriv indicates PR_SET_NO_NEW_PRIVS=1 was set on every thread
	// of the process — no privilege escalation through a child it starts. It
	// is not reported by a binary that links cgo, where only the calling
	// thread can be reached; see [HardenProcess].
	HardenNoNewPriv HardenLevel = 1 << 1

	// HardenStrictHandles indicates Windows strict handle checking is in
	// force: use of a stale or invalid handle raises an exception instead of
	// silently succeeding against whatever object now owns the handle value.
	HardenStrictHandles HardenLevel = 1 << 2

	// HardenNoDynamicCode indicates Windows Arbitrary Code Guard is in force:
	// the process can no longer create executable memory or make writable
	// memory executable. Pure-Go binaries never need either; JIT-based cgo
	// dependencies would break, which is why HardenProcess is opt-in.
	HardenNoDynamicCode HardenLevel = 1 << 3
)

// String names the mitigations in the level, joined with "|", such as
// "no-dump|no-new-privs", or returns "none". A bit without a name is printed in
// hexadecimal. It is for logs; to test for a mitigation use the constants.
func (l HardenLevel) String() string {
	if l == HardenNone {
		return "none"
	}
	var names []string
	for _, m := range []struct {
		bit  HardenLevel
		name string
	}{
		{HardenNoDump, "no-dump"},
		{HardenNoNewPriv, "no-new-privs"},
		{HardenStrictHandles, "strict-handles"},
		{HardenNoDynamicCode, "no-dynamic-code"},
	} {
		if l&m.bit != 0 {
			names = append(names, m.name)
			l &^= m.bit
		}
	}
	if l != 0 {
		names = append(names, fmt.Sprintf("%#x", uint(l))) //nolint:gosec // G115: printed as a bit pattern
	}
	return strings.Join(names, "|")
}

// HardenProcess applies process-level hardening mitigations and returns the
// bitmask of those that were applied. It tries every one: if some fail, the
// error joins their errors ([errors.Join]) and the level still has the others.
// An error therefore means less protection than asked for, not none.
//
// The set of mitigations is fixed for version 1: a new one will be a separate
// function, because some of them can break a program and cannot be undone.
//
// It affects the whole process, so it is never called implicitly. Call it early
// in main() before any secret is loaded. Applied per platform:
//
//   - Linux: PR_SET_DUMPABLE=0 (no core dumps, no ptrace attach by
//     non-privileged peers; a process with CAP_SYS_PTRACE is not stopped, and
//     an execve resets the flag) and PR_SET_NO_NEW_PRIVS=1. no_new_privs is a
//     per-thread attribute, so it is set on every thread of the process. A
//     binary that links cgo cannot do that (the Go runtime does not own
//     threads C code started): there it is set on the calling thread only,
//     which covers the threads and children that thread later creates but
//     not a child started from another thread, and [HardenNoNewPriv] is NOT
//     in the returned level. Check the level rather than assuming it.
//   - Windows: strict handle checks and Arbitrary Code Guard via
//     SetProcessMitigationPolicy. Both are IRREVERSIBLE for the process
//     lifetime — that is their value. ACG is incompatible with anything that
//     generates code at runtime (pure Go never does; a JIT inside a cgo
//     dependency would).
//   - Elsewhere, macOS included: nothing is applied, and it returns
//     [HardenNone] with an error wrapping [errors.ErrUnsupported]. A program
//     that runs there on purpose has to let that error pass.
func HardenProcess() (HardenLevel, error) {
	return hardenProcess()
}

// DisableCoreDumps sets the process core-dump size limit to zero
// (setrlimit(RLIMIT_CORE, 0), soft AND hard) on Linux and Darwin.
//
// It is the blunt backstop to the surgical per-mapping protections
// (MADV_DONTDUMP, memfd_secret): those cover only secmem's own mappings and
// can silently not apply; RLIMIT_CORE=0 stops the kernel from writing a core
// FILE for the process. Setting the hard limit is deliberate and IRREVERSIBLE
// without privilege — a compromised process cannot quietly re-enable dumps.
//
// It does not stop a dump that is piped to a program. When
// /proc/sys/kernel/core_pattern begins with '|' — the default wherever
// systemd-coredump or apport is installed, which is most desktop and server
// distributions — Linux ignores RLIMIT_CORE and streams the process image to
// that handler (core(5)); whether it is stored is then the handler's
// decision. systemd-coredump declines when the limit is 0, but that is its
// policy, not the kernel's. Only clearing the dumpable flag stops a piped
// dump, and [HardenProcess] does that: call both.
//
// Never called implicitly: changing a process rlimit is the application's
// decision, not the library's. On Windows there is no core-dump rlimit and
// this returns errors.ErrUnsupported — the per-allocation WER dump exclusion
// is applied automatically by the allocator instead.
func DisableCoreDumps() error {
	return disableCoreDumps()
}

// EnsureMemlockLimit raises the locked-memory budget to at least bytes,
// returning the value actually achieved.
//
// Each SecureBuffer locks its page-rounded size (typically 4 KiB minimum), and
// on Linux kernels that charge a whole secretmem mapping, a buffer backed by
// memfd_secret is charged for its two guard pages too. The package
// documentation, "RLIMIT_MEMLOCK budget", has the arithmetic. A memfd_secret
// allocation that does not fit falls back to mmap+mlock, which
// [SecureBuffer.Capabilities] reports. Do not design against a remembered
// number: read the runtime limit. A server holding one buffer per live secret
// can hit the ceiling; call EnsureMemlockLimit once at startup, before the
// first allocation. It never lowers the budget. A lock refused because the
// budget is spent gives an error that matches [ErrLockBudget].
//
// # It disarms an implicit guard
//
// A bounded RLIMIT_MEMLOCK is also, incidentally, the thing that stops an
// oversized [NewArena] from killing the process. NewArena requests its locked
// slab before its Go-heap slot index precisely because the slab fails by
// returning an error while a refused heap allocation is runtime.throw — so a
// small locked budget turns an implausible count into a clean error. Raising
// the budget raises that ceiling with it, and raising it to unlimited removes
// it. If you call this and then size arenas (or buffers) from something outside
// your control — a config file, a peer's request — bound the count yourself.
//
// Honesty notes: raising the soft limit up to the hard limit needs no
// privilege; raising the hard limit needs CAP_SYS_RESOURCE (or root). When
// the request cannot be met the function raises the soft limit as far as the
// hard limit allows and returns that value together with a non-nil error —
// it never silently under-delivers. On Windows the equivalent budget is the
// process minimum working-set size, adjusted via SetProcessWorkingSetSizeEx.
// On a platform with no lockable off-heap memory (anything but Linux, Darwin
// and Windows) there is no budget to raise, and it returns 0 and an error
// wrapping [errors.ErrUnsupported].
func EnsureMemlockLimit(bytes uint64) (achieved uint64, err error) {
	return ensureMemlockLimit(bytes)
}

// memlockMu serializes ensureMemlockLimit on every platform that implements
// it. The budget it manages — RLIMIT_MEMLOCK, or the working-set minimum on
// Windows — is process-global, and the platform APIs offer only a get and an
// absolute set, so "never lower an existing budget" is a read-check-write.
// Unserialized, two callers can both read the old value, the larger request
// writes its raise, and the smaller one then writes its own absolute value
// over it: the budget ends up LOWER than one caller was told it achieved.
// A process-global lock is the honest granularity for process-global state.
var memlockMu sync.Mutex //nolint:gochecknoglobals // guards a process-global budget.

// memlockTestHook, when non-nil, runs inside ensureMemlockLimit between the
// read of the current budget and the write that raises it, with memlockMu
// held. It is the seam the regression test uses to force a competing caller
// into exactly that window instead of racing for it. Nil outside tests.
var memlockTestHook func() //nolint:gochecknoglobals // test seam, nil in production.
