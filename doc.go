// Package secmem hardens secrets in memory.
//
// secmem keeps sensitive bytes — private keys, tokens, passwords — off the Go
// garbage-collected heap, in OS-locked pages that are excluded from swap and,
// where the platform allows, from core dumps and from other processes. The
// bytes are wiped on release by an architecture-specific routine and are reached
// primarily through a borrowing closure; the accessors that copy plaintext out
// (ExposeString, CopyOut, WriteTo, ByteAt) are explicit and documented as
// weaker.
//
// The core module is pure Go — CGO is not required — and depends only on
// golang.org/x/sys.
//
// # Honesty first
//
// Every guarantee secmem makes is stated per platform, together with what it
// does not protect against. A security library that overstates its guarantees
// is worse than none. A protection that cannot be provided on a given platform
// is reported through Capabilities rather than silently skipped, and a platform
// with no lockable off-heap memory fails loudly rather than degrading to
// unprotected heap storage.
//
// secmem has NOT had an independent third-party security audit. What evidence
// there is comes from this project's own test suite, which is not an audit and
// does not cover everything stated here: docs/testing.md records what is tested and
// measured and, separately, what is not proven. See SECURITY.md.
//
// Use Probe at startup to see which protections this build and system provide,
// and inspect a buffer's own Capabilities to see how that allocation was
// actually backed.
//
// # Choosing a type
//
//   - SecureBuffer holds one secret in its own mapping, with guard pages,
//     sealing and per-buffer page protection. Start here.
//   - SecureArena holds many small secrets of one size in a single mapping, for
//     programs that would otherwise allocate a buffer per operation. Its slots
//     are not isolated from each other and cannot be sealed.
//   - Secret wraps a SecureBuffer so that printing or marshalling it yields a
//     placeholder instead of its contents.
//
// The httpauth subpackage sends a credential held in a SecureBuffer as an HTTP
// header, and the redact subpackage filters secrets out of log/slog output.
// Two separate modules complete the set: secmem-crypto (cryptographic
// operations on keys held in a SecureBuffer) and secmem-lint (a static
// analyzer for misuse of this API).
//
// # Protection model
//
// The mechanisms below are best-effort and vary by platform. What each one
// achieves on a given OS and architecture — and what it does not — is set out
// in the platform guarantee matrix in README.md; the summary here is the
// intent.
//
//   - Off the Go heap. Secret bytes live in mmap'd pages (VirtualAlloc on
//     Windows), outside the heap the garbage collector scans and recycles
//     without zeroing, on pages that can be locked, guarded and protected.
//
//   - No swap. Pages are locked with mlock (VirtualLock on Windows) so they
//     are not written to the swap device or pagefile. On Windows a page made
//     inaccessible loses its lock, so a sealed buffer's page is pageable, as
//     ciphertext, and so is a WithClosedAtRest buffer's page while it is
//     closed, as plaintext. No page lock stops hibernation or a virtual
//     machine snapshot from copying RAM to disk.
//
//   - Kernel isolation. On Linux amd64/arm64 (kernel 5.14+ with
//     CONFIG_SECRETMEM; on arm64 also rodata=full or equivalent, see
//     docs/kernels.md) pages are backed by memfd_secret, which hides them from
//     /proc/<pid>/mem, ptrace, and other readers of process memory. Elsewhere
//     this is unavailable and the mapping falls through to locked anonymous
//     memory.
//
//   - Excluded from core dumps. Where the OS allows it (MADV_DONTDUMP, and an
//     opt-in process-wide dumpable=0), the pages are kept out of core dumps.
//     This is best-effort and its failure is reported, not fatal.
//
//   - Wipe on destroy. Destroy overwrites the pages with a routine the
//     compiler cannot elide: architecture assembly with a cache-line flush on
//     amd64 and arm64, a barriered store loop everywhere else
//     (Capabilities.FlushedWipe tells the two apart). A process that is
//     killed, crashes, or exits without calling Destroy wipes nothing.
//
//   - Scrub windows. A SecureBuffer governs where a secret lives, not the copies
//     a computation makes of it on the stack. On amd64, arm64 and 386, Scrub zeroes
//     a fixed-size band of the stack its callback ran on, and the
//     general-purpose and vector registers of the thread it ran on. On Linux
//     it also blocks Go's preemption signal for the duration, so the runtime
//     cannot save the registers part-way through (to the stack, and to
//     buffers of its own that no scrub reaches). Under
//     GOEXPERIMENT=runtimesecret on linux/amd64 and linux/arm64,
//     runtime/secret takes over: it erases the registers and stack the call
//     tree used, and its heap allocations once the garbage collector finds
//     them unreachable. What no tier reaches is enumerated in docs/threat-model.md.
//
//   - Overflow trap. Each mapping is bracketed by inaccessible guard pages and
//     its slack is canary-filled. An access that reaches a guard page faults at
//     once; a write that stays within the slack is reported when the buffer is
//     destroyed; a read within the slack is not detected. This is a
//     memory-safety bug-catcher, not a confidentiality control: it does nothing
//     against a privileged reader of process memory.
//
//   - Encrypted, authenticated sealing. Seal encrypts the buffer, so what
//     reads a dormant secret without going through its mapping gets
//     ciphertext. It also takes a keyed tag over the bytes it leaves at rest
//     and Unseal verifies it first, so a bit that changed while the
//     buffer was dormant — a Rowhammer flip, a DRAM soft error — is refused
//     with ErrIntegrity instead of being used as the secret. The key derives
//     from a 16 KiB prekey locked once per process. That prekey is in the same
//     process, so an image of all of its memory holds what decrypts the
//     buffer. WithUnauthenticatedSeal opts a buffer out of both, visibly.
//     docs/threat-model.md has the section on Rowhammer and RAMBleed.
//
//   - Emergency wipe (opt-in). Live buffers are registered so a single
//     WipeAllSecrets call zeroes every one at once. secmem installs no signal
//     handler itself: call WipeAllSecrets from your own shutdown or panic
//     handler, or opt into InstallTerminationWipe to wipe on termination
//     signals. Wiping a buffer waits for any in-flight borrowing callback to
//     return — zeroing memory a callback is reading would be a data race — so
//     a callback that never returns blocks the call. Buffers that are NOT
//     being borrowed are all wiped before that wait begins; see WipeAllSecrets.
//
// # Lifecycle
//
// Create a buffer, defer its destruction immediately, and touch the plaintext
// only inside a borrowing closure:
//
//	buf, err := secmem.NewBuffer(rawBytes)
//	if err != nil {
//	    return fmt.Errorf("create secure buffer: %w", err)
//	}
//	defer buf.Destroy() // always defer immediately after creation
//
//	err = buf.WithBytesErr(func(borrowed []byte) error {
//	    // borrowed is valid ONLY inside this closure; never store it,
//	    // send it to a goroutine, or copy it into an escaping slice.
//	    return doSomethingWith(borrowed)
//	})
//
// Scope and ScopeWith bind a buffer's lifetime to a function, wiping it on
// return:
//
//	err = secmem.Scope(len(rawBytes), func(buf *secmem.SecureBuffer) error {
//	    // CopyIn does not wipe its input, as NewBuffer does.
//	    defer secmem.SecureWipe(rawBytes)
//	    if _, err := buf.CopyIn(rawBytes, 0); err != nil {
//	        return fmt.Errorf("write: %w", err)
//	    }
//	    return doSomethingWith(buf)
//	})
//
// # RLIMIT_MEMLOCK budget
//
// Each SecureBuffer locks at least one page. On Linux with memfd_secret live,
// what its two guard pages cost depends on the kernel. One that charges a
// secretmem mapping when it is mapped charges the guards with it, so a
// one-page secret costs three pages. One that charges secretmem page by page
// as it is faulted (mainline since September 2026, and the stable kernels that
// took the change as a security fix) charges only the secret's own pages. So
// the number of concurrent small buffers is RLIMIT_MEMLOCK divided by the page
// size on the mmap+mlock tier, and on memfd_secret either the same or about a
// third of it. The first Seal in a process locks one further mapping, the
// 16 KiB prekey, out of the same budget.
//
// Read the limit rather than assuming one: `ulimit -l` reports it in KiB, and
// it varies by two orders of magnitude across ordinary systems. Stock Ubuntu
// 26.04/amd64 and Armbian/arm64 installs have the systemd default of 8 MiB:
// 2048 one-page buffers on mmap+mlock, about 680 on memfd_secret where the
// guards are charged. The historical 64 KiB kernel default is not what current
// systemd-based distributions set.
//
// The per-fault kernels also count memfd_secret pages per user, across every
// process of the uid, and do not exempt CAP_IPC_LOCK. A buffer that no longer
// fits that budget is allocated on the mmap+mlock tier, which has the
// process's own budget, and its Capabilities say so. Either way the charge is
// taken in the constructor: every page is faulted in before a buffer is
// returned, so using a buffer never runs into the limit.
//
// A process that holds one buffer per live secret should raise the limit once,
// before its first allocation — either through the OS:
//
//	# /etc/security/limits.d/secmem.conf
//	someuser soft memlock 262144
//	someuser hard memlock 262144
//
// or programmatically with EnsureMemlockLimit at startup. Raising the soft limit
// up to the hard limit needs no privilege; raising the hard limit needs
// CAP_SYS_RESOURCE. Over-budget allocations return an error — they never panic.
//
// Windows has no RLIMIT_MEMLOCK; VirtualLock is bounded by the process
// minimum working-set size instead, and the default is small (a 1 MiB
// buffer was refused on a stock Windows 11 workstation until the budget was
// raised). EnsureMemlockLimit raises that budget on Windows as well
// (SetProcessWorkingSetSizeEx).
//
// # Reachability
//
// Secret bytes are outside the Go heap, so the garbage collector never scans,
// moves, or copies them. As a last resort, a buffer whose Destroy was forgotten
// is wiped some time after it becomes unreachable, when a garbage collection
// finds it, and a warning is logged to flag the oversight. If the process exits
// first it is never wiped, so correct code always defers Destroy rather than
// relying on this.
package secmem
