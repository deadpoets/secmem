package secmem

import (
	"errors"
	"fmt"
)

// ErrDestroyed is returned by [SecureBuffer], [Secret], [SecureArena] and
// [ArenaSlot] methods once the buffer or arena has been destroyed. It is the
// one sentinel for "this object is dead": [ErrWiped], returned after
// [WipeAllSecrets], wraps it, so errors.Is(err, ErrDestroyed) holds however the
// object died. A nil or zero-value buffer or arena answers with it too.
var ErrDestroyed = errors.New("secmem: secure memory has been destroyed")

// ErrWiped is returned by every borrow, read and mutation after
// [WipeAllSecrets] has emergency-wiped the object. The secret is gone and the
// object is dead. The region is deliberately NOT unmapped, so a slice a caller
// wrongly kept from an earlier callback does not fault, but nothing new is
// handed out: a borrow would give the caller zeros to use as a key, and a write
// would be a new live secret that the emergency wipe already reported as
// handled. IsDestroyed reports true. Len and Capabilities still answer, and
// teardown (Destroy, [ArenaSlot.Release]) still works; Destroy is what releases
// the memory.
//
// [SecureBuffer.Seal] and [SecureBuffer.Unseal] also return it when the wipe
// destroyed the key that sealed buffers are encrypted with but did not reach the
// buffer itself. IsDestroyed is then false. If the buffer is sealed, its
// contents cannot be recovered; Destroy it.
//
// It wraps [ErrDestroyed], so existing errors.Is(err, ErrDestroyed) checks keep
// working; test for ErrWiped only when you need to tell "the process
// emergency-wiped this" apart from "the owner destroyed this".
var ErrWiped = fmt.Errorf(
	"secmem: buffer was emergency-wiped by WipeAllSecrets and cannot be reused: %w", ErrDestroyed)

// ErrSealed is returned by [SecureBuffer] methods that need the contents or
// change the protection while the buffer is sealed. Call [SecureBuffer.Unseal]
// first.
var ErrSealed = errors.New("secmem: secure buffer is sealed")

// ErrReadOnly is returned by the mutating methods (CopyIn, SetByteAt, Truncate,
// ReadFrom, and [ArenaSlot.Release] on a read-only slab) when the buffer is in
// the read-only (PROT_READ) state set by [SecureBuffer.ReadOnly] or
// [SecureArena.ReadOnly]. Call ReadWrite before mutating.
//
// The guard is at the API: a mutating METHOD that wrote through to the
// PROT_READ page would fault the process, so secmem refuses the write there
// instead. It cannot cover a write made through the slice a borrowing accessor
// hands out — [SecureBuffer.WithBytes], [SecureBuffer.WithBytesErr],
// [ArenaSlot.WithBytes] — because the accessor cannot know what fn will do with
// it. That write faults. Treat a borrowed slice as read-only for as long as the
// buffer or slab is; see docs/pitfalls.md.
var ErrReadOnly = errors.New("secmem: secure buffer is read-only — call ReadWrite before mutating")

// ErrArenaFull is returned by [SecureArena.Acquire] when all slots are in use.
var ErrArenaFull = errors.New("secmem: secure arena is full — no free slots")

// ErrSlotReleased is returned by the borrowing methods of an [ArenaSlot] that
// has been released. Calling Release again is not an error.
var ErrSlotReleased = errors.New("secmem: arena slot has been released")

// ErrNoSecureMemory is returned by constructors on platforms with no lockable
// off-heap memory (everything except linux, darwin, and windows). secmem
// refuses to place secrets on the unprotected Go heap; a caller that accepts
// that exposure must say so explicitly with [WithInsecureFallback].
var ErrNoSecureMemory = errors.New(
	"secmem: no lockable off-heap memory on this platform — refusing the unprotected heap (opt in with WithInsecureFallback)")

// ErrLockBudget is matched, with errors.Is, by the error of a call that needed
// locked memory and was refused it because the process is over its lock budget:
// RLIMIT_MEMLOCK on Linux and macOS, the quota that follows from the minimum
// working set on Windows. Raise the budget with [EnsureMemlockLimit], or hold
// fewer secrets at once. On Linux and macOS that call needs privilege to go over
// the hard limit; when the soft limit is already there, the message says so.
//
// Every constructor can return such an error, and [Probe] in
// [Capabilities.ProbeErr]. So can the first [SecureBuffer.Seal] of the process
// and the first after a [WipeAllSecrets], which lock a key of their own. On
// Windows so can [SecureBuffer.Unseal] and any use of a [WithClosedAtRest]
// buffer, because a page loses its lock there while it is inaccessible; the
// buffer then stays as it was and the call can be repeated. The exception is
// [SecureBuffer.ReadFrom], which has read its source by then: repeat it with a
// fresh source.
//
// The error also matches the system's own (ENOMEM, EAGAIN or EPERM;
// ERROR_WORKING_SET_QUOTA), and its message gives the size asked for and the
// budget. A refusal with another cause, such as a seccomp filter, does not match. Unix does not say why
// it refused: there the error matches when the limit is finite and the errno is
// one that going over it gives, so a system short of memory can match too.
// After mlockall(MCL_FUTURE) it is mmap that refuses; that error does not match.
//
// An allocation that does not fit on the memfd_secret tier but does fit on
// mmap+mlock is not an error; see [Capabilities.MemfdSecret].
var ErrLockBudget = errors.New(
	"secmem: over the lock budget — the operating system refused to lock more memory for this process (raise it with EnsureMemlockLimit)")

// ErrWipeFailed is matched, with errors.Is, by the error of a call that should
// have wiped a secret and could not, because the operating system refused to make
// the memory writable. [SecureBuffer.Destroy] and [SecureArena.Destroy] have then
// released the memory unwiped: the operating system clears it before anyone else
// gets it, but nothing says when. After [WipeAllSecrets] the secret is still in
// place and the buffer still works, although Unseal may return [ErrWiped] if it was
// sealed, because the key was wiped. Do not count on that: end the process. The error also matches the
// system's own. This is not known to happen in practice.
var ErrWipeFailed = errors.New("secmem: a secret could not be wiped")

// ErrIntegrity is returned by [SecureBuffer.Unseal] when the bytes of a sealed
// buffer are not the bytes [SecureBuffer.Seal] left there: the keyed tag Seal
// took over the dormant region no longer matches. Something changed the bytes
// after the tag was taken — a Rowhammer bit flip, a DRAM soft error, or a stray
// write that landed before the page became inaccessible.
//
// The buffer stays sealed and keeps refusing; the secret is not handed out
// in its altered form, because a signature made under a key with one known
// bit changed can leak that bit of the real key. [SecureBuffer.Destroy] is the
// way out, and reports ErrIntegrity too while completing the wipe. A tag that
// was itself corrupted is indistinguishable from a corrupted secret and is
// reported the same way: fail closed.
var ErrIntegrity = errors.New(
	"secmem: integrity failure — the sealed contents changed while dormant; buffer stays sealed")

// ErrCanaryViolation is returned by [SecureBuffer.Destroy],
// [SecureArena.Destroy], [ArenaSlot.Release] and [WipeAllSecrets] when the
// canary slack adjacent to a secret was overwritten: some code in this
// process wrote past the end of a buffer or slot. The operation completes
// regardless, the wipe included.
//
// This is a memory-safety bug report, not a security breach by itself: treat
// it like a failed assertion. Find and fix the overflow; do not suppress the
// error.
var ErrCanaryViolation = errors.New(
	"secmem: canary violation — memory adjacent to a secret was overwritten (out-of-bounds write bug in this process)")
