//go:build linux

// Linux secure memory: guarded allocations via memfd_secret (L4) or
// mmap+mlock (L3).
//
// Every allocation is bracketed by PROT_NONE guard pages:
//
//	[ guard | secret pages | guard ]
//
// The guards are never faulted in, so they cost no RAM, and any linear
// over/under-flow that reaches them faults instead of silently reading or
// writing whatever the kernel happened to place next to the secret.
//
// ⚠ CONSTRUCTION (do not "simplify" back to MAP_FIXED):
//
//   - L3 (anon): one PROT_NONE anonymous mapping of the whole range, then
//     mprotect the middle RW and mlock it. The guards are not mlocked and
//     carry no RLIMIT_MEMLOCK charge.
//   - L4 (memfd_secret): the secretmem file is sized to the WHOLE range and
//     mapped once, PROT_NONE, at an address the kernel picks; the middle is
//     then mprotected RW and every page of it is faulted in before the
//     allocation is returned (populateSecretMem). The guards are secretmem
//     pages that are never accessible and never faulted.
//
// ⚠ L4 MEMLOCK ACCOUNTING DIFFERS BY KERNEL, and the populate step is what
// makes both behave the same to a caller:
//
//   - Before "mm/secretmem: properly account locked pages" (mainline
//     97d34aa65c29, September 2026, backported to stable as a CVE fix): the
//     mmap marks the VMA VM_LOCKED and charges the WHOLE mapping, guards
//     included, to the process's locked_vm. Over budget, the mmap fails with
//     EAGAIN. CAP_IPC_LOCK bypasses the limit.
//   - With it: the mmap charges nothing and always succeeds. Each page is
//     charged when it is first faulted, to the calling USER's locked total
//     (shared by every process of that uid), against the faulting process's
//     RLIMIT_MEMLOCK; CAP_IPC_LOCK does not bypass it; and a fault over the
//     limit is a SIGBUS. The guards are never faulted and cost nothing.
//
// Left lazy, the second form would turn "over budget" from an error at the
// constructor into a fatal signal at whichever later write first touches an
// unfaulted page. Populating at allocation time moves that failure back to
// where it can be returned, after which the allocation falls through to L3
// like any other L4 refusal.
//
// Why not MAP_FIXED over the middle of an anonymous reservation: that is not
// atomic on failure. When the mmap fails (for example EAGAIN once the memlock
// budget is spent), the kernel can already have removed the middle, leaving a
// hole another thread can map into, and an error path that then unmaps the
// whole reservation destroys that thread's mapping — in practice the Go
// runtime's heap metadata, which crashed the GC. With a single mapping there is
// no hole at any instant and every error path unmaps only memory this call
// created.
//
// Destroy unmaps the OUTER range in one munmap call. Unmapping only the
// middle would leak the guards; unmapping guards separately would risk
// leaving the secret mapped on a partial failure.

package secmem

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sysMemfdSecret is the memfd_secret(2) syscall number (asm-generic table,
// shared by amd64 and arm64). Linux 5.14+ with CONFIG_SECRETMEM only.
const sysMemfdSecret = 447

// platformHasSecureMemory: Linux provides mmap+mlock (and memfd_secret where
// available) — constructors never need the insecure-fallback gate here.
const platformHasSecureMemory = true

// guardedSizes validates size and returns (pageSize, rounded, total) where
// rounded is the page-rounded secret area and total = guard+rounded+guard.
func guardedSizes(size int) (pageSize, rounded, total int, err error) {
	if size <= 0 {
		return 0, 0, 0, fmt.Errorf("invalid size %d", size)
	}
	pageSize = unix.Getpagesize()
	if size > math.MaxInt-3*pageSize {
		return 0, 0, 0, fmt.Errorf("size %d too large (page rounding + guards overflow)", size)
	}
	rounded = ((size + pageSize - 1) / pageSize) * pageSize
	return pageSize, rounded, rounded + 2*pageSize, nil
}

// reserveGuarded mmaps one PROT_NONE reservation of total bytes and returns
// (outer, inner) where inner is the middle rounded-size window. The middle is
// still PROT_NONE — the caller makes it usable with mprotect.
func reserveGuarded(pageSize, rounded, total int) (outer, inner []byte, err error) {
	outer, err = unix.Mmap(-1, 0, total, unix.PROT_NONE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, nil, fmt.Errorf("mmap guard reservation: %w", err)
	}
	return outer, outer[pageSize : pageSize+rounded], nil
}

// allocSecretMem allocates a guarded, locked, non-swappable memory region.
//
// Returns:
//   - region: outer (full reservation, unmap target) and inner (page-rounded
//     secret area, wipe/lock/protect target). See secRegion.
//   - data: inner[:size:size] — the usable portion, capacity-clamped so it
//     cannot be re-sliced into the canary slack.
//   - info: which protections this allocation actually received.
//
// Attempts in order:
//   - L4: memfd_secret mapped once over the whole guarded range (Linux 5.14+)
//   - L3: PROT_NONE reservation, middle mprotect(RW) + mlock + madvise
func allocSecretMem(size int) (region secRegion, data []byte, info allocInfo, err error) {
	pageSize, rounded, total, err := guardedSizes(size)
	if err != nil {
		return secRegion{}, nil, allocInfo{}, fmt.Errorf("allocSecretMem: %w", err)
	}

	// L4: memfd_secret — secretmem folios are unevictable (never swapped) and
	// the VMA is VM_DONTDUMP by construction, so mlocked and noDump are
	// inherently true, whether or not the kernel also marks the VMA VM_LOCKED
	// (see the file header). noFork is whatever MADV_DONTFORK actually
	// achieved on the memfd mapping, reported and never assumed: the mapping
	// is MAP_SHARED, so without it a forked child does not merely inherit a
	// copy-on-write snapshot, it shares the live secret pages.
	if r, noFork, e := allocMemfdSecret(pageSize, rounded, total); e == nil {
		return r, r.inner[:size:size], allocInfo{
			offHeap:     true,
			mlocked:     true,
			memfdSecret: true,
			noDump:      true,
			noFork:      noFork,
			guardPages:  true,
		}, nil
	}

	// L3: guarded mmap + mlock + madvise.
	region, info, err = allocMapAnonGuarded(pageSize, rounded, total)
	if err != nil {
		return secRegion{}, nil, allocInfo{}, err
	}
	return region, region.inner[:size:size], info, nil
}

// allocMapAnonGuarded is the shared L3 body: reserve guards, open the middle
// RW, lock it, apply best-effort madvise. On ANY failure the whole
// reservation is unmapped — no partial layouts escape.
func allocMapAnonGuarded(pageSize, rounded, total int) (secRegion, allocInfo, error) {
	outer, inner, err := reserveGuarded(pageSize, rounded, total)
	if err != nil {
		return secRegion{}, allocInfo{}, err
	}

	if err := unix.Mprotect(inner, unix.PROT_READ|unix.PROT_WRITE); err != nil {
		unmapOnError(outer)
		return secRegion{}, allocInfo{}, fmt.Errorf("mprotect inner RW: %w", err)
	}
	if err := unix.Mlock(inner); err != nil {
		unmapOnError(outer)
		return secRegion{}, allocInfo{}, lockRefused(err, rounded)
	}

	// Best-effort — not all kernels support both flags. The outcome is not
	// swallowed: it is recorded in info so Capabilities can report the truth.
	noDump := unix.Madvise(inner, unix.MADV_DONTDUMP) == nil
	noFork := unix.Madvise(inner, unix.MADV_DONTFORK) == nil

	// Deny the kernel's page-copying optimizations — both can duplicate
	// secret bytes onto physical frames outside our wipe's reach:
	//   - NOHUGEPAGE: khugepaged collapses anon pages into a transparent
	//     hugepage by COPYING them and freeing the originals unwiped.
	//   - UNMERGEABLE: with PR_SET_MEMORY_MERGE (Linux 6.4+) a container
	//     runtime can opt a whole process into KSM, deduplicating identical
	//     secret pages across processes — a cross-process timing channel.
	// Failures are swallowed deliberately: they mean the kernel was built
	// without THP/KSM, i.e. the threat being disabled does not exist.
	_ = unix.Madvise(inner, unix.MADV_NOHUGEPAGE)
	_ = unix.Madvise(inner, unix.MADV_UNMERGEABLE)

	return secRegion{outer: outer, inner: inner}, allocInfo{
		offHeap:    true,
		mlocked:    true,
		noDump:     noDump,
		noFork:     noFork,
		guardPages: true,
	}, nil
}

// allocMemfdSecret attempts the L4 path: one memfd_secret mapping covering the
// secret and both guards, with the guards left PROT_NONE. Returns an error if
// the tier is unavailable or over budget; the caller falls through to L3.
// noFork reports whether MADV_DONTFORK took effect on the mapping.
func allocMemfdSecret(pageSize, rounded, total int) (region secRegion, noFork bool, err error) {
	// This tier is attempted on amd64 and arm64 only. That is a scope
	// decision, not a syscall-number hazard: 447 is memfd_secret on 386 and
	// the other 64-bit ports as well (and unassigned on 32-bit arm, where the
	// call would just return ENOSYS), but the isolation proofs have only ever
	// been run on amd64 and arm64, and a tier nobody has measured is not
	// offered. Every other architecture falls through to the mmap+mlock path.
	// GOARCH is a compile-time constant, so the check costs nothing.
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return secRegion{}, false, errors.New("memfd_secret: offered on amd64 and arm64 only")
	}
	// Close-on-exec, asked for at creation. Without it the descriptor stays
	// inheritable for the whole window below — ftruncate and the mmap — and a
	// fork+exec from any other goroutine during it hands the child a live
	// descriptor. The child can map it and read the secret pages, so the
	// strongest tier would be the one that leaks across exec.
	//
	// The bit is O_CLOEXEC, not FD_CLOEXEC. memfd_secret(2)'s man page names
	// FD_CLOEXEC, but the kernel tests `flags & O_CLOEXEC` and returns EINVAL
	// for anything outside SECRETMEM_FLAGS_MASK|O_CLOEXEC. Passing FD_CLOEXEC
	// (bit 0) would therefore not merely fail to set close-on-exec — it would
	// fail the syscall outright and silently drop every allocation to the
	// weaker L3 path.
	//
	// Should a kernel ever refuse the flag itself with EINVAL, the call is
	// retried bare and close-on-exec set with fcntl, which leaves a small
	// window but does not give up the tier.
	fd, _, errno := unix.Syscall(sysMemfdSecret, uintptr(unix.O_CLOEXEC), 0, 0)
	if errno == unix.EINVAL {
		fd, _, errno = unix.Syscall(sysMemfdSecret, 0, 0, 0)
		if errno == 0 {
			if _, ferr := unix.FcntlInt(fd, unix.F_SETFD, unix.FD_CLOEXEC); ferr != nil {
				_ = unix.Close(int(fd))
				return secRegion{}, false, fmt.Errorf("memfd_secret: set FD_CLOEXEC: %w", ferr)
			}
		}
	}
	if errno != 0 {
		return secRegion{}, false, errno // ENOSYS = kernel too old, not built, or disabled; EPERM = a seccomp filter
	}
	intFD := int(fd)

	// The file covers the guards too: the whole [guard|middle|guard] range is
	// one secretmem mapping. See the file header for why there is no separate
	// anonymous reservation.
	if err := unix.Ftruncate(intFD, int64(total)); err != nil {
		_ = unix.Close(intFD)
		return secRegion{}, false, fmt.Errorf("ftruncate memfd_secret: %w", err)
	}

	// PROT_NONE everywhere first, so the guards are never accessible at any
	// instant; only the middle is opened below. The kernel picks the address,
	// so a failure here leaves nothing behind to clean up.
	outer, err := unix.Mmap(intFD, 0, total, unix.PROT_NONE, unix.MAP_SHARED)
	// The fd is closed on every path — the mapping (if any) keeps the
	// secretmem file alive.
	_ = unix.Close(intFD)
	if err != nil {
		return secRegion{}, false, fmt.Errorf("mmap memfd_secret: %w", err)
	}
	inner := outer[pageSize : pageSize+rounded]

	// Deny fork inheritance. This mapping is MAP_SHARED, so a child would not
	// get a copy-on-write snapshot but a live view of the secret pages —
	// making the strongest allocation tier the one with the weakest fork
	// posture without it. MADV_DONTFORK only sets VM_DONTCOPY on the VMA, so
	// it applies to a secretmem mapping like any other; the outcome is
	// reported rather than assumed, as on the anon path. It covers the guards
	// as well, since they are part of the same shared mapping.
	//
	// First thing after the mmap, before the slow populate step: a child forked
	// earlier keeps the mapping and sees what is written to it later, whatever
	// noFork says. What remains is a fork between the mmap and this call. mmap
	// has no flag that would close that. An exec ends the sharing, so it takes
	// C code that forks at that instant and does not exec; os/exec always does.
	noFork = unix.Madvise(outer, unix.MADV_DONTFORK) == nil

	if err := unix.Mprotect(inner, unix.PROT_READ|unix.PROT_WRITE); err != nil {
		unmapOnError(outer)
		return secRegion{}, false, fmt.Errorf("mprotect memfd_secret inner RW: %w", err)
	}

	// Fault in and charge every page now, while a refusal can still be
	// returned. See populateSecretMem.
	if err := populateSecretMem(inner, pageSize); err != nil {
		unmapOnError(outer)
		return secRegion{}, false, fmt.Errorf("populate memfd_secret: %w", err)
	}

	// Best-effort THP opt-out, as on the anon path. secretmem folios are not
	// expected to be khugepaged candidates, but the call costs nothing and
	// removes the assumption. (KSM is anon-only — not applicable here.)
	_ = unix.Madvise(inner, unix.MADV_NOHUGEPAGE)

	return secRegion{outer: outer, inner: inner}, noFork, nil
}

// populateSecretMem faults in every page of a memfd_secret secret area, so
// that the memlock charge for it is taken, or refused, here and not at some
// later access. On kernels that charge secretmem per fault (see the file
// header) a first touch over the budget raises SIGBUS, which the Go runtime
// turns into a fatal error no caller can recover.
//
// The touch is therefore made by the kernel, on this process's behalf:
// getrandom(2) writes one byte into each page, and a fault taken inside a
// syscall's copy to user memory is reported as EFAULT from the syscall, never
// as a signal. The byte is zeroed again at once, so the area is returned
// all-zero as a fresh mapping would be. The populate interfaces do not work
// on this mapping: MADV_POPULATE_WRITE fails with EINVAL and mlock with
// ENOMEM (measured on 6.18), faulting nothing in, because get_user_pages does
// not accept secretmem VMAs.
//
// One syscall per page is noise next to the fault it triggers (a secretmem
// fault allocates a folio and removes it from the kernel's direct map).
// GRND_INSECURE never blocks; the byte's quality is irrelevant.
//
// ⚠ The call must be the raw syscall. unix.Getrandom, like every libc
// getrandom, prefers the vDSO implementation, which fills the buffer from
// user mode: the fault is then an ordinary user fault and the SIGBUS is back.
//
// Every page that was faulted before a failure stays charged until the caller
// unmaps the region, which drops the last reference to the secretmem file.
func populateSecretMem(inner []byte, pageSize int) error {
	for off := 0; off < len(inner); off += pageSize {
		for {
			_, err := populateTouch(inner[off : off+1])
			if err == nil {
				break
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		inner[off] = 0
	}
	return nil
}

// populateTouch is the kernel-side one-byte write populateSecretMem uses, a
// package var so a test can refuse a page the way an over-budget fault does.
var populateTouch = func(b []byte) (int, error) { //nolint:gochecknoglobals // test seam.
	//nolint:gosec // G103: the syscall takes the address of the byte to write.
	n, _, errno := unix.Syscall(unix.SYS_GETRANDOM, uintptr(unsafe.Pointer(&b[0])), 1, unix.GRND_INSECURE)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// allocMapAnon allocates the guarded L3 layout only — no memfd_secret
// attempt. Used for [WithoutMemfdSecret], whose buffers a kernel path that
// pins user pages must be able to use.
func allocMapAnon(size int) (region secRegion, data []byte, info allocInfo, err error) {
	pageSize, rounded, total, err := guardedSizes(size)
	if err != nil {
		return secRegion{}, nil, allocInfo{}, fmt.Errorf("allocMapAnon: %w", err)
	}
	region, info, err = allocMapAnonGuarded(pageSize, rounded, total)
	if err != nil {
		return secRegion{}, nil, allocInfo{}, err
	}
	return region, region.inner[:size:size], info, nil
}

// freeSecretMem unlocks the secret area and unmaps the ENTIRE reservation —
// guards and middle in one munmap. Never unmap the fields separately.
func freeSecretMem(region secRegion) error {
	if region.outer == nil {
		return nil
	}
	_ = unix.Munlock(region.inner) // best-effort: a no-op on memfd_secret memory, whose lock is not mlock's
	return unix.Munmap(region.outer)
}

// madviseBeforeFree asks the kernel to drop the secret area's physical frames
// ahead of the munmap in freeSecretMem, as defense-in-depth. Guards have no
// frames to drop.
//
// The area is still mlocked here — freeSecretMem does the munlock — and
// madvise(2) refuses plain MADV_DONTNEED on a range with locked pages
// (EINVAL), on both tiers: the anon tier via our own mlock, the memfd_secret
// tier wherever secretmem marks its VMA VM_LOCKED itself (kernels before the
// accounting change in the file header). The advice therefore has to be
// MADV_DONTNEED_LOCKED (Linux 5.18+), which discards without the pages being
// unlocked first, and is equally valid on a VMA that is not locked. Unlocking
// first is not an alternative: munlock cannot clear VM_LOCKED on a secretmem
// VMA (mlock_fixup skips it), and on the anon tier it would leave the frames
// swappable for the instant before the advice — harmless after a wipe, not on
// the release-unwiped path. On a kernel older than 5.18 the advice is unknown,
// the call fails with EINVAL and the frames are simply released by the munmap
// that follows.
//
// What the advice buys differs per tier, and wipeAndFree's comments rely on
// exactly this:
//   - anon (L3): the frames are dropped now rather than at the munmap a few
//     instructions later; a later touch refaults a zero page. That is NOT a
//     wipe: the freed frames keep their contents on the free list until the
//     kernel zeroes them for their next user (or init_on_free does it sooner).
//   - memfd_secret (L4): only the page tables are zapped. The mapping is
//     MAP_SHARED, so the folios stay in the secretmem inode and hold the
//     secret until munmap drops the last reference, at which point the kernel
//     zeroes them itself (secretmem_free_folio). That, not this call, is the
//     backstop on this tier.
//
// The result is returned so the release-unwiped path can report it instead of
// assuming; the normal path discards it, because by then the area holds zeros
// and the munmap frees the frames either way.
func madviseBeforeFree(region secRegion) error {
	return unix.Madvise(region.inner, unix.MADV_DONTNEED_LOCKED)
}

// mprotectSecretMem applies prot to the secret area ONLY. The guards are
// permanently PROT_NONE and are never touched — re-protecting them would
// defeat their purpose.
// prot: unix.PROT_READ, unix.PROT_READ|unix.PROT_WRITE, or unix.PROT_NONE (seal).
func mprotectSecretMem(region secRegion, prot int) error {
	return unix.Mprotect(region.inner, prot)
}

// unmapOnErrorTestHook, when non-nil, runs inside unmapOnError just before
// the munmap, with the range about to be released. Tests use it to check that
// an error path only ever unmaps address space the allocator still owns.
var unmapOnErrorTestHook func(target []byte) //nolint:gochecknoglobals // test seam, nil in production.

// unmapOnError releases a mapping on an allocation error path. Every such
// path goes through here so the test seam sees all of them.
func unmapOnError(b []byte) {
	if unmapOnErrorTestHook != nil {
		unmapOnErrorTestHook(b)
	}
	_ = unix.Munmap(b)
}

// relockSecretMem is a no-op here: only Windows drops a page lock when the
// protection becomes no-access (see mlock_windows.go). mprotect(PROT_NONE)
// leaves mlock in force.
func relockSecretMem(_ secRegion) error { return nil }
