package secmem

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
)

// janitorRegion is one live secret-mapping record.
//
// It intentionally stores only raw mapping metadata and the RW lock shared by
// access callbacks. It does NOT store *SecureBuffer or *SecureArena pointers,
// so GC can still collect wrapper objects and run AddCleanup fallback.
type janitorRegion struct {
	region secRegion
	mu     *bufferRWLock

	// canary describes the [start,end) offsets into region.inner that were
	// filled with the canary pattern at allocation time (a buffer's tail slack;
	// an arena's inter-slot strips and tail). wipeAndFree verifies them — after
	// restoring RW protection, before the wipe destroys the evidence — and
	// reports ErrCanaryViolation without ever skipping the teardown.
	//
	// A descriptor, not a materialized slice: an arena's zones are one per slot
	// and holding them cost 16 bytes of Go heap per slot. See canaryLayout.
	canary canaryLayout

	// sealCipher, when non-nil and true, records that the region's contents
	// are currently ciphertext: the buffer is sealed.
	// Ciphertext would read as a canary violation, so wipeAndFree skips the
	// canary check while set — the wipe itself proceeds unconditionally.
	// Shared with the owning SecureBuffer; nil for arenas (no Seal).
	sealCipher *atomic.Bool

	// wiped is set by the emergency path when the region has been wiped in
	// place and left mapped. It is shared with the owning SecureBuffer or
	// SecureArena, which is the whole point: the janitor deliberately holds no
	// owner pointer, so this flag is the only channel by which the owner can
	// learn its secret is gone and refuse to be reused: every borrow, read and
	// mutation returns ErrWiped. The region stays mapped only so that a slice
	// retained past its callback does not fault.
	wiped *atomic.Bool
}

// janitor tracks live secret mappings so they can be wiped in place: on
// Destroy/Release, on GC cleanup, or all at once via WipeAllSecrets (which an
// opt-in InstallTerminationWipe handler — or the application's own signal
// handler — calls on termination). It installs no signal handler itself.
type janitor struct {
	mu      sync.Mutex
	regions map[uint64]janitorRegion

	// wiped holds regions that WipeAllSecrets wiped IN PLACE and deliberately
	// left mapped (see wipeAndFree's unmap=false path). Their contents are
	// already zero; the entry exists only so a later explicit Destroy — or the
	// GC cleanup once the wrapper is unreachable — can reclaim the address
	// space instead of leaking the mapping until process exit. Entries are
	// stored with the canary layout and sealCipher cleared (moveToWipedIf):
	// the wipe already destroyed the canary pattern, so re-verifying it would
	// report a spurious ErrCanaryViolation.
	wiped map[uint64]janitorRegion
}

// emergencyJanitor is the package-level crash registry.
// Populated by init() so that the package-var initialization cycle is avoided.
var emergencyJanitor *janitor //nolint:gochecknoglobals // Crash-safety registry — must outlive all registered secrets.

func init() { //nolint:gochecknoinits // Emergency janitor must be initialized before any secrets are created.
	emergencyJanitor = &janitor{
		regions: make(map[uint64]janitorRegion),
		wiped:   make(map[uint64]janitorRegion),
	}
	// No signal handler is installed here: touching process-global signal state
	// as a side effect of import is the application's decision, not the
	// library's. Opt in with InstallTerminationWipe, or call WipeAllSecrets from
	// your own handler. Only the per-object runtime.AddCleanup fallback and this
	// registry are wired up by default.
}

// nextJanitorKey mints registration identities. It is a counter, deliberately,
// and NOT the mapping's base address.
//
// The base address is unique for a mapping's lifetime but emphatically not
// across lifetimes: free a region and the OS is free to hand the very same base
// back to the next allocation. A key derived from it therefore aliases two
// unrelated buffers, and every lookup that resolves a key to a region after
// having released the janitor lock can be handed a DIFFERENT buffer than the
// one it looked up. wipeInPlace does exactly that — it waits on one buffer's
// lock and then re-resolves the key — so the aliasing turned into a wipe of a
// live buffer whose lock was never held. A counter cannot be reused, so the
// resolution can only ever return the registration the key was minted for.
//
// Starts at 1 so a zero janitorKey stays recognisable as "never registered".
//
// 64 bits wide end to end — the maps, the owners' fields, the AddCleanup
// argument, LockOrder. It was truncated to uintptr at the mint, which on a
// 32-bit target wraps after 2^32 registrations: register then overwrote a
// live entry, and the long-lived buffer whose key had been reused would, on
// its Destroy, wipe and unmap a DIFFERENT live buffer with no lock held. A
// 64-bit counter cannot be exhausted in practice, and register checks anyway.
var nextJanitorKey atomic.Uint64 //nolint:gochecknoglobals // identity source for the crash registry.

// errJanitorKeyCollision is returned by register when the key it minted is
// already registered — reachable only if the counter has wrapped, which a
// 64-bit counter cannot do in practice. It is refused rather than tolerated
// because the alternative is a silent overwrite of another buffer's identity.
var errJanitorKeyCollision = errors.New("secmem: janitor key space exhausted (registration identity collision)")

// janitorWipeTestHook, when non-nil, runs inside the emergency wipe passes'
// critical section: region lock held, region moved to the wiped set, wipe
// done, lock not yet released. It lets a test park a pass at exactly the point a
// concurrent GC cleanup used to consult the registry and find nothing (see
// TestJanitorRelease_ConcurrentWithWipePass_ReclaimsMapping). Nil in
// production; the passes are cold paths, so the nil check costs nothing that
// matters.
var janitorWipeTestHook func() //nolint:gochecknoglobals // test seam, nil in production.

// register records one live secret mapping and returns its janitor key.
// canary may be the zero layout when the allocation has no armed slack;
// sealCipher may be nil when the owner has no seal-cipher state (arenas).
//
// A key that is already registered — in either set, since a wiped-in-place
// region is still a live mapping with an owner — or the reserved zero is
// refused with errJanitorKeyCollision and nothing is recorded; the caller
// still owns the region and must release it.
func (j *janitor) register(region secRegion, canary canaryLayout, mu *bufferRWLock, sealCipher, wiped *atomic.Bool) (uint64, error) {
	key := nextJanitorKey.Add(1)
	j.mu.Lock()
	defer j.mu.Unlock()
	if key == 0 {
		return 0, errJanitorKeyCollision
	}
	if _, dup := j.regions[key]; dup {
		return 0, errJanitorKeyCollision
	}
	if _, dup := j.wiped[key]; dup {
		return 0, errJanitorKeyCollision
	}
	j.regions[key] = janitorRegion{
		region:     region,
		mu:         mu,
		canary:     canary,
		sealCipher: sealCipher,
		wiped:      wiped,
	}
	return key, nil
}

// take removes and returns one region. The bool is false when already removed.
func (j *janitor) take(key uint64) (janitorRegion, bool) {
	j.mu.Lock()
	region, ok := j.regions[key]
	if ok {
		delete(j.regions, key)
	}
	j.mu.Unlock()
	return region, ok
}

// takeAny is take over both sets: the live set first, then the wiped set.
func (j *janitor) takeAny(key uint64) (janitorRegion, bool) {
	if region, ok := j.take(key); ok {
		return region, true
	}
	return j.takeWiped(key)
}

// peekAny returns one region WITHOUT removing it, so a caller can inspect its
// lock before committing to take it. Both sets are searched: a region the
// emergency path already wiped in place is still MAPPED and its owner is still
// usable, so it can hold a secret written since — a later wipe must not skip
// it just because the first one moved it.
func (j *janitor) peekAny(key uint64) (janitorRegion, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if region, ok := j.regions[key]; ok {
		return region, true
	}
	region, ok := j.wiped[key]
	return region, ok
}

// takeAnyIf is takeAny that refuses unless the stored region is the SAME
// registration the caller already locked, identified by its lock pointer.
// Used by the GC cleanup (release with lockHeld=false); the wipe passes use
// moveToWipedIf, which applies the same rule.
//
// wipeInPlace and tryWipeInPlace resolve a key, release the janitor lock to
// wait on that region's lock, then resolve the key again. Between those two
// resolutions the registration can be torn down and a new one filed — so the
// second resolution must be told which registration the caller is actually
// holding, not merely which key it started from. Wiping the other one would
// zero a live buffer with no lock held, racing its accessors and its Seal.
//
// Unique keys (see nextJanitorKey) already make that aliasing unreachable. This
// check is what makes the wipe safe LOCALLY, without depending on that global
// invariant surviving a future change to how keys are minted — and it is the
// property the regression test can actually assert.
//
// The lock pointer is a sound identity: the caller holds a live reference to it
// for the whole comparison, so the GC cannot recycle the address underneath.
func (j *janitor) takeAnyIf(key uint64, mu *bufferRWLock) (janitorRegion, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if region, ok := j.regions[key]; ok {
		if region.mu != mu {
			return janitorRegion{}, false
		}
		delete(j.regions, key)
		return region, true
	}
	if region, ok := j.wiped[key]; ok {
		if region.mu != mu {
			return janitorRegion{}, false
		}
		delete(j.wiped, key)
		return region, true
	}
	return janitorRegion{}, false
}

// moveToWipedIf is takeAnyIf followed by a retain in the wiped set, in ONE
// registry critical section: the region is transferred from the live set to
// the wiped set, or left where it is if already there, and the registration
// as it was (canary layout intact, for wipeAndFree's check) is returned. Same
// identity rule as takeAnyIf — the caller must hold the region's exclusive
// lock and passes it so a registration it did not lock is never touched.
//
// The passes used to do this as two operations with the wipe in between, and
// for the length of that window the registration was in NEITHER set. That
// window was invisible to the passes and to Destroy, which all take the
// region lock first, but not to the GC cleanup, which used to consult the
// registry lock-free: it found nothing, returned, and was consumed — and the
// retain that landed afterwards parked the mapping where only that cleanup or
// a Destroy on an unreachable wrapper could ever reclaim it. A locked mapping
// leaked for the life of the process. The cleanup now also locks first (see
// release), and this keeps the registry itself gap-free so that no path,
// present or future, can look in between.
//
// The stored entry has its canary zones and seal-cipher flag cleared: the
// wipe destroys the canary pattern, and re-verifying zeroed slack would
// report a violation that never happened.
//
// wasLive reports that the registration came from the live set, which is what
// a caller whose wipe then does not run has to hand back to returnToLive.
func (j *janitor) moveToWipedIf(key uint64, mu *bufferRWLock) (region janitorRegion, wasLive, ok bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if region, ok := j.regions[key]; ok {
		if region.mu != mu {
			return janitorRegion{}, false, false
		}
		delete(j.regions, key)
		retained := region
		retained.canary = canaryLayout{}
		retained.sealCipher = nil
		j.wiped[key] = retained
		return region, true, true
	}
	if region, ok := j.wiped[key]; ok {
		if region.mu != mu {
			return janitorRegion{}, false, false
		}
		return region, false, true
	}
	return janitorRegion{}, false, false
}

// returnToLive undoes moveToWipedIf for a region whose wipe did not run
// (errWipeSkipped): the registration goes back to the live set as it was,
// canary layout and seal-cipher flag included. Left in the wiped set it would
// contradict that set's one invariant — its contents are already zero — and
// its erased layout would make a later Destroy pass over an overflow it should
// report. The caller still holds the region's exclusive lock, so nothing can
// have taken the entry in between.
func (j *janitor) returnToLive(key uint64, region janitorRegion) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if filed, ok := j.wiped[key]; ok && filed.mu == region.mu {
		delete(j.wiped, key)
		j.regions[key] = region
	}
}

// takeWiped removes and returns one wiped-but-still-mapped region.
func (j *janitor) takeWiped(key uint64) (janitorRegion, bool) {
	j.mu.Lock()
	region, ok := j.wiped[key]
	if ok {
		delete(j.wiped, key)
	}
	j.mu.Unlock()
	return region, ok
}

// restoreWriteAccess is wipeAndFree's first step. A package var solely so a
// test can make it fail and drive the left-unwiped branch below, the way
// sealProtect exists for Seal's rollback; production always runs
// mprotectSecretMem.
var restoreWriteAccess = mprotectSecretMem

// releaseTestHook, when set, is given each region after its wipe and before
// anything else that could clear it. That is the only place where reading
// zeros proves the wipe ran: the madvise that follows already drops the
// frames of an anonymous mapping, so by the time the quarantine replaces the
// range there is nothing left to see. Nil in production. Atomic because the
// cleanup of a buffer some other test dropped can run while a test sets it.
var releaseTestHook atomic.Pointer[func(secRegion)]

// errWipeSkipped marks the one emergency-path outcome in which the region was
// NOT wiped: write access could not be restored, the wipe would have faulted,
// and the region was left exactly as it was. The passes test for it and do not
// mark such a region wiped — that flag would make every mutator refuse a
// secret that is still there and, worse, tell ArenaSlot.Release that a
// read-only slab had been made writable when it is still PROT_READ.
var errWipeSkipped = errors.New("secmem: janitor: write access could not be restored; region left as it was, unwiped")

// wipeAndFree wipes one mapping and, when unmap is true, releases it. When
// lockHeld is false, it first acquires the region's exclusive lock to block
// in-flight callbacks.
//
// Order is deliberate and load-bearing:
//  1. mprotect RW — a sealed/read-only region must be writable to wipe, and
//     readable to verify canaries.
//  2. verify canary zones — BEFORE the wipe destroys the evidence.
//  3. wipe — unconditionally: a canary violation reports a bug, it never
//     leaves secret memory mapped.
//  4. madvise + unmap — only when unmap is true.
//
// unmap is false ONLY on the emergency-wipe path (see WipeAllSecrets): there the
// process is exiting imminently and the kernel reclaims every mapping on exit,
// so the region is wiped but left MAPPED. Unmapping it while application
// goroutines are still running in the shutdown window would turn any late
// retained slice's access into a use-after-munmap SIGSEGV; a wiped-but-mapped
// region instead holds zeros. The explicit Destroy path (wrapper nil'd under the lock) and
// the GC-cleanup path (wrapper unreachable) have no such live accessor and pass
// unmap=true to fully release.
//
// A canary violation and a free failure are both returned (joined).
func wipeAndFree(region janitorRegion, lockHeld, unmap bool) error {
	if !lockHeld {
		region.mu.lock()
		defer region.mu.unlock()
	}

	if err := restoreWriteAccess(region.region, 3 /*PROT_READ|PROT_WRITE*/); err != nil {
		// A sealed region is PROT_NONE and a read-only one is PROT_READ, so
		// without write access the canary read below and the wipe after it
		// both fault the process. "Continue cleanup" would mean continue into
		// a SIGSEGV — inside a signal handler, on the emergency path, aborting
		// the wipe of every region this pass had not reached yet. Give up on
		// the wipe instead: on the emergency path leave the region exactly as
		// it was (and say so with errWipeSkipped, so it is not flagged wiped);
		// on a release, go straight to the unmap — an unwiped region that is
		// unmapped is bad, but a crash mid-emergency-wipe is worse.
		slog.Error("secmem: janitor could not restore write access — continuing WITHOUT wiping",
			slog.Any("error", err),
		)
		if !unmap {
			return fmt.Errorf("%w: %w", errWipeSkipped, err)
		}
		werr := fmt.Errorf("secmem: janitor: restoring write access failed, region released unwiped: %w", err)
		// The advice needs no write access, so it is the one step that can
		// still run. Be precise about what it is worth, per tier: on an anon
		// mapping it drops the frames now instead of at the munmap below,
		// which is NOT a wipe — the free list keeps their contents until the
		// kernel zeroes them for the next user. On memfd_secret it only zaps
		// the page tables; the kernel zeroes the folios itself when the
		// munmap drops the mapping (see madviseBeforeFree). Its result is
		// reported rather than assumed: a refusal here means the region went
		// back with nothing done to it at all, and the caller should know.
		var aerr error
		if err := madviseBeforeFree(region.region); err != nil {
			aerr = fmt.Errorf("secmem: janitor: releasing frames of unwiped region failed: %w", err)
		}
		return errors.Join(werr, aerr, freeSecretMem(region.region))
	}

	// Ciphertext (a sealed buffer) cannot be canary-verified — skip the
	// check, never the wipe. The explicit Destroy path decrypts first, so
	// this branch is only reached by the emergency-wipe and GC-cleanup paths.
	var canaryErr error
	if region.sealCipher == nil || !region.sealCipher.Load() {
		if !region.canary.intact(region.region.inner) {
			canaryErr = ErrCanaryViolation
		}
	}

	secureWipeSlice(region.region.inner)

	// The region holds zeros now, not ciphertext. The flag is shared with the
	// owning SecureBuffer, so leaving it set would let a later Unseal
	// decrypt wiped memory and hand the caller the resulting
	// pseudorandom garbage as if it were the secret.
	if region.sealCipher != nil {
		region.sealCipher.Store(false)
	}

	if !unmap {
		// Emergency-wipe path: secret is wiped; leave the region mapped so a
		// slice retained past its callback sees zeros rather than faulting on
		// freed memory.
		return canaryErr
	}

	if hook := releaseTestHook.Load(); hook != nil {
		(*hook)(region.region)
	}

	// The region holds zeros, and the munmap frees its frames whether or not
	// the advice was taken (it is refused on kernels older than 5.18) — so a
	// refusal here changes nothing worth reporting.
	_ = madviseBeforeFree(region.region)
	// Retire rather than free: where the quarantine is in force the range
	// stays reserved and inaccessible for a while, so a slice retained past
	// this point faults instead of aliasing the next allocation.
	return errors.Join(canaryErr, retireSecretMem(region.region))
}

// markWiped tells the owning SecureBuffer/SecureArena that its secret is gone,
// so every mutating entry point starts refusing with ErrWiped. Called only on
// the emergency path, only with the region's exclusive lock held, so it
// cannot land while an accessor is mid-flight — and only when the wipe
// actually ran, which also means write access was restored and the region
// left writable. The owner relies on that second fact: ArenaSlot.Release
// treats a set flag as "the slab is writable whatever readOnly says". A pass
// whose wipeAndFree returned errWipeSkipped therefore does not call this.
//
// The explicit Destroy and GC-cleanup paths do NOT call it: they unmap the
// region and nil the owner's own state, which already makes the object refuse
// with ErrDestroyed.
func markWiped(region janitorRegion) {
	if region.wiped != nil {
		region.wiped.Store(true)
	}
}

// release wipes and frees the region for key exactly once. Safe to race with
// Destroy, the GC cleanup and the emergency wipe: the first taker wins, others
// observe "already gone".
//
// A region that WipeAllSecrets already wiped in place is still holding its
// mapping; release finds it in the wiped set and completes the unmap it
// deliberately deferred. That is safe here and not there: release runs under
// the region's exclusive lock, so no accessor can be in flight.
//
// lockHeld is true from Destroy, which already holds that lock and so is
// serialized against every pass; it may take from the registry directly. The
// GC cleanup passes false and must NOT: it used to take first and lock
// second, and a wipe pass that held the lock at that moment could be between
// removing the region and parking it in the wiped set — so the cleanup found
// nothing, returned nil, and was consumed forever, leaving the mapping in the
// wiped set with nothing left to reclaim it (the wrapper was unreachable —
// that is why the cleanup ran). It now peeks, locks, then re-resolves under
// its own exclusive lock, matched on the lock it holds: the same order as
// wipeInPlace and tryWipeInPlace, for the same reason. Between the peek and
// the lock the region can only move between the two sets, never leave them
// (moveToWipedIf), so the re-resolution finds it unless a Destroy released it
// first — in which case there is nothing left to do.
func (j *janitor) release(key uint64, lockHeld bool) error {
	if lockHeld {
		region, ok := j.takeAny(key)
		if !ok {
			return nil
		}
		return wipeAndFree(region, true, true)
	}
	peeked, ok := j.peekAny(key)
	if !ok {
		return nil
	}
	peeked.mu.lock()
	defer peeked.mu.unlock()
	region, ok := j.takeAnyIf(key, peeked.mu)
	if !ok {
		return nil
	}
	return wipeAndFree(region, true, true)
}

// wipeInPlace wipes the region for key exactly once WITHOUT unmapping it,
// moving it to the wiped set so a later release can reclaim the mapping (the
// move is exclusive, so it never races Destroy into a double-free). Used by WipeAllSecrets:
// unmapping there would risk a use-after-munmap fault against a goroutine still
// holding the buffer (see wipeAndFree).
//
// This blocks until the region's exclusive lock is free — i.e. until any
// in-flight borrowing callback returns. Callers that must not stall behind a
// slow borrow should try tryWipeInPlace first.
//
// The lock is taken BEFORE the region moves between sets, and held across the
// wipe. Removing the region first would open a window in which it is in
// neither map: a Destroy already queued on this same lock would then find
// nothing to free, report success, and never unmap — and an entry landing in
// the wiped set afterwards would strand the mapping there, where nothing
// collects it. The move itself is one registry operation (moveToWipedIf), so
// the same window cannot open for a path that does not hold this lock either.
// Same ordering as tryWipeInPlace, same reason.
func (j *janitor) wipeInPlace(key uint64) error {
	peeked, ok := j.peekAny(key)
	if !ok {
		return nil
	}
	peeked.mu.lock()
	defer peeked.mu.unlock()

	// Re-resolve under our own exclusive lock: Destroy or the GC cleanup may
	// have completed the whole teardown while we waited, in which case there
	// is nothing left to wipe. Matched on the lock we are holding, not on the
	// key alone — see takeAnyIf for why the key is not sufficient identity.
	region, wasLive, ok := j.moveToWipedIf(key, peeked.mu)
	if !ok {
		return nil
	}
	err := wipeAndFree(region, true, false)
	switch {
	case !errors.Is(err, errWipeSkipped):
		markWiped(region)
	case wasLive:
		j.returnToLive(key, region)
	}
	if janitorWipeTestHook != nil {
		janitorWipeTestHook()
	}
	return err
}

// tryWipeInPlace is wipeInPlace without the wait. done is false only when the
// region is still registered but its lock is held — a borrowing callback is in
// flight — in which case nothing was wiped and the caller should retry with the
// blocking path. An already-released region reports done (there is nothing left
// to do), not a retry.
func (j *janitor) tryWipeInPlace(key uint64) (done bool, err error) {
	peeked, ok := j.peekAny(key)
	if !ok {
		return true, nil // already released by another path
	}
	if !peeked.mu.tryLock() {
		return false, nil // borrow in flight — leave it for the blocking pass
	}
	defer peeked.mu.unlock()

	// Re-resolve under our own exclusive lock so the wipe still happens exactly
	// once even if Destroy or the GC cleanup won the race in between. Matched on
	// the held lock: the window here is far narrower than wipeInPlace's, because
	// tryLock does not wait, but it is not zero.
	region, wasLive, ok := j.moveToWipedIf(key, peeked.mu)
	if !ok {
		return true, nil
	}
	err = wipeAndFree(region, true, false)
	switch {
	case !errors.Is(err, errWipeSkipped):
		markWiped(region)
	case wasLive:
		j.returnToLive(key, region)
	}
	if janitorWipeTestHook != nil {
		janitorWipeTestHook()
	}
	return true, err
}

// wipeAllInPlace wipes every currently-registered secret in place, exactly once
// each, and returns any canary/wipe errors joined.
//
// Two passes, deliberately. The first wipes every region whose lock is free at
// that instant; the second blocks on whatever is left, one goroutine per region.
// A single goroutine parked inside a long WithBytes callback therefore delays
// only ITS OWN buffer — every other secret in the process is either already
// zeroed by the first pass or wiped the moment its own lock frees. A one-pass
// loop would let that one borrow hold the whole emergency wipe hostage in
// registry-map order.
//
// The second pass must not be a sequential loop, which is the bug this shape
// fixes. tryWipeInPlace reports "not done" for a lock held at the instant it
// looks, including a momentary one, so a buffer that is merely mid-WithBytes
// during the first pass lands in deferred alongside the genuinely stuck one.
// Blocking on those in slice order — which is map-iteration order, i.e. random —
// then serializes an innocent buffer behind the long borrow, recreating exactly
// the hostage situation the two-pass split exists to prevent. Waiting on each
// region independently makes the ordering irrelevant.
//
// The cost is one goroutine per region still locked at the end of the first
// pass. That set is normally empty and is bounded by the number of live
// registrations; bounding it with a worker pool would reintroduce the bug as
// soon as the stuck borrows outnumbered the workers.
//
// The already-wiped set is swept too. Those regions are still mapped and their
// owners are still usable, so anything written to one since the last wipe is a
// live secret; skipping them would let a second WipeAllSecrets report success
// over plaintext it never touched. Re-wiping a region that really is still
// zeroed costs one memclr and reports nothing (moveToWipedIf cleared its canary
// zones, so there is no stale pattern to fail against).
func (j *janitor) wipeAllInPlace() error {
	j.mu.Lock()
	keys := make([]uint64, 0, len(j.regions)+len(j.wiped))
	for key := range j.regions {
		keys = append(keys, key)
	}
	for key := range j.wiped {
		keys = append(keys, key)
	}
	j.mu.Unlock()

	var errs error
	deferred := make([]uint64, 0, len(keys))
	for _, key := range keys {
		done, err := j.tryWipeInPlace(key)
		if err != nil {
			errs = errors.Join(errs, err)
		}
		if !done {
			deferred = append(deferred, key)
		}
	}
	if len(deferred) == 0 {
		return errs
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	wg.Add(len(deferred))
	for _, key := range deferred {
		go func() {
			defer wg.Done()
			if err := j.wipeInPlace(key); err != nil {
				mu.Lock()
				errs = errors.Join(errs, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errs
}

// WipeAllSecrets immediately wipes the contents of every live [SecureBuffer] and
// [SecureArena] registered in this process, then returns. It is an emergency /
// pre-termination wipe you can call from your OWN shutdown or panic-recovery
// handler:
//
//	sig := make(chan os.Signal, 1)
//	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
//	go func() { <-sig; _ = secmem.WipeAllSecrets(); os.Exit(0) }()
//
// Semantics:
//
//   - Regions are wiped in place but NOT unmapped: the process is assumed to be
//     terminating and the kernel reclaims the mappings on exit. Unmapping while
//     another goroutine might still hold a slice it kept from a callback
//     would risk a use-after-munmap fault; left mapped, such a slice sees
//     zeros. A later explicit [SecureBuffer.Destroy] (or the GC cleanup, once
//     the wrapper is unreachable) does complete the unmap — by then the caller
//     has stated it is done with the buffer, so the mapping is reclaimed rather
//     than held until exit.
//
//   - After this call every affected buffer is dead: its secret is gone and it
//     cannot be reused. Every borrow, read and mutation returns [ErrWiped]
//     (which wraps [ErrDestroyed]): WithBytes and WithBytesErr on a buffer or
//     on a slot acquired before the wipe, CopyOut, ByteAt, ConstantTimeEqual,
//     WriteTo, every mutating method, and [SecureArena.Acquire]. A key that
//     was wiped therefore fails its next operation instead of computing with
//     zeros. This is a one-way emergency wipe, not a reusable clear. Teardown
//     is not refused: Destroy works, and [ArenaSlot.Release] on a slot
//     acquired before the wipe still succeeds and reports no canary violation
//     for the strips the wipe zeroed.
//
//     One gap, stated rather than papered over: a slice kept past the
//     callback that produced it (already a contract violation) still reaches
//     the mapped region and can write to it. A later WipeAllSecrets, Release
//     or Destroy does zero anything written that way — the sweep covers
//     regions already wiped once, precisely for this case.
//
//   - Safe to call concurrently with Destroy and from multiple goroutines; each
//     region is wiped exactly once per call.
//
//   - The error joins what the passes found: [ErrCanaryViolation] for a region
//     whose canary slack was overwritten, and an error for any region whose
//     write access could not be restored and so was left unwiped. Neither
//     stops the wipe of any other region.
//
// # It can block
//
// Wiping a region takes that region's exclusive lock, so a buffer whose
// borrowing callback ([SecureBuffer.WithBytes] and friends) is still running
// cannot be wiped until the callback returns — and a callback that never
// returns blocks this call forever. The alternative would be zeroing memory a
// callback is actively reading, which is a data race and a likely crash.
//
// The cost is contained to the offending buffer, not the process: regions are
// wiped in two passes, so every buffer NOT currently borrowed is already zeroed
// by the time this call starts waiting on the ones that are. If your shutdown
// path must be bounded, run WipeAllSecrets in its own goroutine and exit on a
// timer — the first pass will have done its work regardless — and keep
// borrowing callbacks short, which the borrowing contract asks for anyway.
// [InstallTerminationWipe] does exactly that, with a five-second bound.
//
// A callback also blocks it by calling back into its own buffer while this
// call is queued: Len, MappedLen, IsSealed and IsDestroyed take the same read
// lock the access methods do, and the lock prefers the waiting writer.
//
// secmem installs NO signal handler on its own. For automatic wiping on
// termination signals, call [InstallTerminationWipe] once at startup, or wire
// WipeAllSecrets into your own handler as above.
func WipeAllSecrets() error {
	return emergencyJanitor.wipeAllInPlace()
}
