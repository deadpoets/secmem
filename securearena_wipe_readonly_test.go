package secmem

import (
	"bytes"
	"errors"
	"testing"
)

// TestArena_EmergencyWipeOnReadOnlySlab pins how a read-only slab and the
// emergency wipe compose. The janitor restores write access to wipe and
// deliberately leaves the slab that way, so that a slot acquired before the wipe
// can still be released without faulting. Two things follow. Release must not go
// by the arena's own readOnly flag, which still says read-only, or the slot
// could never be returned. And ReadOnly must be refused on the dead slab, or it
// would re-protect the pages that Release is about to write.
//
// So after WipeAllSecrets, ReadOnly and ReadWrite refuse with ErrWiped like
// every other state change on a dead object, and Release on a slot acquired
// before the wipe succeeds.
func TestArena_EmergencyWipeOnReadOnlySlab(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	arena, err := NewArena(32, 2)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewArena: %v", err)
	}
	defer func() { _ = arena.Destroy() }()
	slot, err := arena.Acquire()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Acquire: %v", err)
	}
	if err := slot.WithBytes(func(b []byte) { copy(b, bytes.Repeat([]byte{0x5A}, 32)) }); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if err := arena.ReadOnly(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("ReadOnly: %v", err)
	}
	// The documented contract while read-only: Release refuses.
	if err := slot.Release(); !errors.Is(err, ErrReadOnly) {
		skipIfLockRefused(t, err)
		t.Fatalf("Release on a read-only slab returned %v, want ErrReadOnly", err)
	}

	if err := WipeAllSecrets(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WipeAllSecrets: %v", err)
	}

	// Dead slab: re-protecting it in either direction is refused.
	if err := arena.ReadOnly(); !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Fatalf("ReadOnly after the emergency wipe returned %v, want ErrWiped", err)
	}
	if err := arena.ReadWrite(); !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Fatalf("ReadWrite after the emergency wipe returned %v, want ErrWiped", err)
	}
	// The slot is zeros (still mapped) and a borrow is refused ...
	if !slotRegionIsZero(t, slot) {
		t.Error("slot contents survived the emergency wipe")
	}
	requireWiped(t, "slot.WithBytes", slot.WithBytes(func([]byte) {}))
	// ... and can be released: the slab is writable, whatever readOnly says.
	if err := slot.Release(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Release after the emergency wipe returned %v, want nil", err)
	}
	if slot.IsLive() {
		t.Fatal("slot still live after Release")
	}
	if err := arena.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
}
