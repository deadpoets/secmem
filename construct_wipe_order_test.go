package secmem

import (
	"errors"
	"testing"
	"time"
)

// These tests put an emergency wipe at the two points inside the set-up of a
// region where it could go wrong. A region is registered with the janitor
// before its page protection is final, so a wipe can find it at any moment
// after that. The wipe makes the region writable and then writes to it: a
// protection change that did not hold the region's lock could land between the
// two, and the fault would end the process in the middle of the wipe.
//
// The order is forced through janitorRegisterTestHook and protectNewRegion,
// and a wrong order is reported rather than left to crash. Not parallel: the
// hooks are process-wide.

// wipeDuringProtect runs setUp with a wipe of the region it registers started
// at the moment setUp changes the region's protection. The wipe has to wait for
// the region's lock until that change is made; if it gets through, the change
// was made without the lock and the test fails.
func wipeDuringProtect(t *testing.T, setUp func() error) error {
	t.Helper()
	var key uint64
	janitorRegisterTestHook = func(k uint64) { key = k }
	protectNewRegion = func(region secRegion, prot int) error {
		janitorRegisterTestHook = nil
		peeked, ok := emergencyJanitor.peekAny(key)
		if !ok {
			t.Error("the region being protected is not registered")
			return mprotectSecretMem(region, prot)
		}
		wiped := make(chan error, 1)
		go func() { wiped <- emergencyJanitor.wipeInPlace(key) }()
		t.Cleanup(func() {
			if err := <-wiped; err != nil {
				t.Errorf("wipe: %v", err)
			}
		})
		deadline := time.Now().Add(10 * time.Second)
		for {
			peeked.mu.mu.Lock()
			queued := peeked.mu.writersWaiting >= 1
			peeked.mu.mu.Unlock()
			if queued {
				return mprotectSecretMem(region, prot)
			}
			select {
			case err := <-wiped:
				wiped <- err // for the cleanup
				t.Error("a wipe ran while the region's protection was being changed: the change does not hold the region's lock")
				return mprotectSecretMem(region, prot)
			default:
			}
			if time.Now().After(deadline) {
				t.Error("the wipe neither queued on the region's lock nor finished")
				return mprotectSecretMem(region, prot)
			}
			time.Sleep(time.Millisecond)
		}
	}
	defer func() { janitorRegisterTestHook, protectNewRegion = nil, mprotectSecretMem }()
	return setUp()
}

// wipeAfterRegister runs setUp with a complete wipe of the region it registers
// placed directly after the registration.
func wipeAfterRegister(t *testing.T, setUp func() error) error {
	t.Helper()
	janitorRegisterTestHook = func(key uint64) {
		janitorRegisterTestHook = nil
		if err := emergencyJanitor.wipeInPlace(key); err != nil {
			t.Errorf("wipe: %v", err)
		}
	}
	defer func() { janitorRegisterTestHook = nil }()
	return setUp()
}

// newTestKeyring returns a keyring of the test's own, so that wiping its prekey
// leaves the process's alone.
func newTestKeyring(t *testing.T) *sealKeyring {
	t.Helper()
	k := new(sealKeyring)
	t.Cleanup(func() {
		if k.lock != nil {
			_ = emergencyJanitor.release(k.key, false)
		}
	})
	return k
}

func TestSealPrekey_WipeWhileItIsProtected(t *testing.T) {
	k := newTestKeyring(t)
	err := wipeDuringProtect(t, k.initLocked)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("initLocked: %v", err)
	}
	// The wipe was waiting for the lock, so the prekey is gone by the time a
	// borrow gets it, or the borrow replaces it first. Never a zero prekey.
	err = k.withPrekey(0, func(prekey []byte, _ uint64) error {
		if firstNonZero(prekey) < 0 {
			t.Error("withPrekey handed out a wiped prekey")
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Errorf("withPrekey = %v, want nil or ErrWiped", err)
	}
}

func TestSealPrekey_WipeBeforeItIsFilled(t *testing.T) {
	k := newTestKeyring(t)
	err := wipeAfterRegister(t, k.initLocked)
	if !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Fatalf("initLocked = %v, want ErrWiped", err)
	}
	if k.lock != nil {
		t.Error("a prekey region that was wiped before it was filled is in use")
	}
	// The next use makes a new one.
	if err := k.withPrekey(0, func([]byte, uint64) error { return nil }); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("withPrekey after the wipe: %v", err)
	}
}

func TestClosedAtRest_WipeWhileItIsClosed(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no page protection on this platform")
	}
	var buf *SecureBuffer
	err := wipeDuringProtect(t, func() (err error) {
		buf, err = NewEmptyBuffer(32, WithClosedAtRest())
		return err
	})
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	// Which of the two gets the lock next is open; neither may see the secret
	// area of a buffer that is half closed.
	if err := buf.WithBytes(func([]byte) {}); err != nil && !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Errorf("WithBytes = %v, want nil or ErrWiped", err)
	}
}

func TestClosedAtRest_WipeBeforeItIsClosed(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no page protection on this platform")
	}
	err := wipeAfterRegister(t, func() error {
		buf, err := NewEmptyBuffer(32, WithClosedAtRest())
		if err == nil {
			_ = buf.Destroy()
		}
		return err
	})
	if !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Errorf("NewEmptyBuffer = %v, want ErrWiped", err)
	}
}
