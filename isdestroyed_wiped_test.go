package secmem

import (
	"errors"
	"testing"
	"time"
)

// TestIsDestroyed_AfterWipeAllSecrets: callers ask IsDestroyed whether they can
// still use the object. After an emergency wipe every use is refused with an
// error that matches ErrDestroyed, so the answer must agree. The mapping is
// still there, and Destroy still has to release it.
func TestIsDestroyed_AfterWipeAllSecrets(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	open, err := NewEmptyBuffer(40)
	if err != nil {
		t.Skipf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = open.Destroy() }()
	sealed, err := NewEmptyBuffer(40)
	if err != nil {
		t.Skipf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = sealed.Destroy() }()
	if err := sealed.Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Seal: %v", err)
	}
	arena, err := NewArena(32, 2)
	if err != nil {
		t.Skipf("NewArena: %v", err)
	}
	defer func() { _ = arena.Destroy() }()

	objects := []struct {
		name        string
		isDestroyed func() bool
		destroy     func() error
		key         uint64
		mapped      func() bool
	}{
		{"buffer", open.IsDestroyed, open.Destroy, open.janitorKey, func() bool { return open.region().inner != nil }},
		{"sealed buffer", sealed.IsDestroyed, sealed.Destroy, sealed.janitorKey, func() bool { return sealed.region().inner != nil }},
		{"arena", arena.IsDestroyed, arena.Destroy, arena.janitorKey, func() bool { return arena.region().inner != nil }},
	}
	for _, o := range objects {
		if o.isDestroyed() {
			t.Errorf("%s: IsDestroyed() = true on a live object", o.name)
		}
	}
	if err := WipeAllSecrets(); err != nil {
		t.Logf("WipeAllSecrets: %v", err) // buffers of other tests included
	}
	for _, o := range objects {
		if !o.isDestroyed() {
			t.Errorf("%s: IsDestroyed() = false after WipeAllSecrets, although every use is refused", o.name)
		}
		if _, held := emergencyJanitor.peekAny(o.key); !held || !o.mapped() {
			t.Errorf("%s: the wipe released the memory; that is Destroy's work", o.name)
		}
		if err := o.destroy(); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("%s: Destroy after the wipe: %v", o.name, err)
		}
		if _, held := emergencyJanitor.peekAny(o.key); held || o.mapped() {
			t.Errorf("%s: Destroy after the wipe did not release the memory", o.name)
		}
		if !o.isDestroyed() {
			t.Errorf("%s: IsDestroyed() = false after Destroy", o.name)
		}
	}
	if n := open.Len(); n != 0 {
		t.Errorf("Len() = %d after Destroy, want 0", n)
	}
}

// TestIsDestroyed_FalseWhenTheWipeWasSkipped: a region that the emergency wipe
// could not make writable keeps its secret and stays usable.
func TestIsDestroyed_FalseWhenTheWipeWasSkipped(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	buf, err := NewEmptyBuffer(16)
	if err != nil {
		t.Skipf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	orig := restoreWriteAccess
	restoreWriteAccess = func(secRegion, int) error { return errors.New("injected") }
	err = emergencyJanitor.wipeInPlace(buf.janitorKey)
	restoreWriteAccess = orig
	if !errors.Is(err, errWipeSkipped) {
		t.Fatalf("wipeInPlace = %v, want errWipeSkipped", err)
	}
	if buf.IsDestroyed() {
		t.Error("IsDestroyed() = true for a buffer that was not wiped")
	}
}

// TestArena_IsDestroyedTakesNoLock asks from inside a slot callback while a wipe
// is queued behind it. A shared lock would wait for that wipe, which waits for
// this callback.
func TestArena_IsDestroyedTakesNoLock(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	a, err := NewArena(32, 1)
	if err != nil {
		t.Skipf("NewArena: %v", err)
	}
	slot, err := a.Acquire()
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	wiped := make(chan error, 1)
	answer := make(chan bool, 1)
	err = slot.WithBytes(func([]byte) {
		go func() { wiped <- emergencyJanitor.wipeInPlace(a.janitorKey) }()
		waitForWritersWaiting(t, a.mu, 1)
		go func() { answer <- a.IsDestroyed() }()
		select {
		case gone := <-answer:
			if gone {
				t.Error("IsDestroyed() = true before the wipe ran")
			}
		case <-time.After(5 * time.Second):
			t.Error("IsDestroyed() waits for the queued wipe")
		}
	})
	if err != nil {
		t.Errorf("WithBytes: %v", err)
	}
	if err := <-wiped; err != nil {
		t.Errorf("wipe: %v", err)
	}
	if !a.IsDestroyed() {
		t.Error("IsDestroyed() = false after the wipe")
	}
	if err := a.Destroy(); err != nil {
		t.Errorf("Destroy: %v", err)
	}
}
