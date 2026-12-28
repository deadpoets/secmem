package secmem

import (
	"errors"
	"testing"
	"time"
)

// TestSeal_LiveBufferDuringAWipe: a buffer made after WipeAllSecrets started is
// not part of that wipe, so its Seal must not say that it was wiped. It did when
// the wipe took the prekey while Seal waited for it: ErrWiped, and the secret
// still there, readable and not sealed.
//
// The shared lock held here stands in for another goroutine's Seal.
func TestSeal_LiveBufferDuringAWipe(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	first, _ := newSealedBuffer(t, 16) // makes the prekey
	defer func() { _ = first.Destroy() }()

	sealKeys.mu.Lock()
	l := sealKeys.lock
	sealKeys.mu.Unlock()
	l.rLock()
	held := true
	defer func() {
		if held {
			l.rUnlock()
		}
	}()

	wiped := make(chan error, 1)
	go func() { wiped <- WipeAllSecrets() }()
	waitForWritersWaiting(t, l, 1)

	secret := []byte("made after the wipe began")
	buf, err := NewBuffer(append([]byte(nil), secret...))
	if err != nil {
		t.Skipf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	sealed := make(chan error, 1)
	go func() { sealed <- buf.Seal() }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		waiting := l.readersWaiting
		l.mu.Unlock()
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Seal never waited for the prekey")
		}
	}
	l.rUnlock()
	held = false

	if err := <-wiped; err != nil {
		t.Errorf("WipeAllSecrets: %v", err)
	}
	if err := <-sealed; err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Seal of a buffer the wipe did not reach: %v", err)
	}
	if !buf.IsSealed() || buf.IsDestroyed() {
		t.Errorf("IsSealed() = %v, IsDestroyed() = %v; want true, false", buf.IsSealed(), buf.IsDestroyed())
	}
	if err := buf.Unseal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Unseal: %v", err)
	}
	mustEqualContents(t, buf, secret)
}

// TestUnseal_WipedPrekeyMakesNoNewOne: a new prekey cannot open a buffer that was
// sealed under a wiped one, and making it can fail over the lock budget. Unseal
// must report the wipe and not try.
func TestUnseal_WipedPrekeyMakesNoNewOne(t *testing.T) {
	buf, _ := newSealedBuffer(t, 16)
	defer func() { _ = buf.Destroy() }()
	wipePrekey(t)
	sealKeys.mu.Lock()
	before := sealKeys.gen
	sealKeys.mu.Unlock()
	if err := buf.Unseal(); !errors.Is(err, ErrWiped) {
		t.Errorf("Unseal = %v, want ErrWiped", err)
	}
	sealKeys.mu.Lock()
	after := sealKeys.gen
	sealKeys.mu.Unlock()
	if after != before {
		t.Error("Unseal made a prekey that it cannot use")
	}
}
