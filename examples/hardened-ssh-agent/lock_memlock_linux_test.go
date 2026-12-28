package main

import (
	"syscall"
	"testing"

	"github.com/deadpoets/secmem"
)

// rlimitMemlock is RLIMIT_MEMLOCK, which package syscall does not name. It is 8
// on every Linux port but mips, where the control below skips the test.
const rlimitMemlock = 8

// TestUnlock_WithNoLockedMemoryLeft: an agent that could be locked can be
// unlocked, also when not one more page can be locked. While it is locked
// nothing can be removed to make room, so it would stay locked for good.
func TestUnlock_WithNoLockedMemoryLeft(t *testing.T) {
	needBuffers(t, 2)
	k := NewKeyring(false)
	defer k.DestroyAll()
	pass := []byte("correct horse battery staple")
	if err := k.Lock(pass); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	var old syscall.Rlimit
	if err := syscall.Getrlimit(rlimitMemlock, &old); err != nil {
		t.Skipf("Getrlimit: %v", err)
	}
	none := old
	none.Cur = 0
	if err := syscall.Setrlimit(rlimitMemlock, &none); err != nil {
		t.Skipf("Setrlimit: %v", err)
	}
	defer func() { _ = syscall.Setrlimit(rlimitMemlock, &old) }()
	if b, err := secmem.NewEmptyBuffer(lockCheckLen); err == nil {
		_ = b.Destroy()
		t.Skip("memory can still be locked with the limit at 0 (CAP_IPC_LOCK?)")
	}

	if err := k.Unlock([]byte("wrong")); err != errBadPass { //nolint:errorlint // the sentinel itself, not a wrapped allocation failure
		t.Errorf("Unlock with a wrong passphrase = %v, want errBadPass", err)
	}
	if err := k.Unlock(pass); err != nil {
		t.Errorf("Unlock with the right passphrase: %v", err)
	}
	if k.Locked() {
		t.Error("the agent is still locked")
	}
}
