//go:build unix

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/deadpoets/secmem"
)

// afterSuspend returns now as a clock reads it once the machine has slept
// for asleep: the wall clock that much later, the monotonic reading where it
// was, because the monotonic clock Go reads does not run during a suspend.
// No time API builds such a value (every one that moves the wall clock moves
// or drops the monotonic reading with it), so this adds whole seconds to the
// seconds field of Time's first word, bits 30 to 62 while a monotonic
// reading is present. checkAfterSuspend pins that this is what it did.
func afterSuspend(now time.Time, asleep time.Duration) time.Time {
	//nolint:gosec // G103, G115: test-only edit of a time.Time, checked by checkAfterSuspend; asleep is a positive constant.
	*(*uint64)(unsafe.Pointer(&now)) += uint64(asleep/time.Second) << 30
	return now
}

// checkAfterSuspend fails the test if time.Time's layout has changed under
// afterSuspend: the result must be asleep later on the wall clock and no
// later at all on the monotonic one.
func checkAfterSuspend(t *testing.T, asleep time.Duration) {
	t.Helper()
	now := time.Now()
	woke := afterSuspend(now, asleep)
	if wall := woke.Round(0).Sub(now.Round(0)); wall != asleep {
		t.Fatalf("afterSuspend moved the wall clock by %v, want %v: time.Time's layout has changed", wall, asleep)
	}
	if mono := woke.Sub(now); mono != 0 {
		t.Fatalf("afterSuspend moved the monotonic reading by %v, want 0: time.Time's layout has changed", mono)
	}
}

// TestConstraint_Lifetime_IsWallClockAcrossSuspend proves an ssh-add -t
// deadline is a wall-clock one. A laptop that sleeps through the deadline
// wakes with its monotonic clock still short of it; the key must be
// destroyed at the first request after resume all the same, not serve for
// the awake time that was left.
func TestConstraint_Lifetime_IsWallClockAcrossSuspend(t *testing.T) {
	const asleep = 8 * time.Hour
	checkAfterSuspend(t, asleep)

	// Registered before startAgent so it runs after the server has stopped
	// (see startServer): no connection goroutine reads timeNow past this.
	var suspended atomic.Bool
	t.Cleanup(func() { timeNow = time.Now })
	timeNow = func() time.Time {
		if suspended.Load() {
			return afterSuspend(time.Now(), asleep)
		}
		return time.Now()
	}

	client, keyring := startAgent(t)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(priv.Public().(ed25519.PublicKey))
	if err := client.Add(agent.AddedKey{PrivateKey: priv, Comment: "one hour", LifetimeSecs: 3600}); err != nil {
		t.Fatalf("constrained Add: %v", err)
	}
	keyring.mu.Lock()
	if len(keyring.keys) != 1 {
		keyring.mu.Unlock()
		t.Fatalf("expected 1 key, got %d", len(keyring.keys))
	}
	signer := keyring.keys[0].signer
	keyring.mu.Unlock()

	// Control: awake and inside the hour, the key signs.
	if _, err := client.Sign(pub, []byte("before the lid closes")); err != nil {
		t.Fatalf("sign before the deadline: %v", err)
	}

	// Eight hours asleep: seven past the deadline on the wall clock, and
	// nearly the whole hour still to run on the monotonic one.
	suspended.Store(true)
	if _, err := client.Sign(pub, []byte("after resume")); err == nil {
		t.Error("signed with a key whose deadline passed 7h ago on the wall clock")
	}
	if err := signerErr(signer); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("at the first request after resume the expired key answers %v, want ErrDestroyed", err)
	}
}

// TestConstraint_Lifetime_EndsAfterTheClockStepsBack: the timer runs on the
// monotonic clock and the deadline is on the wall clock, so after a step back
// the timer finds the key not yet due. It has to come back for it: nothing else
// destroys the key of an agent nobody talks to.
func TestConstraint_Lifetime_EndsAfterTheClockStepsBack(t *testing.T) {
	needBuffers(t, 1)
	var steppedBack atomic.Bool
	t.Cleanup(func() { timeNow = time.Now })
	timeNow = func() time.Time {
		if steppedBack.Load() {
			return time.Now().Add(-time.Second)
		}
		return time.Now()
	}
	k := NewKeyring(false)
	t.Cleanup(k.DestroyAll) // before timeNow is restored
	if err := k.Add(ed25519Request(t, "one second", 1)); err != nil {
		t.Fatalf("Add: %v", err)
	}
	k.mu.Lock()
	signer := k.keys[0].signer
	k.mu.Unlock()
	steppedBack.Store(true)

	// The deadline is now two seconds away. No request is made meanwhile.
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if errors.Is(signerErr(signer), secmem.ErrDestroyed) {
			if held := time.Since(start); held < 1500*time.Millisecond {
				t.Errorf("destroyed after %v, before the wall-clock deadline", held)
			}
			return
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the key is still held 8 s after its wall-clock deadline")
		}
	}
}

// TestConstraint_Lifetime_OneTimer: adding the same key over and over with a
// lifetime must not leave anything behind for each add.
func TestConstraint_Lifetime_OneTimer(t *testing.T) {
	needBuffers(t, 2)
	k := NewKeyring(false)
	defer k.DestroyAll()
	req := ed25519Request(t, "again", 1<<31)
	add := func(n int) {
		for range n {
			if err := k.Add(req); err != nil {
				t.Fatalf("Add: %v", err)
			}
		}
	}
	live := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapObjects
	}
	add(100)
	const adds = 2000
	before := live()
	add(adds)
	// The buffers of the replaced keys take a few collections to go.
	var grown int64
	for range 20 {
		if grown = int64(live()) - int64(before); grown < adds/2 { //nolint:gosec // G115: object counts of a small test
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%d adds of one key left %d heap objects", adds, grown)
}
