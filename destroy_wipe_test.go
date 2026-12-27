package secmem

import (
	"bytes"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// destroyWipeSecret has no zero byte, so any part of it left behind is seen.
var destroyWipeSecret = bytes.Repeat([]byte("destroy must wipe this. "), 8)

// watchRelease records what the region holding inner contains at the moment
// it is released, after the wipe and before the frames are dropped (see
// releaseTestHook). The returned function gives the copy, or nil if the
// region has not been released yet.
func watchRelease(t *testing.T, inner []byte) (atRelease func() []byte) {
	t.Helper()
	// The address, not the slice, so that the hook keeps nothing reachable.
	addr := uintptr(unsafe.Pointer(&inner[0]))
	var mu sync.Mutex
	var seen []byte
	hook := func(r secRegion) {
		if uintptr(unsafe.Pointer(&r.inner[0])) != addr {
			return // another test's buffer, released by the garbage collector
		}
		mu.Lock()
		defer mu.Unlock()
		if seen == nil {
			seen = bytes.Clone(r.inner)
		}
	}
	releaseTestHook.Store(&hook)
	t.Cleanup(func() { releaseTestHook.Store(nil) })
	return func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

// requireWipedAtRelease fails unless got, the whole mapped area at release, is
// zero: the secret, and the canary bytes behind it.
func requireWipedAtRelease(t *testing.T, got []byte) {
	t.Helper()
	if got == nil {
		t.Fatal("the region was never released through wipeAndFree, so this test observed nothing")
	}
	if bytes.Contains(got, destroyWipeSecret[:8]) {
		t.Error("the region was released with the secret still in it")
	}
	if i := firstNonZero(got); i >= 0 {
		t.Errorf("byte %d of the %d-byte region is %#x at release, want every byte zero", i, len(got), got[i])
	}
}

// destroyWipeStates are the states a buffer can be destroyed in. Each one
// takes a different way to the wipe: the page protection to lift differs, and
// a sealed buffer is decrypted first.
var destroyWipeStates = []struct {
	name    string
	opts    []Option
	prepare func(*SecureBuffer) error
}{
	{"plain", nil, nil},
	{"read-only", nil, (*SecureBuffer).ReadOnly},
	{"sealed", nil, (*SecureBuffer).Seal},
	{"sealed unauthenticated", []Option{WithUnauthenticatedSeal()}, (*SecureBuffer).Seal},
	{"closed at rest", []Option{WithClosedAtRest()}, nil},
	{"closed at rest and sealed", []Option{WithClosedAtRest()}, (*SecureBuffer).Seal},
}

// destroyWipeTiers are the kinds of memory a buffer can get. Without
// memfd_secret, and off Linux, both are the same one.
var destroyWipeTiers = []struct {
	name string
	opts []Option
}{
	{"default memory", nil},
	{"without memfd_secret", []Option{WithoutMemfdSecret()}},
}

// newDestroyWipeBuffer makes a buffer holding destroyWipeSecret, checks that
// the secret really is in the mapping, and puts the buffer in the state.
func newDestroyWipeBuffer(t *testing.T, prepare func(*SecureBuffer) error, opts ...Option) *SecureBuffer {
	t.Helper()
	// A permission, not a demand: it only makes the test run on the platforms
	// that have nothing but the heap.
	buf, err := NewBuffer(bytes.Clone(destroyWipeSecret), append(opts, WithInsecureFallback())...)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	if err := buf.WithBytes(func(b []byte) {
		if !bytes.Equal(b, destroyWipeSecret) {
			t.Error("the buffer does not hold the secret, so a wiped region would prove nothing")
		}
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WithBytes: %v", err)
	}
	if prepare != nil {
		if err := prepare(buf); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("preparing the buffer: %v", err)
		}
	}
	return buf
}

// TestDestroy_WipesTheRegion reads the buffer's memory back at the last moment
// it can be read, for every state a buffer can be destroyed in. The arena and
// emergency-wipe tests do not cover this wipe: it is a different call, and
// with it removed they all still passed.
func TestDestroy_WipesTheRegion(t *testing.T) {
	for _, tier := range destroyWipeTiers {
		for _, state := range destroyWipeStates {
			t.Run(tier.name+"/"+state.name, func(t *testing.T) {
				buf := newDestroyWipeBuffer(t, state.prepare, append(append([]Option{}, tier.opts...), state.opts...)...)
				t.Logf("memfd_secret: %v", buf.Capabilities().MemfdSecret)
				atRelease := watchRelease(t, buf.region.inner)
				if err := buf.Destroy(); err != nil {
					skipIfLockRefused(t, err)
					t.Fatalf("Destroy: %v", err)
				}
				requireWipedAtRelease(t, atRelease())
			})
		}
	}
}

// TestGCCleanup_WipesTheRegion is the same check for a buffer whose Destroy
// was forgotten. A sealed one is released as ciphertext, so what a missing
// wipe leaves there is not the secret, but it is still not zero.
func TestGCCleanup_WipesTheRegion(t *testing.T) {
	for _, tier := range destroyWipeTiers {
		for _, state := range destroyWipeStates {
			t.Run(tier.name+"/"+state.name, func(t *testing.T) {
				buf := newDestroyWipeBuffer(t, state.prepare, append(append([]Option{}, tier.opts...), state.opts...)...)
				atRelease := watchRelease(t, buf.region.inner)
				buf = nil //nolint:wastedassign,ineffassign // dropping the last reference is the point
				_ = buf
				deadline := time.Now().Add(10 * time.Second)
				for atRelease() == nil && time.Now().Before(deadline) {
					runtime.GC()
					time.Sleep(time.Millisecond)
				}
				requireWipedAtRelease(t, atRelease())
			})
		}
	}
}

// TestArenaDestroy_WipesTheSlab covers the arena, whose Destroy ends in the
// same wipe: slots still held when the arena goes are wiped by it alone.
func TestArenaDestroy_WipesTheSlab(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		for _, tier := range destroyWipeTiers {
			name := tier.name + "/read-write"
			if readOnly {
				name = tier.name + "/read-only"
			}
			t.Run(name, func(t *testing.T) {
				arena, err := NewArena(len(destroyWipeSecret), 4, append([]Option{WithInsecureFallback()}, tier.opts...)...)
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatalf("NewArena: %v", err)
				}
				defer func() { _ = arena.Destroy() }()
				slot, err := arena.Acquire()
				if err != nil {
					t.Fatalf("Acquire: %v", err)
				}
				if err := slot.WithBytes(func(b []byte) { copy(b, destroyWipeSecret) }); err != nil {
					t.Fatalf("WithBytes: %v", err)
				}
				if readOnly {
					if err := arena.ReadOnly(); err != nil {
						t.Fatalf("ReadOnly: %v", err)
					}
				}
				atRelease := watchRelease(t, arena.region.inner)
				if err := arena.Destroy(); err != nil {
					t.Fatalf("Destroy: %v", err)
				}
				requireWipedAtRelease(t, atRelease())
			})
		}
	}
}
