package secmem

import (
	"runtime"
	"testing"
	"weak"
)

// TestBorrow_KeepsItsBufferAlive borrows from a buffer and an arena that
// nothing else refers to and collects inside the callback. If the state were
// collectable there, its cleanup would run, wait for the borrow's lock, and
// hold one of the runtime's few cleanup goroutines for as long as the callback
// runs: other forgotten buffers would stay unwiped, and cleanups of unrelated
// packages would wait too.
func TestBorrow_KeepsItsBufferAlive(t *testing.T) {
	newBuf := func(t *testing.T, ref *weak.Pointer[bufferState], opts ...Option) *SecureBuffer {
		t.Helper()
		buf, err := NewEmptyBuffer(32, append(opts, WithInsecureFallback())...)
		if err != nil {
			t.Skipf("NewEmptyBuffer: %v", err)
		}
		*ref = weak.Make(buf.bufferState)
		return buf
	}
	newSlot := func(t *testing.T, ref *weak.Pointer[arenaState]) *ArenaSlot {
		t.Helper()
		arena, err := NewArena(32, 2, WithInsecureFallback())
		if err != nil {
			t.Skipf("NewArena: %v", err)
		}
		slot, err := arena.Acquire()
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		*ref = weak.Make(slot.arena)
		return slot
	}
	// collect reports whether the state survives a collection.
	collect := func(alive func() bool) bool {
		runtime.GC()
		runtime.GC()
		return alive()
	}

	for _, c := range []struct {
		name   string
		borrow func(t *testing.T, survived *bool) error
	}{
		{"WithBytes", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[bufferState]
			return newBuf(t, &ref).WithBytes(func([]byte) {
				*survived = collect(func() bool { return ref.Value() != nil })
			})
		}},
		{"WithBytesErr", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[bufferState]
			return newBuf(t, &ref).WithBytesErr(func([]byte) error {
				*survived = collect(func() bool { return ref.Value() != nil })
				return nil
			})
		}},
		{"closed at rest, WithBytes", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[bufferState]
			return newBuf(t, &ref, WithClosedAtRest()).WithBytes(func([]byte) {
				*survived = collect(func() bool { return ref.Value() != nil })
			})
		}},
		{"closed at rest, WithBytesErr", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[bufferState]
			return newBuf(t, &ref, WithClosedAtRest()).WithBytesErr(func([]byte) error {
				*survived = collect(func() bool { return ref.Value() != nil })
				return nil
			})
		}},
		{"ArenaSlot.WithBytes", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[arenaState]
			return newSlot(t, &ref).WithBytes(func([]byte) {
				*survived = collect(func() bool { return ref.Value() != nil })
			})
		}},
		{"ArenaSlot.WithBytesErr", func(t *testing.T, survived *bool) error {
			var ref weak.Pointer[arenaState]
			return newSlot(t, &ref).WithBytesErr(func([]byte) error {
				*survived = collect(func() bool { return ref.Value() != nil })
				return nil
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var survived bool
			if err := c.borrow(t, &survived); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("borrow: %v", err)
			}
			if !survived {
				t.Error("the state was collectable during the borrow: its cleanup waits for the callback")
			}
		})
	}
}
