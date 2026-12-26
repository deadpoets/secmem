//go:build !race

// In-process measurements of the stack the wide-band operations use: how deep
// one reaches below its caller, and what it leaves there. They read the dead
// stack below the test's own frame, which is sound only while the goroutine's
// stack does not move; a collection can shrink it, so the collector is held
// off for each probe and a probe whose stack moved is retried. Excluded under
// -race, whose instrumentation changes every frame.

package secmemcrypto

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"testing"
	"unsafe"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/gstack"
)

const (
	// paintSize is how much stack below the probe is painted before an
	// operation and read back after it. It must exceed wideStackBand, to see
	// past it, and stay within the compiler's 128 KiB limit for a stack
	// variable.
	paintSize = 124 << 10
	paintByte = 0xA5
	// probeSkip is the top of the painted range left unread: the
	// operation's call into it and the snapshot copy run there.
	probeSkip = 4 << 10
	// snapLo is how far above the deep end of the paint the snapshot
	// starts, clear of the paint frame's own header.
	snapLo = 512
)

var paintSink byte

//go:noinline
func paintStack() {
	var b [paintSize]byte
	for i := range b {
		b[i] = paintByte
	}
	paintKeep(&b)
}

//go:noinline
func paintKeep(b *[paintSize]byte) { paintSink = b[0] }

// stackProbe paints the stack below its own frame, runs op, and returns
// a snapshot of the painted range below the first probeSkip bytes,
// ordered from deep to shallow, and how deep op wrote: the distance from
// the probe's frame to the deepest byte that no longer holds the paint.
func stackProbe(t *testing.T, op func()) (snap stackSnap, depth int) {
	t.Helper()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for range 8 {
		snap, depth, moved := stackProbeOnce(op)
		if !moved {
			return snap, depth
		}
	}
	t.Skip("the goroutine's stack moved under every probe")
	return stackSnap{}, 0
}

// Not checked by checkptr, which -asan turns on: it would put the anchor on
// the heap, and the probe would read that instead of the stack.
//
//go:nocheckptr
//go:noinline
func stackProbeOnce(op func()) (snap stackSnap, depth int, moved bool) {
	snap.b = make([]byte, paintSize-probeSkip)
	var anchor byte
	//nolint:gosec // G103: the probe's own frame address, compared and used as the stack origin.
	top := uintptr(unsafe.Pointer(&anchor))
	paintStack()
	op()
	//nolint:gosec // G103: as above.
	if uintptr(unsafe.Pointer(&anchor)) != top {
		return stackSnap{}, 0, true // checked before the read: a moved stack may not extend this far down
	}
	// Dead stack below this frame, inside the range the paint just grew the
	// stack over. unsafe.Add from the anchor's own pointer, not a uintptr
	// turned back into one, which vet's unsafeptr check rightly rejects.
	//nolint:gosec // G103: audited, as above.
	low := unsafe.Add(unsafe.Pointer(&anchor), -(paintSize - snapLo))
	copy(snap.b, unsafe.Slice((*byte)(low), len(snap.b)))
	lo := uintptr(low)
	snap.base, snap.top = lo, top
	for i, c := range snap.b {
		if c != paintByte {
			return snap, int(top - (lo + uintptr(i))), false
		}
	}
	return snap, 0, false
}

// stackSnap is a probe's copy of the dead stack: b[i] was at address
// base+i, and top is the probe frame's address.
type stackSnap struct {
	b         []byte
	base, top uintptr
}

func (s stackSnap) depth(i int) int { return int(s.top - (s.base + uintptr(i))) }

// linkage reports whether byte i lies in an aligned word that is a frame
// link — a code address or an address in this goroutine's stack — rather
// than data. A frame's saved return address and frame pointer are written
// by its own call, so they are what a function leaves below a wipe it runs
// itself: on arm64 the core's 32 KiB Scrub band leaves its own LR and FP
// just below the band (measured: a return address and a stack pointer at
// 33.4 KiB, nothing else). They locate code and stack; they hold no key.
func (s stackSnap) linkage(i int) bool {
	w := (s.base + uintptr(i)) &^ 7
	if w < s.base || w+8 > s.base+uintptr(len(s.b)) {
		return false
	}
	off := int(w - s.base)
	v := uintptr(binary.LittleEndian.Uint64(s.b[off : off+8]))
	if v > s.top-1<<20 && v < s.top+1<<20 {
		return true
	}
	return runtime.FuncForPC(v) != nil
}

// residue reports whether byte i, between probeSkip and wideStackBand
// below the probe, holds something an operation wrote and nothing wiped:
// not the paint, not zero, not a frame link. Below the band is not counted
// — the work never reaches it, and an asynchronous
// preemption landing inside the band's own wipe pushes its register save
// there, which is not this package's residue.
func (s stackSnap) residue(i int) bool {
	if d := s.depth(i); d < probeSkip || d >= wideStackBand {
		return false
	}
	c := s.b[i]
	return c != 0 && c != paintByte && !s.linkage(i)
}

// deepResidue counts the residue bytes of a snapshot.
func deepResidue(s stackSnap) int {
	n := 0
	for i := range s.b {
		if s.residue(i) {
			n++
		}
	}
	return n
}

// residueWhere describes, for a failure message, the runs of residue
// bytes: each run's depth and its bytes, first 16 runs.
func residueWhere(s stackSnap) string {
	var b strings.Builder
	runs := 0
	for i := 0; i < len(s.b) && runs < 16; i++ {
		if !s.residue(i) {
			continue
		}
		j := i
		for j < len(s.b) && s.residue(j) {
			j++
		}
		fmt.Fprintf(&b, "%d: %x; ", s.depth(i), s.b[i:j])
		runs++
		i = j
	}
	return b.String()
}

// stackMoves grows the stack to the wide band, as the entry wipe does,
// then forces collections from a shallow frame — the state between the
// operation's return and the exit wipe, when the secrets are dead
// stack and the least of it is in use — and reports whether the stack moved.
// A collection moves a stack only to halve it, so its size tells. (A local's
// address does not under -asan, where checkptr puts such a local on the heap.)
func stackMoves() bool {
	wipeWideBand()
	before, _, _ := gstack.Read()
	for range 4 {
		runtime.GC()
	}
	after, _, _ := gstack.Read()
	return after != before
}

// growStartingStacks makes the runtime start new goroutines on stacks of at
// least size bytes until the test ends. The runtime starts them at the average
// size of the stacks the last collection scanned, so one goroutine parked on a
// deep enough stack, which any program may have, is all it takes.
func growStartingStacks(t *testing.T, size uint64) {
	t.Helper()
	parked, release, gone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	depth := int(size) * (runtime.NumGoroutine() + 32)
	go func() {
		defer close(gone)
		descend(depth, func() { close(parked); <-release })
	}()
	<-parked
	t.Cleanup(func() {
		close(release)
		<-gone
		runtime.GC()
		runtime.GC()
	})
	runtime.GC()
	runtime.GC()
	if got := startingStackSize(); got < size {
		t.Fatalf("new goroutines start on %d bytes of stack, want at least %d: this test is not measuring", got, size)
	}
}

func startingStackSize() uint64 {
	s := []metrics.Sample{{Name: "/gc/stack/starting-size:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

// descend calls fn with at least depth bytes of stack in use.
//
//go:noinline
func descend(depth int, fn func()) {
	var b [paintSize]byte
	paintKeep(&b)
	if depth > len(b) {
		descend(depth-len(b), fn)
	} else {
		fn()
	}
	paintKeep(&b)
}

// heldStartSizes runs fn with the runtime's ordinary starting stack size, and
// with sizes at which the held frame alone is less than a quarter of it.
func heldStartSizes(t *testing.T, fn func(t *testing.T)) {
	if secmem.RuntimeSecretActive() {
		t.Skip("the runtime erases the stacks it moves a secret window off")
	}
	if !gstack.Supported {
		t.Skip("the stack's size cannot be read on this architecture")
	}
	t.Run("default", fn)
	sizes := []uint64{512 << 10, 4 << 20}
	if bits.UintSize == 32 {
		sizes = sizes[:1] // the larger needs a parked stack over the 250 MB limit
	}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("start=%dKiB", size>>10), func(t *testing.T) {
			growStartingStacks(t, size)
			fn(t)
		})
	}
}

// TestHeldStack_StaysPut: the collector does not shrink the stack runHeld
// provides, which would free the operation's secrets unwiped, whatever size
// of stack the runtime started the goroutine on. The control is the same work
// on a goroutine without the held frames, which must be moved: if it is not,
// the collections shrink nothing and the test proves nothing.
func TestHeldStack_StaysPut(t *testing.T) {
	heldStartSizes(t, func(t *testing.T) {
		control := make(chan bool)
		go func() { control <- stackMoves() }()
		if !<-control {
			t.Fatal("a stack with nothing held on it did not shrink under a forced collection: this test is not measuring")
		}
		for range 8 {
			var moved bool
			if err := runHeld(func() error { moved = stackMoves(); return nil }); err != nil {
				t.Fatal(err)
			}
			if moved {
				t.Fatal("the collector moved the held stack: less than a quarter of it was in use")
			}
		}
	})
}

// TestEncapsulate_StackStaysPut: the same for encapsulation, whose message m
// gives the shared key away.
func TestEncapsulate_StackStaysPut(t *testing.T) {
	heldStartSizes(t, func(t *testing.T) {
		for range 8 {
			var moved bool
			result := make(chan error)
			go func() { // on a small stack, which the window has to grow
				_, shared, err := encapsulateInto(bufferOptions{}, func() ([]byte, []byte, error) {
					moved = stackMoves()
					return make([]byte, 32), make([]byte, 1), nil
				})
				if err == nil {
					err = shared.Destroy()
				}
				result <- err
			}()
			if err := <-result; err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			if moved {
				t.Fatal("the collector moved the stack encapsulation runs on")
			}
		}
	})
}

// TestRunHeld_PanicOnFault: the caller's debug.SetPanicOnFault setting, which
// is per goroutine, reaches the goroutine the work runs on, so a fault in the
// caller's memory (an unmapped message file) stays the recoverable panic the
// caller asked for.
func TestRunHeld_PanicOnFault(t *testing.T) {
	for _, want := range []bool{false, true} {
		old := debug.SetPanicOnFault(want)
		got := !want
		err := runHeld(func() error {
			got = debug.SetPanicOnFault(want)
			return nil
		})
		after := debug.SetPanicOnFault(old)
		if err != nil {
			t.Fatal(err)
		}
		if got != want || after != want {
			t.Errorf("the caller's setting was %v; the work ran with %v and the caller was left with %v", want, got, after)
		}
	}
}
