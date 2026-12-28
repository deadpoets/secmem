//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && (amd64 || arm64 || 386)

package secmem

import (
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"runtime/metrics"
	"testing"
)

// holdTestFrame is well inside the compiler's 128 KiB limit for a local.
const holdTestFrame = 64 << 10

//go:noinline
func holdTestKeep(*[holdTestFrame]byte) {}

// descend calls fn with at least depth bytes of stack in use.
//
//go:noinline
func descend(depth int, fn func()) {
	var b [holdTestFrame]byte
	holdTestKeep(&b)
	if depth > len(b) {
		descend(depth-len(b), fn)
	} else {
		fn()
	}
	holdTestKeep(&b)
}

func stackSize(t *testing.T) uintptr {
	size, _, ok := stackUse(stackBounds())
	if !ok {
		t.Error("the stack bounds read are not a goroutine stack's")
	}
	return size
}

// shrinks forces collections and reports whether they moved the stack, which
// they only do to halve it. Called directly by a window's fn it is the worst
// moment: fn's callees have returned and the least of the stack is in use.
func shrinks(t *testing.T) bool {
	before := stackSize(t)
	for range 4 {
		runtime.GC()
	}
	return stackSize(t) != before
}

// onNewGoroutine runs fn on a goroutine of its own and waits for it.
func onNewGoroutine(fn func()) {
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	<-done
}

// growStartingStacks makes the runtime start goroutines on at least size bytes
// of stack until the test ends. It starts them at the average size the last
// collection scanned, so one goroutine parked on a deep stack is enough.
func growStartingStacks(t *testing.T, size int) {
	t.Helper()
	parked, release, gone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	depth := size * (runtime.NumGoroutine() + 32)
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
	s := []metrics.Sample{{Name: "/gc/stack/starting-size:bytes"}}
	metrics.Read(s)
	if got := s[0].Value.Uint64(); got < uint64(size) {
		t.Fatalf("goroutines start on %d bytes of stack, want at least %d: this test is not measuring", got, size)
	}
}

// TestScrub_StackStaysPut: no collection during a window moves the stack it is
// on, whatever that stack's size and however little of it the caller uses. The
// control does the same with the window's old shape, one band reserved and
// nothing held, and must be moved, or the test proves nothing.
func TestScrub_StackStaysPut(t *testing.T) {
	check := func(t *testing.T) {
		var control bool
		onNewGoroutine(func() { wipeScratchFrameFull(); control = shrinks(t) })
		if !control {
			t.Fatal("a stack with nothing held on it did not shrink under a forced collection: this test is not measuring")
		}
		for name, scrub := range map[string]func(fn func()){
			"Scrub":    Scrub,
			"ScrubErr": func(fn func()) { _ = ScrubErr(func() error { fn(); return nil }) },
			"nested":   func(fn func()) { Scrub(func() { Scrub(fn) }) },
			// The stack has room for more than the window needs, as after a
			// deep call that has returned.
			"after a deep call": func(fn func()) { descend(1<<20, func() {}); Scrub(fn) },
			"from a deep call":  func(fn func()) { descend(300<<10, func() { Scrub(fn) }) },
		} {
			for range 4 {
				var moved bool
				onNewGoroutine(func() { scrub(func() { moved = shrinks(t) }) })
				if moved {
					t.Errorf("%s: a collection moved the stack during the window", name)
				}
			}
		}
	}
	t.Run("default", check)
	sizes := []int{512 << 10, 4 << 20}
	if bits.UintSize == 32 {
		sizes[1] = 1 << 20 // the goroutine that raises the average would pass the 250 MB stack limit
	}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("start=%dKiB", size>>10), func(t *testing.T) {
			growStartingStacks(t, size)
			check(t)
		})
	}
}

// useBand uses about n bytes of stack below its caller and returns.
//
//go:noinline
func useBand(n int) {
	var b [1 << 10]byte
	for i := range b {
		b[i] = scrubHoldFill
	}
	if n > len(b) {
		useBand(n - len(b))
	}
	runtime.KeepAlive(&b)
}

const scrubHoldFill = 0x11

// TestScrub_StackDoesNotGrow: fn's use of the 32 KiB band does not grow the
// stack, which would leave the old one, with fn's secrets, behind. Tried from
// callers at many depths, because whether a stack grows depends on where on it
// the window starts. For a window that had to hold frames, neither does another
// nested 12 KiB below it; from a caller deep enough that none were needed, one
// can (docs/threat-model.md).
func TestScrub_StackDoesNotGrow(t *testing.T) {
	for depth := 0; depth <= 128<<10; depth += 1 << 10 {
		var before, after, nested uintptr
		var held bool
		onNewGoroutine(func() {
			usingStack(depth, func() {
				// Clearly short of a quarter; Scrub's own frames are not in used yet.
				reserveStack()
				size, used, _ := stackUse(stackBounds())
				held = used+2<<10 < size/4
				Scrub(func() {
					before = stackSize(t)
					useBand(24 << 10)
					after = stackSize(t)
					usingStack(12<<10, func() { Scrub(func() { nested = stackSize(t) }) })
				})
			})
		})
		if after != before || held && nested != before {
			t.Errorf("caller %d KiB deep: the stack was %d bytes at the start of the window, %d after fn used the band and %d in a nested window", depth>>10, before, after, nested)
		}
	}
}

// usingStack is descend in steps of 1 KiB.
//
//go:noinline
func usingStack(depth int, fn func()) {
	var b [1 << 10]byte
	b[0] = byte(depth)
	if depth > len(b) {
		usingStack(depth-len(b), fn)
	} else {
		fn()
	}
	runtime.KeepAlive(&b)
}

// TestScrub_HeldResult: errors and panics come through the held frames.
func TestScrub_HeldResult(t *testing.T) {
	growStartingStacks(t, 512<<10)
	want := errors.New("result")
	onNewGoroutine(func() {
		if err := ScrubErr(func() error { return want }); !errors.Is(err, want) {
			t.Errorf("ScrubErr returned %v", err)
		}
		defer func() {
			if p := recover(); p != any(want) {
				t.Errorf("recovered %v", p)
			}
		}()
		Scrub(func() { panic(want) })
		t.Error("the panic was swallowed")
	})
}

func TestStackBounds(t *testing.T) {
	stackSize(t) // the real ones are accepted
	for _, c := range [][3]uintptr{
		{0, 0, 0}, {0, 1 << 20, 4096}, {1 << 20, 1<<20 + 8192, 1<<20 - 8},
		{1 << 20, 1<<20 + 8192, 1<<20 + 8192}, {1 << 20, 1<<20 + 8200, 1<<20 + 4096},
	} {
		if _, _, ok := stackUse(c[0], c[1], c[2]); ok {
			t.Errorf("bounds %#x accepted", c)
		}
	}
	if size, used, ok := stackUse(1<<20, 1<<20+8192, 1<<20+4096); !ok || size != 8192 || used != 4096 {
		t.Errorf("a valid stack: size %d, used %d, ok %v", size, used, ok)
	}
}
