//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && (amd64 || arm64 || 386)

// scrub_hold.go keeps the collector from moving a goroutine's stack while a
// legacy Scrub window is open on it.
//
// While it scans a goroutine, the collector moves one that uses less than a
// quarter of its stack to a stack half the size (runtime.shrinkstack), and
// frees the old one as it is. In a window that is a leak: fn's secrets stay in
// the freed stack and the exit wipe cleans the new one. The entry reserve makes
// the stack larger than its use, which is what invites the move. So the window
// holds enough empty frames above fn that more than a quarter is in use.

package secmem

import "math/bits"

// holdFrame is the size of one held frame. A quarter of the smallest stack the
// reserve leaves is 16 KiB, and stackHeld asks for 1 KiB more.
const holdFrame = 17 << 10

// reserveStack grows the stack, if it must, to have room for the 32 KiB exit
// wipe and the calls between here and it.
//
//go:noescape
func reserveStack()

// reserveStackWide makes 48 KiB of room: a window opened inside this one, up to
// about 14 KiB down, then does not grow the stack with this one's secrets on it.
//
//go:noescape
func reserveStackWide()

// stackBounds returns the bounds of the goroutine's stack and the stack
// pointer. One assembly function reads all three, so they describe one stack.
//
//go:noescape
func stackBounds() (lo, hi, sp uintptr)

// scrubHeld runs fn, or fnErr if fn is nil, once more than a quarter of the
// stack is in use, adding held frames until it is. Then it clears the registers
// and wipes the band fn used, from the frame directly above it.
//
// A window nested in another finds the stack held already, so only one that is
// not nested gets here without that and may take the wide reserve: growing the
// stack in a nested window is what the reserve is there to avoid.
//
//go:noinline
func scrubHeld(fn func(), fnErr func() error) (p any, panicked bool, err error) {
	reserveStack()
	if !stackHeld() {
		return scrubHeldDeeper(fn, fnErr)
	}
	return scrubHere(fn, fnErr)
}

// scrubHeldDeeper is scrubHeld below one more held frame. The array holds
// nothing; its place on the stack is the point.
//
//go:noinline
func scrubHeldDeeper(fn func(), fnErr func() error) (p any, panicked bool, err error) {
	var hold [holdFrame]byte
	holdKeep(&hold)
	reserveStackWide()
	p, panicked, err = scrubHeld(fn, fnErr)
	holdKeep(&hold)
	return p, panicked, err
}

// holdKeep does nothing, out of the compiler's sight, so the array stays.
//
//go:noinline
func holdKeep(*[holdFrame]byte) {}

// stackHeld reports whether the collector will leave the stack its caller runs
// on where it is: more than a quarter of it is in use, plus 1 KiB because this
// call is itself a little deeper than its caller. Bounds that cannot be a
// goroutine's stack, which the tests show the supported toolchains do not
// give, count as held: without them there is no telling how much to hold.
//
//go:noinline
func stackHeld() bool {
	size, used, ok := stackUse(stackBounds())
	return !ok || used >= size/4+1<<10
}

// stackUse turns bounds into the stack's size and how much is in use. ok is
// false if they are not a goroutine stack's: the stack pointer is inside it and
// its size is a power of two.
func stackUse(lo, hi, sp uintptr) (size, used uintptr, ok bool) {
	if lo == 0 || sp <= lo || sp >= hi || bits.OnesCount64(uint64(hi-lo)) != 1 {
		return 0, 0, false
	}
	return hi - lo, hi - sp, true
}
