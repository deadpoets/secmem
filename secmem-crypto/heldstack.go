// heldstack.go runs work whose stack frames hold key material and reach
// deeper than the core's Scrub band, on a stack the collector will not move.

package secmemcrypto

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/gstack"
)

// wideStackBand is how much stack below its caller wipeWideBand zeroes. The
// deepest thing run above it is go1.27.5's ML-DSA sign, which reaches about
// 66 KiB below its caller (signInternal's own frame is 62.6 KiB: every
// polynomial vector it works on is a stack array); ML-DSA key expansion and
// ML-KEM reach less. TestMLDSASign_StackDepthWithinBand and
// TestMLKEM_StackDepthWithinBand measure the depths on every run and
// fail when one no longer fits. The band is a single local array, so it must
// stay within the compiler's 128 KiB limit for stack-allocated variables;
// above that it would move to the heap and wipe nothing.
//
// The wipe before the work also grows the goroutine's stack to the band's
// depth before any secret is on it, so that the deep frames do not trigger a
// stack copy midway. runHeld keeps the collector from shrinking it again.
const wideStackBand = 96 << 10

// wipeWideBand zeroes wideStackBand bytes of stack directly below its
// caller's frame: declaring the array zeroes it, and passing it to a function
// the compiler cannot see into keeps that zeroing from being eliminated as a
// dead store. Plain stores, not the cache-flushing wipe SecureWipe performs,
// because this is stack the goroutine is about to use again. Must not be
// inlined: the band must be a frame of its own, at the depth of the call it
// cleans.
//
//go:noinline
func wipeWideBand() {
	var band [wideStackBand]byte
	wideBandKeep(&band)
}

// wideBandKeep does nothing, out of the compiler's sight: a call it cannot
// inline might read the array, so the zeroing before it must happen. The
// LeavesNoStackResidue tests fail if it ever stops happening.
//
//go:noinline
func wideBandKeep(*[wideStackBand]byte) {}

// heldFrame is the size of the frames runHeld keeps live above the work on its
// goroutine, as many of them as it takes: shrinkstack leaves a stack alone
// while a quarter of it is in use. Usually one does. The band needs a 256 KiB
// stack, and 72 KiB is more than a quarter of that. But the runtime starts new
// goroutines on stacks of the average size the last collection saw, so in a
// program with a few very deep stacks this one may start at megabytes.
const heldFrame = 72 << 10

// stackReserve is how far holdStack grows the stack below its frame before
// it measures it: the band, and room for the calls between holdStack and the
// frame that wipes it. The work must not grow the stack after that, or the
// frames held might no longer be a quarter of it.
const stackReserve = wideStackBand + 16<<10

// runHeld runs fn, which handles key material through frames up to
// wideStackBand deep, inside a Scrub window on a stack the collector will not
// move while fn or its wipes run. fn itself calls wipeWideBand before and
// after the work, from the frame directly above it.
//
// On a runtimesecret build the runtime erases a stack it moves a secret
// window off, so fn runs on the caller's goroutine. On any other it runs on a
// new one, because growing the caller's stack would leave a copy of what is on
// it, which may be the caller's own secrets, in the memory it grew out of.
//
// A panic in fn (a caller's SignerOpts can raise one) is re-raised on the
// caller's goroutine. A runtime.Goexit there ends the new goroutine and is
// reported as an error. The caller's debug.SetPanicOnFault setting applies to
// fn as well.
func runHeld(fn func() error) error {
	if secmem.RuntimeSecretActive() {
		return secmem.ScrubErr(fn)
	}
	onFault := debug.SetPanicOnFault(false) // the only way to read it
	debug.SetPanicOnFault(onFault)
	err := errHeldGoexit
	var panicked any
	done := make(chan struct{})
	go func() {
		defer close(done)
		debug.SetPanicOnFault(onFault)
		panicked, err = holdStack(fn)
	}()
	<-done
	if panicked != nil {
		panic(panicked)
	}
	return err
}

var (
	errHeldGoexit  = errors.New("secmemcrypto: runtime.Goexit called during the operation")
	errStackBounds = fmt.Errorf("secmemcrypto: cannot read the goroutine's stack bounds on %s, so cannot keep key material on a stack that stays put", runtime.Version())
)

// holdStack runs fn once more than a quarter of the stack is in use, adding
// frames of heldFrame bytes until it is. It returns the value fn panicked
// with, if it did. The array holds nothing; its place on the stack is the
// point.
//
//go:noinline
func holdStack(fn func() error) (panicked any, err error) {
	var hold [heldFrame]byte
	heldFrameKeep(&hold)
	reserveStack()
	enough, err := stackHeld()
	switch {
	case err != nil:
	case !enough:
		panicked, err = holdStack(fn)
	default:
		if panicked, err = scrubRecovered(fn); panicked != nil {
			// fn's own exit wipe ran below the frames that were live at the
			// panic. They are dead now, and below this one.
			wipeWideBand()
		}
	}
	heldFrameKeep(&hold)
	return panicked, err
}

//go:noinline
func heldFrameKeep(*[heldFrame]byte) {}

// reserveStack grows the stack to stackReserve below its caller.
//
//go:noinline
func reserveStack() {
	var b [stackReserve]byte
	reserveKeep(&b)
}

//go:noinline
func reserveKeep(*[stackReserve]byte) {}

// stackHeld reports whether enough of the stack is in use at its caller that
// the collector will not shrink it: a quarter, plus 1 KiB because this call is
// itself a little deeper than the caller. Where gstack cannot tell, the answer
// is yes: one frame is held, which is enough unless goroutines start on stacks
// of 512 KiB, and the core has no stack wipe on those architectures either.
//
//go:noinline
func stackHeld() (bool, error) {
	if !gstack.Supported {
		return true, nil
	}
	size, used, ok := gstack.Read()
	if !ok {
		return false, errStackBounds
	}
	return used >= size/4+1<<10, nil
}

// scrubRecovered is secmem.ScrubErr(fn), returning a panic instead of raising
// it.
//
//go:noinline
func scrubRecovered(fn func() error) (panicked any, err error) {
	err = errHeldGoexit // what a panic(nil) under GODEBUG=panicnil=1 is reported as
	defer func() { panicked = recover() }()
	err = secmem.ScrubErr(fn)
	return nil, err
}
