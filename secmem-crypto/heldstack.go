// heldstack.go runs work whose stack frames hold key material and reach
// deeper than the core's Scrub band, on a stack the collector will not move.

package secmemcrypto

import (
	"errors"

	"github.com/deadpoets/secmem"
)

// wideStackBand is how much stack below its caller wipeWideBand zeroes. The
// deepest thing run above it is go1.27.5's ML-DSA sign, which reaches about
// 66 KiB below its caller (signInternal's own frame is 62.6 KiB: every
// polynomial vector it works on is a stack array); ML-DSA key expansion and
// ML-KEM-1024 reach less. TestMLDSASign_StackDepthWithinBand and
// TestMLKEM1024_StackDepthWithinBand measure the depths on every run and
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

// heldFrame is the frame runHeld keeps live above the work on its goroutine.
// A goroutine's stack is a power of two and grows only as far as it must: the
// hold and the band together need more than 128 KiB and, with everything else
// on that stack, less than 256, so the stack is 256 KiB once the entry wipe
// has run. shrinkstack leaves a stack alone while a quarter of it, 64 KiB, is
// in use, and the hold alone is more than that. TestHeldStack_StaysPut forces
// collections inside the window to check it.
const heldFrame = 72 << 10

// runHeld runs fn, which handles key material through frames up to
// wideStackBand deep, inside a Scrub window on a stack the collector will not
// move while fn or its wipes run. fn itself calls wipeWideBand before and
// after the work, from the frame directly above it.
//
// On a runtimesecret build the runtime erases a stack it moves a secret
// window off, so fn runs on the caller's goroutine. On any other it runs on a
// new one: how much of the caller's stack is in use, and how large that stack
// is, are not this package's to know, and holding a quarter of an arbitrary
// stack is not possible.
//
// A panic in fn (a caller's SignerOpts can raise one) is re-raised on the
// caller's goroutine. A runtime.Goexit there ends the new goroutine and is
// reported as an error.
func runHeld(fn func() error) error {
	if secmem.RuntimeSecretActive() {
		return secmem.ScrubErr(fn)
	}
	err := errHeldGoexit
	var panicked any
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { panicked = recover() }()
		err = holdStack(fn)
	}()
	<-done
	if panicked != nil {
		panic(panicked)
	}
	return err
}

var errHeldGoexit = errors.New("secmemcrypto: runtime.Goexit called during the operation")

// holdStack runs fn under a frame of heldFrame bytes. The array holds
// nothing; its place on the stack is the point.
//
//go:noinline
func holdStack(fn func() error) error {
	var hold [heldFrame]byte
	heldFrameKeep(&hold)
	err := secmem.ScrubErr(fn)
	heldFrameKeep(&hold)
	return err
}

//go:noinline
func heldFrameKeep(*[heldFrame]byte) {}
