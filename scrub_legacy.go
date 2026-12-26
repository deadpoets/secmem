//go:build !goexperiment.runtimesecret || !(linux && (amd64 || arm64))

// scrub_legacy.go is the best-effort Scrub for builds without
// GOEXPERIMENT=runtimesecret, or on platforms the experiment does not support
// (Windows, Darwin, non-amd64/arm64). It exports the same API as the primary
// path in scrub_runtimesecret.go.

package secmem

// Scrub runs fn and then best-effort scrubs the stack region fn used.
//
// On linux/amd64 and linux/arm64 built with GOEXPERIMENT=runtimesecret, Scrub
// is backed by runtime/secret and erases the registers, stack, and heap of fn's
// entire call tree with runtime cooperation. This file is the fallback used on
// every other build; it cannot match that, and scrubs only fn's stack frame via
// assembly — REP STOSB + SFENCE on amd64, and a real store loop on arm64 since
// scrubframe_arm64.s landed, so "a no-op on other architectures" now means
// every architecture except those two.
//
// # Why the wipe runs twice
//
// wipeScratchFrameFull zeroes a 32 KiB region by allocating it as its own
// (non-inlined) stack frame. Goroutines start on a small stack (2 KiB on
// Linux and macOS, 8 KiB on Windows; adaptive since Go 1.19), so on a
// shallow call that allocation triggers a stack copy (morestack): a single
// wipe after fn would then run on the RELOCATED stack, zeroing the fresh copy
// while fn's real residue sits on the old segment the runtime just freed —
// untouched. Calling the wipe once on entry forces any growth to happen BEFORE
// fn writes a secret and pre-cleans the band; the second call is then
// guaranteed to run in place.
//
// The entry wipe orders that growth, it does not make it free. morestack copies
// the WHOLE stack, so the abandoned segment holds a copy of the caller's stack
// as it was on entry — and an earlier version of this comment claimed nothing
// sensitive was on it. That holds only if the caller had nothing sensitive
// there, which is not the situation this package exists for: a key in a local,
// or residue from an earlier operation, is copied to the new segment and left
// behind on the old one, which returns to the stack pool unwiped. Scrub cannot
// reach it, because the runtime owns the abandoned segment and does not name it.
//
// # The collector
//
// While it scans a goroutine that uses less than a quarter of its stack, the
// collector moves it to a smaller one and frees the old one unwiped, with
// whatever fn had on it. On amd64 and arm64 the window prevents that by keeping
// more than a quarter in use: it runs fn below as many empty frames as that
// takes, usually 17 or 34 KiB of them (scrub_hold.go). An fn that goes deeper
// than the band can still grow the stack past what was held for.
//
// # Registers
//
// On amd64 and arm64 the window also zeroes, on the thread that ran fn and as
// the first thing that happens after fn returns, the vector register file —
// X0–X15 at full YMM/ZMM width plus Z16–Z31 where AVX-512 is present, or
// V0–V31 — and every general-purpose register a callee may clobber. Vectorised
// crypto keeps its working state in the first, scalar code and short copies in
// the second, and nothing in the Go runtime ever clears either: left there,
// they are saved onto a goroutine stack by the next asynchronous preemption on
// the thread, after the window has stopped blocking it. The Go ABI keeps no
// live value in either across a call, so the clears destroy nothing, and they
// really reach what fn left; that is proven, not assumed, by
// scrub_vecclear_test.go and scrub_gpclear_test.go, the empirical tests the
// project requires of any register scrub. Reported as
// Capabilities.VectorRegisterClear and Capabilities.GPRegisterClear. See
// vecclear_amd64.go.
//
// # Best-effort limits (stated honestly)
//
// Even with headroom reserved, this scrubs only the 32 KiB band below fn's
// return point, and only stack memory. It does NOT cover:
//   - a call tree deeper than 32 KiB (the tail survives);
//   - a stack relocation triggered inside fn if fn exceeds the reserved band;
//   - a window opened deep inside another one's fn, which may grow the stack
//     and leave the outer window's secrets on the old one. One up to about
//     14 KiB down does not, unless the outer window's caller was itself more
//     than a quarter of the way down its stack;
//   - the stack segment abandoned by the entry wipe's own growth, which carries
//     a copy of whatever the CALLER already had on its stack (see above);
//   - registers on any architecture other than amd64 and arm64, where there is
//     no clear (above).
//
// None of these are fixable in pure Go without runtime support — the
// runtime/secret path handles them, which is why it is the primary path. Keep
// fn shallow and keep secrets in a SecureBuffer so there is little residue to
// miss.
//
// # Asynchronous preemption
//
// On Linux the window additionally blocks SIGURG for its duration, which stops
// runtime.asyncPreempt spilling the whole register file onto the stack at an
// arbitrary instruction — the one residue source a frame wipe cannot predict.
// See scrub_window_unix.go for why that does not stall the collector, and for
// the one shape of fn that would. Elsewhere it is unsupported and reported as
// such by Capabilities.AsyncPreemptSuppressed.
//
// The window pins the goroutine to its OS thread with runtime.LockOSThread on
// every platform: on Linux because the signal mask is a property of the thread,
// and everywhere because the vector-register clear must run on the thread that
// holds the residue. fn must leave that pin balanced: a runtime.UnlockOSThread
// inside fn that fn did not itself pair with a LockOSThread unpins the goroutine
// mid-window, and if it is then rescheduled onto another thread before the mask
// is restored, the original thread keeps SIGURG and SIGPROF blocked for the
// rest of the process — unpreemptible and invisible to the CPU profiler, with
// nothing to say so. On Linux, Scrub detects the case it can observe (the
// goroutine has already moved) and panics rather than restore the wrong
// thread's mask; the leak itself is not repairable.
//
// # Panics and Goexit
//
// A panic in fn propagates, and the scrub still happens — but not from a
// deferred call, which is how an earlier version did it and why it did not
// work. A deferred call that runs because fn panicked is run by
// runtime.gopanic from gopanic's OWN frame, which sits below the frames that
// were live at the panic: fn's call tree is not unwound until something
// recovers. A deferred 32 KiB wipe therefore landed under the residue instead
// of on it, and every byte of a live frame survived, measured identical to a
// no-Scrub control (scrub_frame_panic_test.go). Scrub now runs fn through a
// helper that recovers the panic and returns its value; by the time the
// helper has returned the panicking frames are dead stack below Scrub, the
// clear and the wipe run there directly, and the value is re-raised — so the
// panic appears to originate from Scrub, with fn's frames gone. This is the
// shape runtime/secret.Do uses. The panic value itself is not scrubbed; it
// escapes fn like any other result.
//
// runtime.Goexit inside fn is not a panic and cannot be recovered. The
// goroutine unwinds through Scrub without returning to it, so the post-return
// clear and wipe never run; only a deferred backstop does, and it runs from
// Goexit's frame, below fn's still-live frames — it reaches the band fn's
// finished callees left and not fn itself. runtime/secret documents the same
// limitation. Do not Goexit from inside a window. Scrub(nil) is a no-op.
func Scrub(fn func()) {
	if fn == nil {
		return
	}
	// Close the asynchronous register-dump window first: runtime.asyncPreempt
	// spills the ENTIRE register file to this goroutine's stack at an arbitrary
	// instruction, which no frame wipe can anticipate. Linux only; elsewhere
	// this reports unsupported and the window runs with the frame scrub alone.
	// Ordered before the reserve so no preemption can land between them.
	var window preemptWindow
	suppressAsyncPreempt(&window)
	defer window.restore()

	// Backstop for the one exit scrubCall cannot intercept (Goexit); a no-op
	// on every other path. Registered after the pin's restore so it runs
	// before it, on the thread that ran fn.
	var exit scrubExit
	defer exit.goexitBackstop()

	p, panicked, _ := scrubHeld(fn, nil)
	exit.done = true

	if panicked {
		panic(p)
	}
}

// ScrubErr is [Scrub] for a fn that returns an error. ScrubErr(nil) is
// a no-op that returns nil.
func ScrubErr(fn func() error) error {
	if fn == nil {
		return nil
	}
	var window preemptWindow
	suppressAsyncPreempt(&window)
	defer window.restore()

	var exit scrubExit
	defer exit.goexitBackstop()

	p, panicked, err := scrubHeld(nil, fn)
	exit.done = true

	if panicked {
		panic(p)
	}
	return err
}

// scrubHere runs fn, or fnErr if fn is nil, and then cleans what it left: the
// registers, and the stack band directly below this frame. scrubHeld calls it
// at a depth where the collector will not move the stack. Must not be inlined,
// so that fn's frames and the wipe start at the same depth.
//
//go:noinline
func scrubHere(fn func(), fnErr func() error) (p any, panicked bool, err error) {
	wipeScratchFrameFull() // pre-clean the band fn is about to use

	if fn != nil {
		p, panicked = scrubCall(fn)
	} else {
		p, panicked, err = scrubCallErr(fnErr)
	}

	// fn's frames are dead now — after a panic too, because scrubCall
	// recovered it and returned. The registers are cleared first, on the
	// thread that ran fn and before anything else runs there (proven to reach
	// fn's residue by scrub_vecclear_test.go and scrub_gpclear_test.go — the
	// rule for any register scrub here); then the band those frames occupied
	// is burned in place, which the entry reserve guarantees (see "Why the
	// wipe runs twice").
	clearRegisters()
	wipeScratchFrameFull()
	return p, panicked, err
}

// scrubCall runs fn and reports whether it panicked, and with what. The
// recover happens in this frame's deferred call, which is what pops the stack
// back to here: once scrubCall has returned, every frame fn had live at the
// panic is dead stack below the caller, exactly where the caller's wipe
// reaches. Mirrors runtime/secret's doHelper.
//
// panicked is tracked separately from the recovered value because the value
// does not settle it: under GODEBUG=panicnil=1 a panic(nil) recovers as nil,
// and a window that read nil as "fn returned" absorbed the panic and handed
// its caller a normal return. (runtime.Goexit also reaches the deferred call
// without fn having returned, but then scrubCall never returns either, so what
// it sets is not read.)
func scrubCall(fn func()) (p any, panicked bool) {
	returned := false
	defer func() {
		p = recover()
		panicked = !returned
	}()
	fn()
	returned = true
	return nil, false
}

// scrubCallErr is scrubCall for a fn that returns an error.
func scrubCallErr(fn func() error) (p any, panicked bool, err error) {
	returned := false
	defer func() {
		p = recover()
		panicked = !returned
	}()
	err = fn()
	returned = true
	return nil, false, err
}

// scrubExit is the deferred backstop for runtime.Goexit inside fn: the
// goroutine leaves Scrub without returning, so the direct clear and wipe never
// run. done is set once they have, making the backstop a no-op on the normal
// and panic paths (the re-raised panic unwinds through it after done is set).
// A struct with a method rather than a closure so the defer cannot cost an
// allocation — the window is on every hardened crypto path and gated at zero
// allocations by TestNoHeapEscape_Scrub.
type scrubExit struct{ done bool }

// goexitBackstop clears the registers and burns the band below the frame it
// runs from. On the Goexit path that frame is Goexit's, below fn's still-live
// frames, so this is best-effort by construction: see the Scrub doc.
func (e *scrubExit) goexitBackstop() {
	if e.done {
		return
	}
	clearRegisters()
	wipeScratchFrameFull()
}

// RuntimeSecretActive reports whether runtime/secret erasure is active. On the
// legacy path it is always false; [Scrub] uses best-effort frame scrubbing.
func RuntimeSecretActive() bool { return false }
