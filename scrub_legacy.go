//go:build !goexperiment.runtimesecret || !(linux && (amd64 || arm64))

// scrub_legacy.go is the best-effort Scrub for builds without
// GOEXPERIMENT=runtimesecret, or on platforms the experiment does not support
// (Windows, Darwin, non-amd64/arm64). It exports the same API as the primary
// path in scrub_runtimesecret.go.

package secmem

// Scrub runs fn and then makes a best effort to erase what fn left on the stack
// and in registers. It does not touch the heap: whatever fn allocates there
// stays until the memory is reused.
//
// On linux/amd64 and linux/arm64 built with GOEXPERIMENT=runtimesecret, Scrub
// is instead backed by runtime/secret, which erases the registers and stack of
// fn's entire call tree, and its heap allocations once they are unreachable,
// with runtime cooperation. Every other build uses this fallback. It zeroes the
// 32 KiB of stack below the frame that called fn, and the registers, on amd64,
// arm64 and 386. On every other architecture it only runs fn (see
// [Capabilities.FrameScrub]).
//
// # Why the stack is grown first
//
// The frame wipe zeroes a 32 KiB band by allocating it as its own (non-inlined)
// stack frame. Goroutines start on a small stack, so on a shallow call that
// allocation alone would make the runtime move the stack: a wipe after fn would
// then run on the RELOCATED stack, zeroing the fresh copy while fn's real
// residue sits on the old segment the runtime just freed. So the window first
// makes room for the wipe, which forces any growth to happen BEFORE fn writes a
// secret, and the wipe after fn runs in place. A wipe before fn also cleans the
// band of older residue.
//
// This orders the growth, it does not make it free. The runtime copies the
// WHOLE stack, so the abandoned segment holds a copy of the caller's stack as
// it was on entry: a key in a local of the caller, or residue from an earlier
// operation, stays behind on it and returns to the stack pool unwiped. Scrub
// cannot reach it, because the runtime owns the abandoned segment and does not
// name it.
//
// # The collector
//
// While it scans a goroutine that uses less than a quarter of its stack, the
// collector moves it to a smaller one and frees the old one unwiped, with
// whatever fn had on it. On amd64, arm64 and 386 the window prevents that by keeping
// more than a quarter in use: it runs fn below as many empty frames as that
// takes, usually 17 or 34 KiB of them (scrub_hold.go). An fn that goes deeper
// than the band can still grow the stack past what was held for.
//
// # Registers
//
// On amd64, arm64 and 386 the window also zeroes, on the thread that ran fn and as
// the first thing that happens after fn returns, the vector register file —
// X0–X15 at full YMM/ZMM width plus Z16–Z31 where AVX-512 is present,
// V0–V31, or X0–X7 — and every general-purpose register a callee may clobber. Vectorised
// crypto keeps its working state in the first, scalar code and short copies in
// the second, and nothing in the Go runtime ever clears either: left there,
// the next asynchronous preemption on the thread, after the window has stopped
// blocking it, could copy them to a goroutine stack or a runtime buffer. The Go
// ABI keeps no live value in either across a call, so the clears destroy
// nothing. Register-dump tests in the repository show that they reach what fn
// left.
// Reported as [Capabilities.VectorRegisterClear] and
// [Capabilities.GPRegisterClear].
//
// # Best-effort limits (stated honestly)
//
// Even with headroom reserved, this scrubs only the registers and the 32 KiB
// band below fn's return point. It does NOT cover:
//   - anything fn allocated on the heap, and any result it returned;
//   - a call tree deeper than 32 KiB (the tail survives);
//   - a stack relocation triggered inside fn if fn exceeds the reserved band;
//   - a window opened deep inside another one's fn, which may grow the stack
//     and leave the outer window's secrets on the old one. One up to about
//     14 KiB down does not, unless the outer window's caller was itself more
//     than a quarter of the way down its stack;
//   - the stack segment abandoned by the entry growth, which carries a copy of
//     whatever the CALLER already had on its stack (see above);
//   - goroutines fn starts;
//   - the registers a signal handler's kernel frame saved while fn ran, or, off
//     Linux, that an asynchronous preemption saved to runtime buffers;
//   - anything at all on architectures other than amd64, arm64 and 386.
//
// runtime/secret, which has the runtime's cooperation, does better on the
// first three and on spawned goroutines (since Go 1.27), where it is available.
// Keep fn shallow and keep secrets in a SecureBuffer so there is little residue
// to miss.
//
// # Asynchronous preemption
//
// On Linux the window additionally blocks SIGURG (and SIGPROF, so a CPU profile
// has no samples from inside it), which stops runtime.asyncPreempt saving the
// registers at an arbitrary instruction: the general-purpose ones to the
// stack, the vector ones to buffers the runtime owns, which no wipe here
// reaches. The garbage collector can still stop the goroutine at its next
// cooperative preemption point; an fn that loops for a long time without a
// function call holds such a stop up, and the rest of the program with it.
// Elsewhere it is unsupported and reported as such by
// [Capabilities.AsyncPreemptSuppressed].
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
// A panic in fn propagates, and the scrub still happens. Scrub recovers the
// panic, so that fn's frames are dead stack below it, clears and wipes, and
// then raises the value again: the panic appears to originate from Scrub, with
// fn's frames gone from the traceback. The panic value itself is not scrubbed;
// it escapes fn like any other result.
//
// runtime.Goexit inside fn is not a panic and cannot be recovered. The
// goroutine unwinds through Scrub without returning to it, and all that runs is
// a deferred backstop, below fn's still-live frames: it clears the registers and
// the band fn's finished callees left, not fn's own frames. Do not Goexit from
// inside a window.
//
// Scrub(nil) is a no-op.
func Scrub(fn func()) {
	if fn == nil {
		return
	}
	// Close the asynchronous register-dump window first. Linux only; elsewhere
	// this just pins the thread.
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
	// recovered it and returned. (A wipe deferred here instead would run from
	// runtime.gopanic's own frame, BELOW the frames that panicked, and miss
	// them.) The registers are cleared first, on the thread that ran fn and
	// before anything else runs there (scrub_vecclear_test.go and
	// scrub_gpclear_test.go show that this reaches fn's residue); then the band
	// those frames occupied is wiped in place, which reserveStack guarantees
	// (see "Why the stack is grown first").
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
// and reading that as "fn returned" would swallow the panic. (runtime.Goexit
// also reaches the deferred call without fn having returned, but then scrubCall
// never returns either, so what it sets is not read.)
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
