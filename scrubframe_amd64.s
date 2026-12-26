//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && amd64

// Scrub-frame assembly for AMD64.
//
//   wipeScratchFrameFull()  — zeros a 32 KiB local frame using REP STOSB + SFENCE.
//     Allocates a fixed-size local stack frame and zeros it. Because it is
//     //go:noinline, the frame is separate from the caller's; zeroing it covers
//     register spills and local variable storage for the current execution
//     context. Safe because it only writes within its own allocated frame —
//     never past it.
//
// Intentionally omits CLFLUSH/CLFLUSHOPT: those are for evicting mmap'd
// secret pages from L1/L2/L3 cache (see secureWipe in wipe_amd64.s). For Go
// stack memory that does not outlive the process, REP STOSB + SFENCE is correct.
//
// Intel SDM references:
//   REP STOSB — Vol. 2B §4-527  Hardware-accelerated fill (ERMSB on recent CPUs).
//   SFENCE    — Vol. 2B §4-617  Serializes store operations.

#include "textflag.h"

// func wipeScratchFrameFull()
//
// Allocates 32768 bytes of local frame, zeros it with REP STOSB + SFENCE.
// Scrub/ScrubErr call it on entry and again, directly, once fn's frames are
// dead, for a wide-coverage scrub around a secret-touching call tree on the
// legacy path. See scrub_legacy.go for why twice and why not deferred.
TEXT ·wipeScratchFrameFull(SB), $32768-0
	MOVQ	$32768, CX
	MOVQ	SP, DI
	XORQ	AX, AX
	REP
	STOSB
	SFENCE
	RET

// func reserveStack()
// func reserveStackWide()
//
// The prologue grows the stack to hold a frame of 34 KiB, or 48 KiB for the
// wide one (scrub_hold.go says why those), and that is all they are for: the
// frame is never written. Not NOSPLIT, for the reason wipeScratchFrameFull is
// not.
TEXT ·reserveStack(SB), $34816-0
	RET

TEXT ·reserveStackWide(SB), $49152-0
	RET

// func stackBounds() (lo, hi, sp uintptr)
//
// g.stack is the first field of the runtime's g; the linker, the assembler and
// runtime/cgo already depend on it being there.
TEXT ·stackBounds(SB), NOSPLIT, $0-24
	MOVQ	(TLS), AX
	MOVQ	0(AX), CX
	MOVQ	8(AX), DX
	MOVQ	CX, lo+0(FP)
	MOVQ	DX, hi+8(FP)
	MOVQ	SP, sp+16(FP)
	RET
