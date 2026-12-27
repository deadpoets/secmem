//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && amd64

// Scrub-frame assembly for AMD64.
//
//   wipeScratchFrameFull()  — zeros a 32 KiB local frame using REP STOSB + SFENCE.
//     An assembly function is never inlined, so its frame lies directly below
//     the caller's, over the band that earlier callees of that caller used.
//     Safe because it only writes within its own frame — never past it.
//
// Intentionally omits CLFLUSH/CLFLUSHOPT, which secureWipe uses to push the
// zeros of a secret page out to memory (wipe_amd64.s). Here the old contents may
// stay in DRAM until the cache writes the zeros back; no core can read them.

#include "textflag.h"

// func wipeScratchFrameFull()
//
// Allocates 32768 bytes of local frame, zeros it with REP STOSB + SFENCE. A
// window calls it before fn and again, directly, once fn's frames are dead.
// See scrubHere in scrub_legacy.go for why not deferred.
//
// Not NOSPLIT: a frame this size exceeds the linker's nosplit budget. The
// stack has been grown for it by reserveStack before fn runs.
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
