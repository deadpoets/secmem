// Scrub-frame assembly for 386. The amd64 file (scrubframe_amd64.s) says how
// the frames work; this one differs only in word size and in having no SFENCE,
// which a 386 without SSE does not have and which the wipe does not need: only
// this thread reads its own dead stack, and it sees its own stores in order.

#include "textflag.h"

// func wipeScratchFrameFull()
TEXT ·wipeScratchFrameFull(SB), $32768-0
	MOVL	$32768, CX
	MOVL	SP, DI
	XORL	AX, AX
	REP
	STOSB
	RET

// func reserveStack()
// func reserveStackWide()
TEXT ·reserveStack(SB), $34816-0
	RET

TEXT ·reserveStackWide(SB), $49152-0
	RET

// func stackBounds() (lo, hi, sp uintptr)
//
// g.stack is the first field of the runtime's g, as on amd64. The two-step TLS
// load is the runtime's own (go_tls.h) and works on every 386 system.
TEXT ·stackBounds(SB), NOSPLIT, $0-12
	MOVL	TLS, AX
	MOVL	0(AX)(TLS*1), AX
	MOVL	0(AX), CX
	MOVL	4(AX), DX
	MOVL	CX, lo+0(FP)
	MOVL	DX, hi+4(FP)
	MOVL	SP, sp+8(FP)
	RET
