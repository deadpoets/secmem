#include "textflag.h"

// func bounds() (lo, hi, sp uintptr)
TEXT ·bounds(SB), NOSPLIT, $0-24
	MOVQ (TLS), AX
	MOVQ 0(AX), CX
	MOVQ 8(AX), DX
	MOVQ CX, lo+0(FP)
	MOVQ DX, hi+8(FP)
	MOVQ SP, sp+16(FP)
	RET
