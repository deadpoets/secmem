#include "textflag.h"

// func bounds() (lo, hi, sp uintptr)
TEXT ·bounds(SB), NOSPLIT, $0-12
	MOVL (TLS), AX
	MOVL 0(AX), CX
	MOVL 4(AX), DX
	MOVL CX, lo+0(FP)
	MOVL DX, hi+4(FP)
	MOVL SP, sp+8(FP)
	RET
