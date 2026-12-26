#include "textflag.h"

// func bounds() (lo, hi, sp uintptr)
TEXT ·bounds(SB), NOSPLIT, $0-24
	MOVD 0(g), R0
	MOVD 8(g), R1
	MOVD RSP, R2
	MOVD R0, lo+0(FP)
	MOVD R1, hi+8(FP)
	MOVD R2, sp+16(FP)
	RET
