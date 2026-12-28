// vecclear_386.s — vector- and general-purpose-register clears for the 386
// Scrub window. Prototypes are in vecclear_386.go; vecclear_amd64.s describes
// the instructions. NOSPLIT with an empty frame, as there: no stack is touched.

#include "textflag.h"

// func clearVectorRegsAVX()
// Requires: AVX. In 32-bit mode VZEROALL zeroes the full width of registers 0–7.
TEXT ·clearVectorRegsAVX(SB), NOSPLIT, $0-0
	VZEROALL
	RET

// func clearVectorRegsSSE()
// Requires: SSE2. Used only where AVX is absent, so XMM is the whole register.
TEXT ·clearVectorRegsSSE(SB), NOSPLIT, $0-0
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
	PXOR X6, X6
	PXOR X7, X7
	RET

// func clearGPRegs()
TEXT ·clearGPRegs(SB), NOSPLIT, $0-0
	XORL AX, AX
	XORL BX, BX
	XORL CX, CX
	XORL DX, DX
	XORL SI, SI
	XORL DI, DI
	XORL BP, BP
	RET
