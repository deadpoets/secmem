// Vector- and general-purpose-register clears for the 386 Scrub window. The
// implementation lives in vecclear_386.s; the _386.go filename suffix
// constrains this file to 386 builds. vecclear_amd64.go has the reasoning,
// which holds here unchanged: Go on 386 keeps no live value in any of these
// registers across a call.

package secmem

import "golang.org/x/sys/cpu"

// clearVectorRegs zeroes X0–X7, all the vector registers 32-bit code can name,
// with their upper halves where the CPU has AVX. memmove copies through them,
// so without this the last block a window copied is still there when the window
// unblocks the preemption signal, and the kernel saves the registers to the
// signal stack in order to deliver it.
func clearVectorRegs() {
	switch {
	case cpu.X86.HasAVX:
		clearVectorRegsAVX()
	case cpu.X86.HasSSE2:
		clearVectorRegsSSE()
	}
}

//go:noescape
func clearVectorRegsAVX()

//go:noescape
func clearVectorRegsSSE()

// clearGPRegs zeroes the general-purpose registers a callee may clobber: every
// one but SP. BP is among them on 386, where Go keeps no frame pointer.
//
//go:noescape
func clearGPRegs()
