//go:build amd64 || arm64

package secmem

// archFrameScrub: this architecture has a real wipeScratchFrameFull
// implementation (scrubframe_amd64.s / scrubframe_arm64.s), so Scrub makes room
// for it and wipes the 32 KiB band below its callback's frame.
const archFrameScrub = true

// archVectorClear: this architecture has a real clearVectorRegs implementation
// (vecclear_amd64.s / vecclear_arm64.s), so Scrub zeroes the vector register
// file on the working thread after fn returns.
const archVectorClear = true

// archGPClear: this architecture has a real clearGPRegs implementation
// (vecclear_amd64.s / vecclear_arm64.s), so Scrub zeroes the general-purpose
// registers a callee may clobber after fn returns.
const archGPClear = true
