//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && arm64

// Go prototype for the ARM64 scrub-frame assembly. The implementation lives in
// scrubframe_arm64.s.

package secmem

// zeroFrameSize is the byte count wipeScratchFrameFull clears, held in a
// package variable rather than an assembly immediate so the loop bound is
// loaded from memory. It is read by the assembly only and never written.
//
//nolint:gochecknoglobals // read-only loop bound for the scrub assembly.
var zeroFrameSize uint64 = 32768

// wipeScratchFrameFull allocates a 32 KiB local frame and zeros it with STP of
// the zero register, then DMB ISHST. A window calls it before fn, to clean the
// band of older residue, and again once fn's frames are dead, to erase what they
// left (scrub_legacy.go).
//
//go:noescape
//go:noinline
func wipeScratchFrameFull()
