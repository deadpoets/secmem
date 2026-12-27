//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && amd64

// Go prototype for the AMD64 scrub-frame assembly. The implementation lives in
// scrubframe_amd64.s.

package secmem

// wipeScratchFrameFull allocates a 32 KiB local frame and zeros it via
// REP STOSB + SFENCE. A window calls it before fn, to clean the band of older
// residue, and again once fn's frames are dead, to erase what they left
// (scrub_legacy.go).
//
//go:noescape
//go:noinline
func wipeScratchFrameFull()
