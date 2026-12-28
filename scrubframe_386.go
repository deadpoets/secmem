// Go prototype for the 386 scrub-frame assembly. The implementation lives in
// scrubframe_386.s; the _386.go suffix constrains this file to 386, which has
// no runtime/secret, so the legacy Scrub is the only one there.

package secmem

// wipeScratchFrameFull allocates a 32 KiB local frame and zeros it via
// REP STOSB. A window calls it before fn, to clean the band of older residue,
// and again once fn's frames are dead, to erase what they left
// (scrub_legacy.go).
//
//go:noescape
//go:noinline
func wipeScratchFrameFull()
