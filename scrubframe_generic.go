//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && !amd64 && !arm64 && !386

// Stub for architectures with no scrub-frame assembly (everything except amd64,
// arm64 and 386, which have real implementations).
//
// wipeScratchFrameFull is a no-op: zeroing stack memory safely needs
// architecture-specific assembly, so Scrub's frame scrub does nothing here and
// secret hygiene relies on the Go runtime eventually reusing freed goroutine
// stacks. Capabilities reports this — see FrameScrub.

package secmem

// wipeScratchFrameFull is a no-op on architectures without scrub assembly.
func wipeScratchFrameFull() {}

// scrubHeld runs fn, or fnErr if fn is nil. There is no wipe here for a moved
// stack to escape, so nothing is held.
func scrubHeld(fn func(), fnErr func() error) (p any, panicked bool, err error) {
	return scrubHere(fn, fnErr)
}
