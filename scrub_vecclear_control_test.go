//go:build (!goexperiment.runtimesecret || !(linux && (amd64 || arm64))) && (amd64 || arm64 || 386)

package secmem

// vecClearControlAvailable: the legacy window's pieces exist on this build, so
// the vector-clear proof can run its controls (scrub_vecclear_test.go).
const vecClearControlAvailable = true

// legacyWindowNoClear is Scrub's legacy body with the register clear left out and
// nothing else changed: same pin, same reserve-then-wipe, same recover-then-
// re-raise through scrubCall. It is the control for the vector-clear proof —
// what the window's exit sequence leaves in the registers when nothing clears
// them. It runs scrubHereNoClear without the held frames above it, which play
// no part between fn's return and the clear. TestVecClearControl_IsScrubMinusTheClear
// keeps both in step with scrub_legacy.go.
func legacyWindowNoClear(fn func()) {
	var window preemptWindow
	suppressAsyncPreempt(&window)
	defer window.restore()

	p, panicked, _ := scrubHereNoClear(fn, nil)
	if panicked {
		panic(p)
	}
}

// scrubHereNoClear is scrubHere minus the one line under test.
//
//go:noinline
func scrubHereNoClear(fn func(), fnErr func() error) (p any, panicked bool, err error) {
	wipeScratchFrameFull()
	if fn != nil {
		p, panicked = scrubCall(fn)
	} else {
		p, panicked, err = scrubCallErr(fnErr)
	}
	wipeScratchFrameFull()
	return p, panicked, err
}
