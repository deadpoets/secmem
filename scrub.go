// scrub.go holds the build-tag-independent Scrub surface: the startup posture
// assertion. The Scrub/ScrubErr/RuntimeSecretActive implementations are split
// across scrub_runtimesecret.go (primary) and scrub_legacy.go (best-effort) by
// build tag.

package secmem

import "errors"

// ErrRuntimeSecretInactive indicates the process was built without
// GOEXPERIMENT=runtimesecret on a platform that supports it — the
// register/stack/heap erasure layer ([Scrub]) is therefore NOT active and
// only the fallback layers are in force (see [Capabilities.FrameScrub],
// [Capabilities.VectorRegisterClear] and [Capabilities.GPRegisterClear]).
var ErrRuntimeSecretInactive = errors.New(
	"secmem: runtime/secret erasure inactive: built without GOEXPERIMENT=runtimesecret on a supported platform")

// AssertRuntimeSecret lets a program that relies on runtime/secret refuse to
// start when it was built without it.
//
//   - On a supported platform (linux/amd64|arm64) it returns
//     [ErrRuntimeSecretInactive] when the runtimesecret experiment was not
//     compiled in (build with `GOEXPERIMENT=runtimesecret`), and nil otherwise.
//   - On every other platform the experiment does not exist and the best-effort
//     layer is all there is, so it returns nil. A nil return therefore does NOT
//     mean the erasure is active; [RuntimeSecretActive] says that.
//
// It only reports; the process is not changed. A program that requires the
// layer should call it early in main() and treat the error as fatal. One that
// does not need the experiment has no reason to call it.
func AssertRuntimeSecret() error {
	if runtimeSecretSupported() && !RuntimeSecretActive() {
		return ErrRuntimeSecretInactive
	}
	return nil
}

// clearRegisters zeroes the register file a Scrub window's callback may have
// left secrets in: the vector registers, then the general-purpose registers
// a callee may clobber. It is one call so that the window's exit sequence
// has exactly one line the register proofs remove for their controls
// (scrub_vecclear_control_pin_test.go). Both clears are no-ops on
// architectures without the assembly; Capabilities reports which ran.
func clearRegisters() {
	clearVectorRegs()
	clearGPRegs()
}
