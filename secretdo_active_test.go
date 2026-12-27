//go:build goexperiment.runtimesecret && linux && (amd64 || arm64)

package secmem

import "testing"

// TestRuntimeSecretActive_TrueUnderExperiment pins the load-bearing invariant:
// when built WITH GOEXPERIMENT=runtimesecret on a supported platform, the erasure
// layer is active and AssertRuntimeSecret must pass at startup (outside any Do).
//
// RuntimeSecretActive must not be implemented with runtime/secret.Enabled():
// that reports whether Do is on the CURRENT stack, so it is false at startup and
// a caller of AssertRuntimeSecret would refuse to start a correctly built
// binary. RuntimeSecretActive must reflect "experiment compiled in", which the
// build tag on this file already guarantees.
func TestRuntimeSecretActive_TrueUnderExperiment(t *testing.T) {
	t.Parallel()
	if !RuntimeSecretActive() {
		t.Fatal("built with GOEXPERIMENT=runtimesecret on a supported platform, but RuntimeSecretActive()=false")
	}
	if err := AssertRuntimeSecret(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("AssertRuntimeSecret must pass on a correctly-built binary, got: %v", err)
	}
}
