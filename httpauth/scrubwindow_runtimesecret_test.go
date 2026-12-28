//go:build goexperiment.runtimesecret && linux && (amd64 || arm64)

package httpauth

import "runtime/secret"

// inSecretDo is the runtime's own answer to whether the goroutine is in a call
// to secret.Do, which is what Scrub is on this build.
func inSecretDo() bool { return secret.Enabled() }
