//go:build linux && !(goexperiment.runtimesecret && (amd64 || arm64))

package httpauth

// inSecretDo is always false: this build has no runtime/secret.
func inSecretDo() bool { return false }
