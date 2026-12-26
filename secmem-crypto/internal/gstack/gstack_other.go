//go:build !386 && !amd64 && !arm64

package gstack

// Supported reports whether [Read] works on this architecture.
const Supported = false

func bounds() (lo, hi, sp uintptr) { return 0, 0, 0 }
