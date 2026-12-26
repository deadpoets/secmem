//go:build 386 || amd64 || arm64

package gstack

// Supported reports whether [Read] works on this architecture.
const Supported = true

// bounds returns g.stack.lo, g.stack.hi and the stack pointer. One assembly
// function reads all three so that they describe the same stack.
//
//go:noescape
func bounds() (lo, hi, sp uintptr)
