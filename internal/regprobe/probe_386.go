// Package regprobe is a test-only helper: it copies the vector and
// general-purpose registers to memory, and memory into them, so a test can
// plant a known pattern in the registers and see what a scrub left behind. See
// probe_amd64.go for why it is a package of its own.
package regprobe

// DumpXMM copies X0–X7 into buf, 16 bytes each in register order.
//
//go:noescape
func DumpXMM(buf *[128]byte)

// FillXMM loads X0–X7 from buf, 16 bytes each in register order.
//
//go:noescape
func FillXMM(buf *[128]byte)

// DumpGP copies BX, CX, DX, SI, DI and BP into buf, 4 bytes each in that order
// — every general-purpose register a callee may clobber except AX, which
// carries buf.
//
//go:noescape
func DumpGP(buf *[24]byte)

// FillGP loads the same registers from buf, in the same order.
//
//go:noescape
func FillGP(buf *[24]byte)
