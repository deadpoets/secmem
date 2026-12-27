// AMD64 CPU feature detection and high-level wipe helpers.
// Separated from wipe_amd64.go to keep assembly prototypes minimal.

package secmem

import "unsafe"

// supportsCLFLUSHOPT caches the CPUID result: whether the CPU has CLFLUSHOPT,
// which the wipe loop uses for a pipelined flush when present.
// The assembly keeps its own copy in ·hasCLFLUSHOPT for the wipe loop.
var supportsCLFLUSHOPT bool //nolint:gochecknoglobals // CPU feature flag — set once during init, read-only thereafter.

func init() { //nolint:gochecknoinits // CPU feature detection must run before any secureWipe call.
	supportsCLFLUSHOPT = detectCLFLUSHOPT(cpuid)

	if supportsCLFLUSHOPT {
		setCLFLUSHOPTFlag(1)
	} else {
		setCLFLUSHOPTFlag(0)
	}
}

// cpuidFunc is the signature of the CPUID wrapper (cpuid in wipe_amd64.go).
// detectCLFLUSHOPT takes one as a parameter so the detection logic can be run
// against a processor other than the one executing the test.
type cpuidFunc func(eax, ecx uint32) (a, b, c, d uint32)

// detectCLFLUSHOPT reports whether the processor answering query supports
// CLFLUSHOPT: CPUID leaf 7, sub-leaf 0, EBX bit 23.
// Reference: Intel SDM Vol. 2, CPUID and CLFLUSHOPT.
//
// Leaf 7 is queried only after leaf 0 has confirmed the processor implements
// it. For EAX above the maximum basic leaf (CPUID.(EAX=0):EAX), an Intel
// processor returns the data of its HIGHEST basic leaf, not zeros (AMD
// processors return zeros). An unguarded leaf-7 query on an Intel processor
// whose maximum is lower would therefore read bit 23 of an unrelated EBX, and a
// 1 there would send secureWipe down the CLFLUSHOPT path on a processor that has
// no such instruction. Absent leaf, absent feature: CLFLUSH, which every amd64
// processor has, is the fallback.
func detectCLFLUSHOPT(query cpuidFunc) bool {
	maxLeaf, _, _, _ := query(0, 0)
	if maxLeaf < 7 {
		return false
	}
	_, ebx, _, _ := query(7, 0)
	return (ebx>>23)&1 != 0
}

// secureWipeSlice zeroes all bytes in b using the full architectural wipe:
// LFENCE → REP STOSB → SFENCE → CLFLUSH[OPT] loop → SFENCE+LFENCE.
func secureWipeSlice(b []byte) {
	if len(b) == 0 {
		return
	}
	//nolint:gosec // G103: passing the slice base to the asm wipe routine; the only way to reach it.
	secureWipe(unsafe.Pointer(&b[0]), uintptr(len(b)))
}
