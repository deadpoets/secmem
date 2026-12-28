// region.go defines secRegion, the typed handle for one guarded secret
// allocation. It exists to make the guard-page layout impossible to misuse:
// with guard pages, "the memory you wipe/lock/protect" and "the memory you
// unmap" are DIFFERENT ranges, and passing the wrong one to the wrong syscall
// is not a style problem — it is a fault (wiping PROT_NONE guards), a leak
// (unmapping only the middle), or a quota bug (mlocking the guards).
// Threading two bare []byte values through every call site invites exactly
// that mistake; a struct with named, documented fields does not.

package secmem

import "unsafe"

// secRegion is one guarded secret allocation.
//
// Layout (sizes are page-multiples; guards are one page each):
//
//	outer:  [ guard PROT_NONE | inner (secret pages, RW) | guard PROT_NONE ]
//	inner:                     [ data | canary-filled slack ]
//
// Contract — the fields are NOT interchangeable:
//
//   - outer is the entire reserved range, including both guard pages. It is for
//     operations on the WHOLE reservation: freeSecretMem (munmap / VirtualFree),
//     quarantineSecretMem, and MADV_DONTFORK on a memfd_secret mapping. Guard
//     pages are PROT_NONE address space with no backing frames: never wiped,
//     never locked, never made accessible.
//   - inner is the page-rounded secret area in the middle. Wiping, mlock,
//     mprotect (seal/readonly) and every other madvise take inner and only
//     inner: wiping outer faults on the guards, and mprotecting it opens them.
//
// On the insecure heap fallback (stub platforms) there are no guards and
// outer and inner alias the same slice; the contract above still holds.
//
// The zero value (both fields nil) means "no allocation".
type secRegion struct {
	// outer is the full reservation including guard pages: the unmap target.
	outer []byte

	// inner is the page-rounded secret area. Wipe/lock/protect target ONLY.
	inner []byte
}

// hiddenBytes is a slice of a secret allocation in the form a SecureBuffer or
// SecureArena keeps it in: an address and a length. Reflection stops at an
// unsafe.Pointer, but follows a []byte even through unexported fields. With
// slices in the state, reflect.DeepEqual on two buffers with equal contents
// went on to read a guard page, which ends the process, as fmt did for a
// buffer held by value under a verb that does not fit it.
//
// It stays a pointer, not a uintptr: on the insecure heap fallback it is what
// keeps the memory reachable.
type hiddenBytes struct {
	p unsafe.Pointer
	n int
}

func hideBytes(b []byte) hiddenBytes {
	//nolint:gosec // G103: the address is only kept, for bytes to turn back.
	return hiddenBytes{p: unsafe.Pointer(unsafe.SliceData(b)), n: len(b)}
}

// bytes returns the slice, its capacity clamped to its length. Nil for the zero
// value, and only for it: a slice truncated to nothing is empty, not nil.
func (h hiddenBytes) bytes() []byte {
	//nolint:gosec // G103: p and n are the slice hideBytes was given.
	return unsafe.Slice((*byte)(h.p), h.n)
}

// hiddenRegion is a secRegion held as hiddenBytes. The janitor and the seal
// keyring keep plain secRegions: no exported type leads to them.
type hiddenRegion struct{ outer, inner hiddenBytes }

func hideRegion(r secRegion) hiddenRegion {
	return hiddenRegion{outer: hideBytes(r.outer), inner: hideBytes(r.inner)}
}

func (h hiddenRegion) region() secRegion {
	return secRegion{outer: h.outer.bytes(), inner: h.inner.bytes()}
}
