// region.go defines secRegion, the typed handle for one guarded secret
// allocation. It exists to make the guard-page layout impossible to misuse:
// with guard pages, "the memory you wipe/lock/protect" and "the memory you
// unmap" are DIFFERENT ranges, and passing the wrong one to the wrong syscall
// is not a style problem — it is a fault (wiping PROT_NONE guards), a leak
// (unmapping only the middle), or a quota bug (mlocking the guards).
// Threading two bare []byte values through every call site invites exactly
// that mistake; a struct with named, documented fields does not.

package secmem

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
