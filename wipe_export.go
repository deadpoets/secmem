package secmem

// SecureWipe zeroes the bytes of b with the routine Destroy uses: a store the
// compiler cannot elide, followed by a cache-line flush on amd64 and arm64 (see
// [Capabilities.FlushedWipe]). An empty b is a no-op.
//
// Use it for transient secret intermediates that are not held in a
// [SecureBuffer]. It wipes exactly b[:len(b)] and nothing else: not the rest of
// b's capacity, not a smaller array an append left behind, not a stack the
// runtime moved, and not any other copy of the data.
func SecureWipe(b []byte) {
	secureWipeSlice(b)
}
