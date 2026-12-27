package copyout

import "github.com/deadpoets/secmem"

// readBack is what tests do; default mode leaves test files alone.
func readBack(buf *secmem.SecureBuffer) []byte {
	got := make([]byte, 32)
	_, _ = buf.CopyOut(got, 0) // ok in default mode
	return got
}
