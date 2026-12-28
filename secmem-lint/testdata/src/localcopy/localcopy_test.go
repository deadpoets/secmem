package localcopy

import "github.com/deadpoets/secmem"

// readBack is what tests do; default mode leaves test files alone.
func readBack(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		got := append([]byte(nil), p...) // ok in default mode
		_ = got
	})
}
