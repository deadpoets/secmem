package copyoutstrict

import "github.com/deadpoets/secmem"

// readBack is what tests do; default mode leaves test files alone, strict mode does not.
func readBack(buf *secmem.SecureBuffer) []byte {
	got := make([]byte, 32)
	_, _ = buf.CopyOut(got, 0) // want `CopyOut copies the secret into got,`
	return got
}

func appendBack(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		got := append([]byte(nil), p...) // want `append\(\) copies borrowed secret bytes into got,`
		_ = got
	})
}
