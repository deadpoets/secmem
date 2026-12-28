package secmem

import (
	"errors"
	"io"
	"testing"
)

// readerThen returns its data together with io.EOF, after running then: the
// state of the buffer changes while ReadFrom reads.
type readerThen struct {
	data string
	then func()
}

func (r *readerThen) Read(p []byte) (int, error) {
	r.then()
	return copy(p, r.data), io.EOF
}

// TestReadFrom_CountsWhatItTook: when the buffer refuses the bytes after they
// were read, the count says that the source has been used. With a count of 0 a
// caller can repeat the call on the empty source, which succeeds and keeps the
// old secret.
func TestReadFrom_CountsWhatItTook(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		then func(*SecureBuffer) error
		want error
	}{
		{"destroyed", (*SecureBuffer).Destroy, ErrDestroyed},
		{"sealed", (*SecureBuffer).Seal, ErrSealed},
		{"read-only", (*SecureBuffer).ReadOnly, ErrReadOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			buf, err := NewEmptyBuffer(8)
			if err != nil {
				t.Skipf("NewEmptyBuffer: %v", err)
			}
			defer func() { _ = buf.Destroy() }()
			n, err := buf.ReadFrom(&readerThen{data: "newkey", then: func() {
				if err := tc.then(buf); err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
			}})
			if n != 6 || !errors.Is(err, tc.want) {
				t.Errorf("ReadFrom = %d, %v; want 6 and %v", n, err, tc.want)
			}
		})
	}
}
