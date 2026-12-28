package secmem

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestCopyIn_StoresNothingThatDoesNotFit: a source longer than the room behind
// dstOffset is refused whole. Storing the part that fits, with a nil error,
// would leave half a key in the buffer that nothing but the count tells apart
// from the key.
func TestCopyIn_StoresNothingThatDoesNotFit(t *testing.T) {
	t.Parallel()
	for _, mode := range []struct {
		name string
		opts []Option
	}{
		{"ordinary", nil},
		{"closed at rest", []Option{WithClosedAtRest()}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			before := []byte("0123456789abcdef")
			buf, err := NewEmptyBuffer(20, mode.opts...)
			if err != nil {
				t.Skipf("NewEmptyBuffer: %v", err)
			}
			defer func() { _ = buf.Destroy() }()
			// Truncate, so that Len and not the allocation is the bound.
			if err := buf.Truncate(len(before)); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("Truncate: %v", err)
			}
			if n, err := buf.CopyIn(before, 0); err != nil || n != len(before) {
				skipIfLockRefused(t, err)
				t.Fatalf("CopyIn of exactly Len bytes = %d, %v", n, err)
			}

			for _, tc := range []struct {
				srcLen, offset int
				sizes          []string
			}{
				{17, 0, []string{"17 bytes", "only 16 fit"}},
				{32, 0, []string{"32 bytes", "only 16 fit"}},
				{2, 15, []string{"2 bytes", "only 1 fit"}},
				{8, 9, []string{"8 bytes", "only 7 fit"}},
			} {
				n, err := buf.CopyIn(bytes.Repeat([]byte("Z"), tc.srcLen), tc.offset)
				if n != 0 || !errors.Is(err, io.ErrShortBuffer) {
					skipIfLockRefused(t, err)
					t.Errorf("CopyIn of %d bytes at %d = %d, %v; want 0 and io.ErrShortBuffer", tc.srcLen, tc.offset, n, err)
					continue
				}
				for _, want := range tc.sizes {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the error does not say %q: %v", want, err)
					}
				}
				if strings.Contains(err.Error(), "Z") {
					t.Errorf("the error contains bytes of the source: %v", err)
				}
				same, err := buf.ConstantTimeEqual(before)
				if err != nil || !same {
					skipIfLockRefused(t, err)
					t.Errorf("a refused CopyIn of %d bytes at %d changed the buffer (%v)", tc.srcLen, tc.offset, err)
				}
			}

			// An offset outside the buffer is another mistake and another error.
			if _, err := buf.CopyIn(make([]byte, 32), 16); err == nil || errors.Is(err, io.ErrShortBuffer) {
				t.Errorf("CopyIn at offset Len: %v, want the out-of-range error", err)
			}
			// What fits is stored, up to the last byte.
			if n, err := buf.CopyIn([]byte("YY"), 14); err != nil || n != 2 {
				skipIfLockRefused(t, err)
				t.Errorf("CopyIn of 2 bytes at 14 = %d, %v", n, err)
			}
		})
	}
}
