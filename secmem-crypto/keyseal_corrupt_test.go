//go:build unix || windows

package secmemcrypto

import (
	"errors"
	"os"
	"testing"
	"unsafe"

	"github.com/deadpoets/secmem"
)

// TestKeySeal_ChangedWhileSealed flips one bit of a sealed key behind the
// library's back, as a memory error would. Unseal must say so, the key must
// stay sealed as a whole, and once the bit is flipped back it must work.
func TestKeySeal_ChangedWhileSealed(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			k, buf := c.newKey(t)
			bufs := []*secmem.SecureBuffer{buf}
			if c.others != nil {
				bufs = append(bufs, c.others(k)...)
			}
			for i, target := range bufs {
				var view []byte
				// Kept past the borrow on purpose: the test changes the
				// sealed bytes through it.
				if err := target.WithBytesErr(func(b []byte) error { view = b; return nil }); err != nil { //nolint:secmem-lint // see above
					t.Fatal(err)
				}
				page := uintptr(os.Getpagesize())
				p := unsafe.Pointer(unsafe.SliceData(view))
				flip := func() {
					pageStart := unsafe.Slice((*byte)(unsafe.Add(p, -int(uintptr(p)%page))), int(page))
					if err := setPageAccess(pageStart, true); err != nil {
						t.Skipf("cannot open the sealed page: %v", err)
					}
					view[0] ^= 1
					if err := setPageAccess(pageStart, false); err != nil {
						t.Fatal(err)
					}
				}
				sealSteps(t, k.Seal)
				flip()
				for range 2 {
					if err := k.Unseal(); !errors.Is(err, secmem.ErrIntegrity) {
						t.Errorf("buffer %d: Unseal of a changed key: %v, want ErrIntegrity", i, err)
					}
				}
				for j, b := range bufs {
					if !b.IsSealed() {
						t.Errorf("buffer %d changed: buffer %d is open after the failed Unseal", i, j)
					}
				}
				for name, use := range c.private {
					if err := use(k); !errors.Is(err, secmem.ErrSealed) {
						t.Errorf("%s with a changed key: %v, want ErrSealed", name, err)
					}
				}
				flip()
				sealSteps(t, k.Unseal)
				for name, use := range c.private {
					if err := use(k); err != nil {
						t.Errorf("%s after the bit was put back: %v", name, err)
					}
				}
			}
		})
	}
}
