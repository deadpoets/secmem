//go:build go1.27

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"testing"

	"github.com/deadpoets/secmem"
)

// TestMLDSACapabilities_WeakerBuffer: the seed's buffer is the caller's and the
// expanded key's is the signer's, so an option can reach either alone. The
// signer reports the weakness whichever of the two has it.
func TestMLDSACapabilities_WeakerBuffer(t *testing.T) {
	mldsaBudget()
	weak := secmem.WithUnauthenticatedSeal()
	for _, tc := range []struct {
		name string
		seed []secmem.Option
		key  []secmem.Option
		want bool
	}{
		{"neither", nil, nil, false},
		{"seed", []secmem.Option{weak}, nil, true},
		{"expanded key", nil, []secmem.Option{weak}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed, err := secmem.NewBuffer(bytes.Repeat([]byte{0x3c}, mldsa.PrivateKeySize), tc.seed...)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer seed.Destroy()
			s, err := NewMLDSASigner(mldsa.MLDSA44(), seed, BufferOptions(tc.key...))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer s.Destroy()
			if got := s.Capabilities(); got.UnauthenticatedSeal != tc.want || !got.GuardPages {
				t.Errorf("%+v, want UnauthenticatedSeal %v and guard pages", got, tc.want)
			}
		})
	}
}
