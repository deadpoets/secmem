package secmemcrypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"testing"

	"github.com/deadpoets/secmem"
)

// sharedKeyCopy runs decapsulate on ct and returns a copy of the shared key.
func sharedKeyCopy(t *testing.T, decapsulate func([]byte) (*secmem.SecureBuffer, error), ct []byte) []byte {
	t.Helper()
	ss, err := decapsulate(ct)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Decapsulate: %v", err)
	}
	defer ss.Destroy()
	var got []byte
	if err := ss.WithBytesErr(func(b []byte) error {
		got = bytes.Clone(b) //nolint:secmem-lint // test egress of a throwaway shared key, to compare it
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// mlkemKey is what the two key types have in common.
type mlkemKey interface {
	EncapsulationKeyBytes() ([]byte, error)
	Decapsulate([]byte) (*secmem.SecureBuffer, error)
	Destroy() error
}

// TestMLKEM_MatchesStandardLibrary holds internal/mlkem, which is a modified
// copy, to the code it was copied from: over a deterministic stream of seeds,
// the encapsulation key, the shared key of a valid ciphertext, and the
// implicit-rejection keys of a corrupted ciphertext and of a random one are
// crypto/mlkem's, byte for byte. The rejection cases matter most: a wrong one
// is invisible in use, and is what the scheme's security rests on.
func TestMLKEM_MatchesStandardLibrary(t *testing.T) {
	t.Parallel()
	type theirs struct {
		ek     []byte
		encaps func(m []byte) (shared, ct []byte, err error)
		decaps func(ct []byte) ([]byte, error)
	}
	for _, set := range []struct {
		name   string
		ctSize int
		ours   func(*secmem.SecureBuffer) (mlkemKey, error)
		theirs func(seed []byte) (theirs, error)
	}{
		{
			"ML-KEM-768", mlkem.CiphertextSize768,
			func(b *secmem.SecureBuffer) (mlkemKey, error) { return NewMLKEM768Key(b) },
			func(seed []byte) (theirs, error) {
				dk, err := mlkem.NewDecapsulationKey768(seed)
				if err != nil {
					return theirs{}, err
				}
				ek := dk.EncapsulationKey()
				return theirs{ek.Bytes(), func(m []byte) ([]byte, []byte, error) { return mlkemtest.Encapsulate768(ek, m) }, dk.Decapsulate}, nil
			},
		},
		{
			"ML-KEM-1024", mlkem.CiphertextSize1024,
			func(b *secmem.SecureBuffer) (mlkemKey, error) { return NewMLKEM1024Key(b) },
			func(seed []byte) (theirs, error) {
				dk, err := mlkem.NewDecapsulationKey1024(seed)
				if err != nil {
					return theirs{}, err
				}
				ek := dk.EncapsulationKey()
				return theirs{ek.Bytes(), func(m []byte) ([]byte, []byte, error) { return mlkemtest.Encapsulate1024(ek, m) }, dk.Decapsulate}, nil
			},
		},
	} {
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			s := sha3.NewSHAKE128()
			seed, m := make([]byte, mlkem.SeedSize), make([]byte, 32)
			random := make([]byte, set.ctSize)
			for i := range 100 {
				_, _ = s.Read(seed)
				_, _ = s.Read(m)
				_, _ = s.Read(random)

				std, err := set.theirs(seed)
				if err != nil {
					t.Fatal(err)
				}
				buf := mustBuffer(t, bytes.Clone(seed))
				k, err := set.ours(buf)
				if err != nil {
					_ = buf.Destroy()
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				defer k.Destroy()
				ek, err := k.EncapsulationKeyBytes()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(ek, std.ek) {
					t.Fatalf("seed %d: encapsulation key differs from crypto/mlkem's", i)
				}
				sent, ct, err := std.encaps(m)
				if err != nil {
					t.Fatal(err)
				}
				if got := sharedKeyCopy(t, k.Decapsulate, ct); !bytes.Equal(got, sent) {
					t.Fatalf("seed %d: the shared key is not the sender's", i)
				}
				// One flipped bit, at a position that walks over the whole
				// ciphertext, both the u part and the v part at its end.
				bad := bytes.Clone(ct)
				at := (i * 997) % (len(bad) * 8)
				if i%4 == 3 {
					at = len(bad)*8 - 1 - i
				}
				bad[at/8] ^= 1 << (at % 8)
				for name, c := range map[string][]byte{"corrupted": bad, "random": random} {
					want, err := std.decaps(c)
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(want, sent) {
						t.Fatalf("seed %d: crypto/mlkem accepted a %s ciphertext", i, name)
					}
					if got := sharedKeyCopy(t, k.Decapsulate, c); !bytes.Equal(got, want) {
						t.Fatalf("seed %d: the rejection key for a %s ciphertext differs from crypto/mlkem's", i, name)
					}
				}
				if i == 0 {
					rejectsEveryByte(t, k, ct, sent, std.decaps)
				}
				_ = k.Destroy()
			}
		})
	}
}

// rejectsEveryByte changes one byte of a valid ciphertext at a time, every
// position in turn. The least significant bit of a compressed coefficient
// rarely changes the message it decrypts to, so what rejects such a ciphertext
// is that one byte of the comparison with the re-encryption: a comparison that
// skipped it would accept a forged ciphertext.
func rejectsEveryByte(t *testing.T, k mlkemKey, ct, sent []byte, std func([]byte) ([]byte, error)) {
	t.Helper()
	for i := range ct {
		ct[i] ^= 1
		want, err := std(ct)
		if err != nil {
			t.Fatal(err)
		}
		got := sharedKeyCopy(t, k.Decapsulate, ct)
		if bytes.Equal(got, sent) {
			t.Fatalf("a ciphertext changed at byte %d was accepted", i)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("the rejection key for a ciphertext changed at byte %d differs from crypto/mlkem's", i)
		}
		ct[i] ^= 1
	}
}
