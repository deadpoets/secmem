package secmemcrypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"errors"
	"sync"
	"testing"

	"github.com/deadpoets/secmem"
)

// mlkem1024FromSeed builds a key from a copy of seed.
func mlkem1024FromSeed(t *testing.T, seed []byte) *MLKEM1024Key {
	t.Helper()
	buf, err := secmem.NewBuffer(bytes.Clone(seed))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	k, err := NewMLKEM1024Key(buf)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewMLKEM1024Key: %v", err)
	}
	t.Cleanup(func() { _ = k.Destroy() })
	return k
}

// mlkem1024Shared decapsulates ct and returns a copy of the shared key.
func mlkem1024Shared(t *testing.T, k *MLKEM1024Key, ct []byte) []byte {
	t.Helper()
	ss, err := k.Decapsulate(ct)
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

// TestMLKEM1024_MatchesStandardLibrary holds internal/mlkem, which is a
// modified copy, to the code it was copied from: over a deterministic stream
// of seeds, the encapsulation key, the shared key of a valid ciphertext, and
// the implicit-rejection keys of a corrupted ciphertext and of a random one
// are crypto/mlkem's, byte for byte. The rejection cases matter most: a wrong
// one is invisible in use, and is what the scheme's security rests on.
func TestMLKEM1024_MatchesStandardLibrary(t *testing.T) {
	t.Parallel()
	s := sha3.NewSHAKE128()
	seed, m := make([]byte, mlkem.SeedSize), make([]byte, 32)
	random := make([]byte, mlkem.CiphertextSize1024)
	for i := range 100 {
		_, _ = s.Read(seed)
		_, _ = s.Read(m)
		_, _ = s.Read(random)

		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			t.Fatal(err)
		}
		k := mlkem1024FromSeed(t, seed)
		ek, err := k.EncapsulationKeyBytes()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ek, dk.EncapsulationKey().Bytes()) {
			t.Fatalf("seed %d: encapsulation key differs from crypto/mlkem's", i)
		}
		sent, ct, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), m)
		if err != nil {
			t.Fatal(err)
		}
		if got := mlkem1024Shared(t, k, ct); !bytes.Equal(got, sent) {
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
			want, err := dk.Decapsulate(c)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(want, sent) {
				t.Fatalf("seed %d: crypto/mlkem accepted a %s ciphertext", i, name)
			}
			if got := mlkem1024Shared(t, k, c); !bytes.Equal(got, want) {
				t.Fatalf("seed %d: the rejection key for a %s ciphertext differs from crypto/mlkem's", i, name)
			}
		}
		_ = k.Destroy()
	}
}

// TestMLKEM1024_RoundTrip: a generated key recovers what a peer encapsulated
// to it, and so does the key rebuilt from its seed.
func TestMLKEM1024_RoundTrip(t *testing.T) {
	t.Parallel()
	k, err := GenerateMLKEM1024Key()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLKEM1024Key: %v", err)
	}
	defer k.Destroy()
	ek, err := k.EncapsulationKeyBytes()
	if err != nil || len(ek) != mlkem.EncapsulationKeySize1024 {
		t.Fatalf("EncapsulationKeyBytes = %d bytes, %v; want %d", len(ek), err, mlkem.EncapsulationKeySize1024)
	}
	ct, sent, err := Encapsulate1024(ek)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Encapsulate1024: %v", err)
	}
	defer sent.Destroy()
	if len(ct) != mlkem.CiphertextSize1024 {
		t.Fatalf("ciphertext is %d bytes, want %d", len(ct), mlkem.CiphertextSize1024)
	}
	if eq, err := sent.ConstantTimeEqual(mlkem1024Shared(t, k, ct)); err != nil || !eq {
		t.Errorf("sender and receiver disagree (equal=%v, err=%v)", eq, err)
	}

	// A key rebuilt from the seed WithSeed lends is the same key, and two
	// generated keys are not.
	var seed []byte
	if err := k.WithSeed(func(s []byte) error {
		seed = bytes.Clone(s) //nolint:secmem-lint // test persists the seed to verify reload
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	restored := mlkem1024FromSeed(t, seed)
	if eq, err := sent.ConstantTimeEqual(mlkem1024Shared(t, restored, ct)); err != nil || !eq {
		t.Errorf("the restored key does not recover the shared key (equal=%v, err=%v)", eq, err)
	}
	other, err := GenerateMLKEM1024Key()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer other.Destroy()
	if otherEK, _ := other.EncapsulationKeyBytes(); bytes.Equal(otherEK, ek) {
		t.Error("two generated keys are the same")
	}
}

func TestMLKEM1024_BadInputs(t *testing.T) {
	t.Parallel()
	if _, err := NewMLKEM1024Key(nil); err == nil {
		t.Error("nil buffer: no error")
	}
	short, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer short.Destroy()
	if _, err := NewMLKEM1024Key(short); !errors.Is(err, ErrBadSeedLength) {
		t.Errorf("32-byte seed: %v, want ErrBadSeedLength", err)
	}
	if short.IsDestroyed() {
		t.Error("ownership transferred on failure")
	}
	_ = short.Destroy()
	if _, err := NewMLKEM1024Key(short); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("destroyed buffer: %v, want ErrDestroyed", err)
	}

	k := mlkem1024FromSeed(t, make([]byte, mlkem.SeedSize))
	for _, n := range []int{0, 10, mlkem.CiphertextSize768, mlkem.CiphertextSize1024 - 1, mlkem.CiphertextSize1024 + 1} {
		if ss, err := k.Decapsulate(make([]byte, n)); err == nil || ss != nil {
			t.Errorf("a %d-byte ciphertext: %v, %v; want an error", n, ss, err)
		}
	}
	for _, n := range []int{0, 10, mlkem.EncapsulationKeySize768} {
		if _, _, err := Encapsulate1024(make([]byte, n)); err == nil {
			t.Errorf("Encapsulate1024 accepted a %d-byte key", n)
		}
	}
	if _, _, err := Encapsulate1024(bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize1024)); err == nil {
		t.Error("Encapsulate1024 accepted a key with unreduced coefficients")
	}
}

func TestMLKEM1024_NilDestroyedAndSealed(t *testing.T) {
	t.Parallel()
	ct := make([]byte, mlkem.CiphertextSize1024)
	expect := func(when string, k *MLKEM1024Key, want error) {
		t.Helper()
		if ss, err := k.Decapsulate(ct); !errors.Is(err, want) || ss != nil {
			t.Errorf("%s: Decapsulate = %v, %v; want %v", when, ss, err, want)
		}
		if err := k.WithSeed(func([]byte) error { return nil }); !errors.Is(err, want) {
			t.Errorf("%s: WithSeed = %v, want %v", when, err, want)
		}
	}
	var none *MLKEM1024Key
	expect("nil", none, secmem.ErrDestroyed)
	if _, err := none.EncapsulationKeyBytes(); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("nil: EncapsulationKeyBytes = %v", err)
	}
	if err := none.Destroy(); err != nil {
		t.Errorf("nil: Destroy = %v", err)
	}

	seed, err := secmem.NewEmptyBuffer(mlkem.SeedSize) // all-zero is a valid seed
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	k, err := NewMLKEM1024Key(seed)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	ek, _ := k.EncapsulationKeyBytes()

	if err := seed.Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	expect("sealed", k, secmem.ErrSealed)
	if _, err := NewMLKEM1024Key(seed); !errors.Is(err, secmem.ErrSealed) {
		t.Errorf("NewMLKEM1024Key(sealed) = %v, want ErrSealed", err)
	}
	if err := seed.Unseal(); err != nil {
		t.Fatal(err)
	}
	mlkem1024Shared(t, k, ct)

	if err := errors.Join(k.Destroy(), k.Destroy()); err != nil {
		t.Errorf("Destroy twice: %v", err)
	}
	expect("destroyed", k, secmem.ErrDestroyed)
	after, err := k.EncapsulationKeyBytes()
	if err != nil || !bytes.Equal(after, ek) {
		t.Errorf("EncapsulationKeyBytes after Destroy: %v, want the cached key", err)
	}
	after[0] ^= 1
	if again, _ := k.EncapsulationKeyBytes(); !bytes.Equal(again, ek) {
		t.Error("EncapsulationKeyBytes returned an alias of its cache")
	}
}

// TestMLKEM1024_ConcurrentDecapsulate: decapsulations of one key at once each
// have their own stack and agree.
func TestMLKEM1024_ConcurrentDecapsulate(t *testing.T) {
	t.Parallel()
	k := mlkem1024FromSeed(t, make([]byte, mlkem.SeedSize))
	ct := make([]byte, mlkem.CiphertextSize1024)
	want := mlkem1024Shared(t, k, ct)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 8 {
				ss, err := k.Decapsulate(ct)
				if err != nil {
					if !errors.Is(err, secmem.ErrNoSecureMemory) {
						t.Error(err)
					}
					return
				}
				if eq, err := ss.ConstantTimeEqual(want); err != nil || !eq {
					t.Errorf("a concurrent decapsulation disagreed (equal=%v, err=%v)", eq, err)
				}
				_ = ss.Destroy()
			}
		})
	}
	wg.Wait()
}
