package secmemcrypto

import (
	"testing"

	"filippo.io/edwards25519"
)

func TestWipeEd25519Scalar_ZeroesValue(t *testing.T) {
	t.Parallel()
	nonZero := make([]byte, 64)
	for i := range nonZero {
		nonZero[i] = byte(i + 1)
	}
	s, err := edwards25519.NewScalar().SetUniformBytes(nonZero)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("SetUniformBytes: %v", err)
	}
	zeroScalar := edwards25519.NewScalar()
	if s.Equal(zeroScalar) == 1 {
		t.Fatal("scalar is already zero before wipeEd25519Scalar")
	}

	wipeEd25519Scalar(s)
	if s.Equal(zeroScalar) != 1 {
		t.Error("wipeEd25519Scalar did not zero the scalar")
	}
}

func TestWipeEd25519Scalar_NilSafe(t *testing.T) {
	t.Parallel()
	wipeEd25519Scalar(nil) // must not panic
}
