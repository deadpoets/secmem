//go:build !race

// The stack ML-KEM-1024 uses, measured with the probes in heldstack_test.go.

package secmemcrypto

import (
	"testing"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

func mlkem1024StackInputs() (seed *[kem.SeedSize]byte, ct *[kem.CiphertextSize1024]byte) {
	seed, ct = new([kem.SeedSize]byte), new([kem.CiphertextSize1024]byte)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	for i := range ct {
		ct[i] = byte(i * 7)
	}
	return seed, ct
}

// TestMLKEM1024_StackDepthWithinBand measures how far below their caller key
// expansion and decapsulation write, and fails when either no longer fits in
// wideStackBand with TestMLDSASign_StackDepthWithinBand's margin.
func TestMLKEM1024_StackDepthWithinBand(t *testing.T) {
	const margin = 12 << 10
	seed, ct := mlkem1024StackInputs()
	var shared [kem.SharedKeySize]byte
	ek := make([]byte, 0, kem.EncapsulationKeySize1024)
	_, decap := stackProbe(t, func() { mlkem1024Decapsulate(&shared, seed, ct) })
	_, expand := stackProbe(t, func() { mlkem1024Public(ek, seed) })
	t.Logf("decapsulation reaches %d bytes (%.1f KiB), expansion %d (%.1f KiB); band %d KiB",
		decap, float64(decap)/1024, expand, float64(expand)/1024, wideStackBand>>10)
	if decap == 0 || expand == 0 {
		t.Fatal("the probe saw no stack use: it is not measuring")
	}
	if deepest := max(decap, expand); deepest+margin > wideStackBand {
		t.Fatalf("ML-KEM-1024 writes %d bytes of stack below its caller; wideStackBand (%d) must cover it with a %d-byte margin", deepest, wideStackBand, margin)
	}
}

// TestMLKEM1024_LeavesNoStackResidue runs construction and Decapsulate's work
// and reads the dead stack below: every byte down to wideStackBand must be
// zero or untouched. Both run without the Scrub window runHeld adds, whose own
// 32 KiB band would only just cover this work and hide a missing wipe here.
// The control is the same work with no wipe at all, which must leave
// something, or the scan is blind.
func TestMLKEM1024_LeavesNoStackResidue(t *testing.T) {
	seed, ct := mlkem1024StackInputs()
	k := mlkem1024FromSeed(t, seed[:])
	out, err := secmem.NewEmptyBuffer(kem.SharedKeySize)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer out.Destroy()
	var shared [kem.SharedKeySize]byte
	ek := make([]byte, 0, kem.EncapsulationKeySize1024)
	for _, tc := range []struct {
		name        string
		bare, wiped func() error
	}{
		{
			"decapsulation",
			func() error { mlkem1024Decapsulate(&shared, seed, ct); return nil },
			func() error { return k.decapsulateInto(out, ct[:]) },
		},
		{
			"construction",
			func() error { mlkem1024Public(ek, seed); return nil },
			func() error {
				return k.seedBuf.WithBytesErr(func(s []byte) error {
					mlkem1024PublicHere(ek, (*[kem.SeedSize]byte)(s))
					return nil
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(fn func() error) (left int, where string) {
				for range 4 {
					snap, _ := stackProbe(t, func() {
						if err := fn(); err != nil {
							t.Error(err)
						}
					})
					if n := deepResidue(snap); n > left {
						left, where = n, residueWhere(snap)
					}
				}
				return left, where
			}
			control, _ := run(tc.bare)
			left, where := run(tc.wiped)
			t.Logf("%d bytes left on the dead stack; %d with no wipe", left, control)
			if left > 0 {
				t.Errorf("%d non-zero bytes left on the dead stack, at (depth below the probe: bytes) %s", left, where)
			}
			if control == 0 {
				t.Error("with no wipe the work left nothing: this scan is blind")
			}
		})
	}
}
