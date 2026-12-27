//go:build !race

// The stack ML-KEM uses, measured with the probes in heldstack_test.go.

package secmemcrypto

import (
	"errors"
	"fmt"
	"testing"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

var mlkemSets = map[string]*mlkemSet{"ML-KEM-768": &mlkem768, "ML-KEM-1024": &mlkem1024}

func mlkemStackInputs(p *mlkemSet) (seed *[kem.SeedSize]byte, ct []byte) {
	seed, ct = new([kem.SeedSize]byte), make([]byte, p.ctSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	for i := range ct {
		ct[i] = byte(i * 7)
	}
	return seed, ct
}

// TestMLKEM_StackDepthWithinBand measures how far below their caller key
// expansion, decapsulation and the comparison with a file's expanded key write,
// and fails when one no longer fits in
// wideStackBand with TestMLDSASign_StackDepthWithinBand's margin.
func TestMLKEM_StackDepthWithinBand(t *testing.T) {
	const margin = 12 << 10
	for name, p := range mlkemSets {
		seed, ct := mlkemStackInputs(p)
		var shared [kem.SharedKeySize]byte
		ek := make([]byte, 0, p.ekSize)
		_, decap := stackProbe(t, func() { p.decap(&shared, seed, ct) })
		_, expand := stackProbe(t, func() { p.expand(ek, seed) })
		_, match := stackProbe(t, func() { p.match(seed, make([]byte, p.dkSize)) })
		t.Logf("%s: decapsulation reaches %d bytes (%.1f KiB), expansion %d (%.1f KiB), comparison %d (%.1f KiB); band %d KiB",
			name, decap, float64(decap)/1024, expand, float64(expand)/1024, match, float64(match)/1024, wideStackBand>>10)
		if decap == 0 || expand == 0 || match == 0 {
			t.Fatal("the probe saw no stack use: it is not measuring")
		}
		if deepest := max(decap, expand, match); deepest+margin > wideStackBand {
			t.Fatalf("%s writes %d bytes of stack below its caller; wideStackBand (%d) must cover it with a %d-byte margin", name, deepest, wideStackBand, margin)
		}
	}
}

// TestMLKEM_LeavesNoStackResidue runs construction's, Decapsulate's and
// the file comparison's work and reads the dead stack below: every byte down to wideStackBand must be
// zero or untouched. All run without the Scrub window runHeld adds, whose own
// 32 KiB band would only just cover this work and hide a missing wipe here.
// The control is the same work with no wipe at all, which must leave
// something, or the scan is blind.
func TestMLKEM_LeavesNoStackResidue(t *testing.T) {
	for name, p := range mlkemSets {
		seed, ct := mlkemStackInputs(p)
		seedBuf := mustBuffer(t, append([]byte(nil), seed[:]...))
		defer seedBuf.Destroy()
		out, err := secmem.NewEmptyBuffer(kem.SharedKeySize)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		defer out.Destroy()
		var shared [kem.SharedKeySize]byte
		ek := make([]byte, 0, p.ekSize)
		dk := make([]byte, p.dkSize) // another key's: every byte is compared all the same
		for _, tc := range []struct {
			name        string
			bare, wiped func() error
		}{
			{
				"decapsulation",
				func() error { p.decap(&shared, seed, ct); return nil },
				func() error { return p.decapsulateInto(out, seedBuf, ct) },
			},
			{
				"construction",
				func() error { p.expand(ek, seed); return nil },
				func() error {
					return seedBuf.WithBytesErr(func(s []byte) error {
						p.expandWiped(ek, (*[kem.SeedSize]byte)(s))
						return nil
					})
				},
			},
			{
				"comparison",
				func() error { p.match(seed, dk); return nil },
				func() error {
					if err := p.checkExpandedHere(seedBuf, dk); !errors.Is(err, errMLKEMHalves) {
						return fmt.Errorf("a key of zeros matched: %w", err)
					}
					return nil
				},
			},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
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
}
