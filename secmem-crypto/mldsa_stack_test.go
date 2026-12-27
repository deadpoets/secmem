//go:build go1.27 && !race

// The stack ML-DSA uses, measured with the probes in heldstack_test.go: how
// deep the standard library's sign reaches below its caller, and what it
// leaves there.

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"testing"
	"unsafe"

	keygen "github.com/deadpoets/secmem/secmem-crypto/internal/mldsa"
)

func mldsaProbeSigner(t *testing.T, params mldsa.Parameters) (*MLDSASigner, []byte) {
	t.Helper()
	mldsaBudget()
	k, err := GenerateMLDSASigner(params)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	t.Cleanup(func() { _ = k.Destroy() })
	var seed []byte
	if err := k.WithSeed(func(s []byte) error {
		seed = bytes.Clone(s) //nolint:secmem-lint // test egress of a throwaway key, to rebuild it outside the buffer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return k, seed
}

// bareSign is the standard library's sign on the key in the buffer, with
// none of this package's stack hygiene: the thing wideStackBand is sized
// against.
func bareSign(t *testing.T, k *MLDSASigner, msg []byte) {
	if err := k.keyBuf.WithBytesErr(func(region []byte) error {
		sk, err := mldsaRegionKey(region)
		if err != nil {
			return err
		}
		_, err = sk.Sign(nil, msg, nil)
		return err
	}); err != nil {
		t.Error(err)
	}
}

// TestMLDSASign_StackDepthWithinBand measures how far below its caller the
// standard library's ML-DSA sign and key expansion write, for every
// parameter set, and fails when either no longer fits in wideStackBand
// with a margin for the frames between the probe and the band's own call
// and for an asynchronous preemption's register save. A new toolchain that
// deepens either lands here, not in a residue scan.
func TestMLDSASign_StackDepthWithinBand(t *testing.T) {
	const margin = 12 << 10
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			k, seed := mldsaProbeSigner(t, params)
			maxSign := 0
			for i := range 16 {
				_, d := stackProbe(t, func() { bareSign(t, k, []byte{byte(i)}) })
				maxSign = max(maxSign, d)
			}
			_, expand := stackProbe(t, func() {
				if _, err := mldsa.NewPrivateKey(params, seed); err != nil {
					t.Error(err)
				}
			})
			t.Logf("%s: sign reaches %d bytes (%.1f KiB), expansion %d bytes (%.1f KiB); band %d KiB",
				params, maxSign, float64(maxSign)/1024, expand, float64(expand)/1024, wideStackBand>>10)
			if maxSign == 0 || expand == 0 {
				t.Fatal("the probe saw no stack use: it is not measuring")
			}
			if maxSign+margin > wideStackBand || expand+margin > wideStackBand {
				t.Fatalf("ML-DSA now writes %d bytes of stack below its caller; wideStackBand (%d) must cover it with a %d-byte margin", max(maxSign, expand), wideStackBand, margin)
			}
		})
	}
}

// TestMLDSASign_LeavesNoStackResidue signs with the body of MLDSASigner.Sign and then
// reads the dead stack below: every byte the signature's frames used, down
// to wideStackBand, must be zero (or still the paint, where nothing went).
// That covers the per-signature secrets, which no pattern could name — the
// masking vector y, from which one signature gives s1 away, c·s1, c·s2, w
// and the nonce state — and the key's own words. It runs without the Scrub
// window runHeld adds: Scrub may put the work below empty frames of its own
// (scrub_hold.go in the core), out of this scan's reach. The control is the
// standard library's sign with no wipe at all, which must leave something, or
// the scan is blind.
func TestMLDSASign_LeavesNoStackResidue(t *testing.T) {
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			k, _ := mldsaProbeSigner(t, params)

			var control int
			for i := range 4 {
				snap, _ := stackProbe(t, func() {
					bareSign(t, k, []byte{byte(i)})
				})
				control = max(control, deepResidue(snap))
			}

			var left int
			var where string
			for i := range 8 {
				snap, _ := stackProbe(t, func() {
					// The body of Sign, on this goroutine: Sign itself runs
					// it on another, whose stack no probe here could read.
					if _, err := k.signHere([]byte{byte(i)}, nil); err != nil {
						t.Error(err)
					}
				})
				if n := deepResidue(snap); n > left {
					left, where = n, residueWhere(snap)
				}
			}
			if where != "" {
				t.Logf("%s: left at (depth below the probe: bytes) %s", params, where)
			}
			t.Logf("%s: %d bytes left on the dead stack after Sign; %d with no wipe", params, left, control)
			if left > 0 {
				t.Errorf("%s: MLDSASigner.Sign left %d non-zero bytes on the dead stack between %d and %d bytes below its caller", params, left, probeSkip, wideStackBand)
			}
			if control == 0 {
				t.Errorf("%s: with no wipe the sign left nothing: this scan is blind", params)
			}
		})
	}
}

// TestMLDSACheckExpanded_LeavesNoStackResidue is the same scan over the
// comparison ParsePrivateKey makes when a file holds the seed and the expanded
// key: it takes each secret polynomial out of the key onto the stack.
func TestMLDSACheckExpanded_LeavesNoStackResidue(t *testing.T) {
	for _, name := range []string{"mldsa44-both", "mldsa65-both", "mldsa87-both"} {
		t.Run(name, func(t *testing.T) {
			data, _ := mldsaFixture(t, name)
			_, expanded := mldsaBothOf(t, name)
			s, err := ParsePrivateKey(data)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer s.Destroy()
			check := func(f func(region []byte) error) (int, string) {
				snap, _ := stackProbe(t, func() {
					if err := s.(*MLDSASigner).keyBuf.WithBytesErr(f); err != nil {
						t.Error(err)
					}
				})
				return deepResidue(snap), residueWhere(snap)
			}
			control, _ := check(func(region []byte) error {
				if !(*keygen.PrivateKey)(unsafe.Pointer(unsafe.SliceData(region))).MatchesExpanded(expanded) {
					t.Error("the fixture does not match")
				}
				return nil
			})
			if control == 0 {
				t.Error("with no wipe the comparison left nothing: this scan is blind")
			}
			if left, where := check(func(region []byte) error { return checkExpandedHere(region, expanded) }); left > 0 {
				t.Errorf("%d bytes left on the dead stack (%d with no wipe) at %s", left, control, where)
			}
		})
	}
}
