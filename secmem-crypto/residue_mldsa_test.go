//go:build go1.27 && (linux || windows) && (amd64 || arm64) && !race

// The ML-DSA residue scenarios, in a file of their own because crypto/mldsa
// exists only from Go 1.27 and the module still builds with Go 1.26.

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/deadpoets/secmem"
)

func init() {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		residueScenarios = append(residueScenarios, residueScenario{
			// The seed, and everything in the expanded key that gives the
			// key away: rho' (which regenerates s1 and s2), the signing
			// seed K, and every populated polynomial of s1, s2 and t0. In
			// go1.27 the per-signature secrets stay on the stack inside the
			// band Sign wipes, which TestMLDSASign_LeavesNoStackResidue
			// measures; this scan measures the heap and every other page.
			name: "MLDSASigner/" + params.String(), class: residueContained, heldStack: true,
			material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
				// One key in some hundreds has a polynomial that starts with
				// too little entropy to search for; draw another.
				for range 100 {
					seed := residueRandom(t, mldsa.PrivateKeySize)
					pats := mldsaResiduePatterns(t, params, seed)
					if _, err := residueWindows(pats); err == nil {
						return seed, nil, pats
					}
				}
				t.Fatal("no searchable key in 100 draws")
				return nil, nil, nil
			},
			victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
				s, err := NewMLDSASigner(params, buf)
				if err != nil {
					return nil, nil, err
				}
				op := func() error {
					_, err := s.Sign(nil, []byte(residueMessage), nil)
					return err
				}
				return op, s.Destroy, nil
			},
		})
	}
}

func init() {
	residueScenarios = append(residueScenarios, residueScenario{
		// The signer's scenario, sealed between signatures.
		name: "MLDSASigner/sealed-between-uses", class: residueContained, heldStack: true, nOps: 8,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			for range 100 { // as above
				seed := residueRandom(t, mldsa.PrivateKeySize)
				pats := mldsaResiduePatterns(t, mldsa.MLDSA65(), seed)
				if _, err := residueWindows(pats); err == nil {
					return seed, nil, pats
				}
			}
			t.Fatal("no searchable key in 100 draws")
			return nil, nil, nil
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			s, err := NewMLDSASigner(mldsa.MLDSA65(), buf)
			if err != nil {
				return nil, nil, err
			}
			return sealedBetween(s, func() error {
				_, err := s.Sign(nil, []byte(residueMessage), nil)
				return err
			})
		},
	})
}

func init() {
	residueScenarios = append(residueScenarios, residueScenario{
		// A file in openssl's default form: the seed and the expanded key. The
		// second is searched for as the file has it, K and then every packed
		// polynomial of s1, s2 and t0, besides what the signer scenarios hunt.
		name: "ParsePrivateKey/ML-DSA-65-PKCS8", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pemBytes, _ := mldsaFixture(t, "mldsa65-both")
			seed, expanded := mldsaBothOf(t, "mldsa65-both")
			pats := mldsaResiduePatterns(t, mldsa.MLDSA65(), seed)
			packed := expanded[128:]
			for i := range 11 {
				pats = append(pats, residuePattern{fmt.Sprintf("packed s[%d]", i), packed[i*128:][:128]})
			}
			for i := range 6 {
				pats = append(pats, residuePattern{fmt.Sprintf("packed t0[%d]", i), packed[11*128+i*416:][:416]})
			}
			return pemBytes, nil, pats
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			op := func() error {
				return buf.WithBytesErr(func(file []byte) error {
					parsed, err := ParsePrivateKey(file)
					if err != nil {
						return err
					}
					defer parsed.Destroy()
					_, err = parsed.Sign(nil, []byte(residueMessage), nil)
					return err
				})
			}
			return op, buf.Destroy, nil
		},
	})
}

// mldsaResiduePatterns is the seed and the secret parts of the key it
// expands to under params.
func mldsaResiduePatterns(t *testing.T, params mldsa.Parameters, seed []byte) []residuePattern {
	t.Helper()
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	raw := slices.Clone(mldsaKeyBytes(sk))
	pats := []residuePattern{{"seed", slices.Clone(seed)}}

	pub := sk.PublicKey().Bytes()
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)
	k := (len(pub) - 32) / 320 // pkEncode: rho, then k polynomials of 320 bytes
	l := map[int]int{4: 4, 6: 5, 8: 7}[k]
	_, _ = h.Write([]byte{byte(k), byte(l)})
	expanded := make([]byte, 32+64+32)
	_, _ = h.Read(expanded)
	if !bytes.Equal(expanded[:32], pub[:32]) {
		t.Fatal("SHAKE256(seed || k || l) does not start with the public rho; the key expansion this scan hunts for has changed")
	}
	pats = append(pats, residuePattern{"rho'", expanded[32:96]}, residuePattern{"K", expanded[96:]})

	inner := reflect.TypeFor[mldsa.PrivateKey]().Field(0)
	if kf, ok := inner.Type.FieldByName("k"); !ok || !bytes.Equal(raw[inner.Offset+kf.Offset:][:32], expanded[96:]) {
		t.Fatal("the FIPS-form key's k field is not K; the layout this scan reads has changed")
	}
	for _, name := range []string{"s1", "s2", "t0"} {
		f, ok := inner.Type.FieldByName(name)
		if !ok || f.Type.Kind() != reflect.Array || f.Type.Elem().Kind() != reflect.Array {
			t.Fatalf("FIPS-form key field %q is missing or not an array of polynomials on this toolchain", name)
		}
		base := int(inner.Offset + f.Offset)
		elem := int(f.Type.Elem().Size())
		for e := range f.Type.Len() {
			poly := raw[base+e*elem : base+(e+1)*elem]
			if !bytes.Equal(poly, make([]byte, elem)) {
				pats = append(pats, residuePattern{fmt.Sprintf("%s[%d]", name, e), poly})
			}
		}
	}
	return pats
}
