//go:build go1.27

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	keygen "github.com/deadpoets/secmem/secmem-crypto/internal/mldsa"
)

func init() {
	extraParseTestKeys = func(t testing.TB) []parseTestKey {
		mldsaBudget()
		var keys []parseTestKey
		for _, params := range mldsaAllParams {
			k, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, parseTestKey{name: strings.ToLower(params.String()), priv: k, pub: k.PublicKey()})
		}
		return keys
	}
	extraParseFiles = func(t testing.TB) [][]byte {
		var files [][]byte
		for _, name := range []string{"mldsa44-both", "mldsa44-expanded"} {
			_, raw := mldsaFixture(t, name)
			files = append(files, raw)
		}
		return files
	}
	verifyExtraSigner = func(t testing.TB, s Signer, pub crypto.PublicKey) bool {
		p, ok := pub.(*mldsa.PublicKey)
		if !ok {
			return false
		}
		t.Helper()
		if _, ok := s.(*MLDSASigner); !ok {
			t.Fatalf("got %T, want *MLDSASigner", s)
		}
		if !p.Equal(s.Public()) {
			t.Fatal("Public() does not match the original key")
		}
		msg := []byte("the quick brown fox")
		sig, err := s.Sign(nil, msg, nil)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if err := mldsa.Verify(p, msg, sig, nil); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
		return true
	}
}

// mldsaFixture loads a file openssl wrote (testdata/pkcs8-mldsa) as PEM and as
// raw DER.
func mldsaFixture(t testing.TB, name string) (pemBytes, raw []byte) {
	t.Helper()
	mldsaBudget()
	return seedKeyFixture(t, "pkcs8-mldsa", name)
}

// mldsaFixturePub is the public key openssl derived for the named fixture.
func mldsaFixturePub(t testing.TB, name string) *mldsa.PublicKey {
	t.Helper()
	set, _, _ := strings.Cut(name, "-")
	data, err := os.ReadFile(filepath.Join("testdata", "pkcs8-mldsa", set+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s.pub: not PEM", set)
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return pub.(*mldsa.PublicKey)
}

// mldsaBothOf splits a "both" fixture into its seed and expanded key.
func mldsaBothOf(t testing.TB, name string) (seed, expanded []byte) {
	t.Helper()
	_, raw := mldsaFixture(t, name)
	return splitBothForm(t, raw)
}

// TestParsePrivateKey_MLDSAFixtures opens what openssl writes, in each form
// that carries the seed, and proves the signer is the key openssl derived.
func TestParsePrivateKey_MLDSAFixtures(t *testing.T) {
	for _, name := range []string{"mldsa44-both", "mldsa65-both", "mldsa87-both", "mldsa44-seed", "mldsa65-both-encrypted"} {
		t.Run(name, func(t *testing.T) {
			pemBytes, raw := mldsaFixture(t, name)
			for _, data := range [][]byte{pemBytes, raw} {
				var s Signer
				var err error
				if strings.HasSuffix(name, "-encrypted") {
					s, err = ParsePrivateKeyWithPassphrase(data, []byte(testPassphrase))
				} else {
					s, err = ParsePrivateKey(data)
				}
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				verifySigner(t, s, mldsaFixturePub(t, name))
				if err := s.Destroy(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestParsePrivateKey_MLDSAExpandedOnly: a file without the seed is
// unsupported, not malformed, and says why where it may.
func TestParsePrivateKey_MLDSAExpandedOnly(t *testing.T) {
	data, _ := mldsaFixture(t, "mldsa44-expanded")
	if _, err := ParsePrivateKey(data); !errors.Is(err, ErrUnsupportedKey) || !strings.Contains(err.Error(), "seed") {
		skipIfLockRefused(t, err)
		t.Errorf("got %v, want ErrUnsupportedKey naming the seed", err)
	}
	data, _ = mldsaFixture(t, "mldsa44-expanded-encrypted")
	if _, err := ParsePrivateKeyWithPassphrase(data, []byte(testPassphrase)); !errors.Is(err, errPBES2Unsupported) {
		skipIfLockRefused(t, err)
		t.Errorf("encrypted: got %v, want the fixed refusal", err)
	}
}

// TestParsePrivateKey_MLDSARejects: every malformed variant of a good file.
func TestParsePrivateKey_MLDSARejects(t *testing.T) {
	seed, expanded := mldsaBothOf(t, "mldsa44-both")
	otherSeed, _ := mldsaBothOf(t, "mldsa65-both")
	pub := mldsaFixturePub(t, "mldsa44").Bytes()
	badPub := bytes.Clone(pub)
	badPub[len(badPub)-1] ^= 1
	flip := func(i int) []byte {
		e := bytes.Clone(expanded)
		e[i] ^= 1
		return e
	}
	withParams := func() []byte { // an AlgorithmIdentifier with a NULL parameter
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1Int64(0)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidMLDSA44)
				b.AddASN1NULL()
			})
			b.AddASN1OctetString(seedForm(seed))
		})
		return b.BytesOrPanic()
	}

	for _, tc := range []struct {
		name string
		data []byte
		want error // nil: must open
	}{
		{"control: seed", pkcs8Around(oidMLDSA44, seedForm(seed), nil), nil},
		{"control: both", pkcs8Around(oidMLDSA44, bothForm(seed, expanded), nil), nil},
		{"control: v2 public key", pkcs8Around(oidMLDSA44, bothForm(seed, expanded), pub), nil},
		{"v2 public key of another key", pkcs8Around(oidMLDSA44, seedForm(seed), badPub), errMalformed},
		{"v2 public key truncated", pkcs8Around(oidMLDSA44, seedForm(seed), pub[:32]), errMalformed},
		{"halves: another seed", pkcs8Around(oidMLDSA44, bothForm(otherSeed, expanded), nil), errMLDSAHalves},
		{"halves: rho", pkcs8Around(oidMLDSA44, bothForm(seed, flip(0)), nil), errMLDSAHalves},
		{"halves: K", pkcs8Around(oidMLDSA44, bothForm(seed, flip(32)), nil), errMLDSAHalves},
		{"halves: tr", pkcs8Around(oidMLDSA44, bothForm(seed, flip(64)), nil), errMLDSAHalves},
		{"halves: last byte of t0", pkcs8Around(oidMLDSA44, bothForm(seed, flip(len(expanded)-1)), nil), errMLDSAHalves},
		{"another parameter set's identifier", pkcs8Around(oidMLDSA65, bothForm(seed, expanded), nil), errMalformed},
		{"algorithm parameters present", withParams(), errMalformed},
		{"seed short", pkcs8Around(oidMLDSA44, seedForm(seed[:31]), nil), ErrBadSeedLength},
		{"seed long", pkcs8Around(oidMLDSA44, seedForm(append(bytes.Clone(seed), 0)), nil), ErrBadSeedLength},
		{"seed empty", pkcs8Around(oidMLDSA44, seedForm(nil), nil), ErrBadSeedLength},
		{"seed without its tag", pkcs8Around(oidMLDSA44, seed, nil), errMalformed},
		{"no key", pkcs8Around(oidMLDSA44, nil, nil), errMalformed},
		{"both: expanded short", pkcs8Around(oidMLDSA44, bothForm(seed, expanded[1:]), nil), errMalformed},
		{"both: expanded empty", pkcs8Around(oidMLDSA44, bothForm(seed, nil), nil), errMalformed},
		{"after the seed", pkcs8Around(oidMLDSA44, append(seedForm(seed), 5, 0), nil), errMalformed},
		{"after both", pkcs8Around(oidMLDSA44, append(bothForm(seed, expanded), 5, 0), nil), errMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParsePrivateKey(tc.data)
			if tc.want == nil {
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				_ = s.Destroy()
				return
			}
			if err == nil {
				_ = s.Destroy()
				t.Fatal("opened")
			}
			if !errors.Is(err, tc.want) {
				skipIfLockRefused(t, err)
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestMLDSAMatchesExpanded_EveryBit: openssl's encoding of each key matches
// this package's expansion of its seed, and with any one bit changed it does
// not. The first half is an independent check of the expansion too.
func TestMLDSAMatchesExpanded_EveryBit(t *testing.T) {
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			set := mldsaSet(params)
			seed, expanded := mldsaBothOf(t, fmt.Sprintf("mldsa%d-both", set))
			key := new(keygen.PrivateKey)
			if !keygen.ExpandInto(key, (*[32]byte)(seed), set) {
				t.Fatal("ExpandInto refused the set")
			}
			if len(expanded) != keygen.ExpandedSize(set) || !key.MatchesExpanded(expanded) {
				t.Fatal("openssl's expanded key does not match the seed's expansion")
			}
			// One bit of every byte, a different one each time: a mask or
			// shift that loses a bit position is seen within eight bytes.
			for i := range expanded {
				bit := byte(1) << (i % 8)
				expanded[i] ^= bit
				if key.MatchesExpanded(expanded) {
					t.Fatalf("byte %d, bit %d changed and it still matches", i, i%8)
				}
				expanded[i] ^= bit
			}
			if key.MatchesExpanded(expanded[1:]) || key.MatchesExpanded(append(expanded, 0)) || key.MatchesExpanded(nil) {
				t.Fatal("matches at the wrong length")
			}
			if n := testing.AllocsPerRun(5, func() { key.MatchesExpanded(expanded) }); n != 0 {
				t.Errorf("%v allocations", n)
			}
		})
	}
}

// TestParsePrivateKey_MLDSAFailuresReleaseBuffers fails the last check of a
// parse, with every buffer allocated, often enough that keeping any of them
// would run the process out of memory it may lock (each key takes 88 KiB of
// the 64 MiB mldsaBudget asks for).
func TestParsePrivateKey_MLDSAFailuresReleaseBuffers(t *testing.T) {
	seed, expanded := mldsaBothOf(t, "mldsa44-both")
	expanded[len(expanded)-1] ^= 1
	bad := pkcs8Around(oidMLDSA44, bothForm(seed, expanded), nil)
	for i := range 1000 {
		if _, err := ParsePrivateKey(bad); !errors.Is(err, errMLDSAHalves) {
			if i == 0 {
				skipIfLockRefused(t, err)
			}
			t.Fatalf("failure %d: got %v, want %v", i, err, errMLDSAHalves)
		}
	}
}
