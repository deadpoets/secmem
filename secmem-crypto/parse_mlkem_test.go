package secmemcrypto

import (
	"bytes"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

func mlkemFixture(t testing.TB, name string) (pemBytes, raw []byte) {
	t.Helper()
	return seedKeyFixture(t, "pkcs8-mlkem", name)
}

// mlkemFixturePub is the encapsulation key openssl derived for the named
// fixture: the end of its SubjectPublicKeyInfo.
func mlkemFixturePub(t testing.TB, name string) []byte {
	t.Helper()
	set, _, _ := strings.Cut(name, "-")
	data, err := os.ReadFile(filepath.Join("testdata", "pkcs8-mlkem", set+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	size := map[string]int{"mlkem768": kem.EncapsulationKeySize768, "mlkem1024": kem.EncapsulationKeySize1024}[set]
	if block == nil || size == 0 || len(block.Bytes) < size {
		t.Fatalf("%s.pub is not a public key", set)
		return nil
	}
	return block.Bytes[len(block.Bytes)-size:]
}

// checkDecapsulationKey requires k to be the key of ek, by its bytes and by
// decapsulating what the standard library encapsulates to ek.
func checkDecapsulationKey(t testing.TB, k DecapsulationKey, ek []byte) {
	t.Helper()
	got, err := k.EncapsulationKeyBytes()
	if err != nil || !bytes.Equal(got, ek) {
		t.Fatalf("the encapsulation key is not the file's (err %v)", err)
	}
	var shared, ct []byte
	switch k.(type) {
	case *MLKEM768Key:
		std, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			t.Fatal(err)
		}
		shared, ct = std.Encapsulate()
	case *MLKEM1024Key:
		std, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			t.Fatal(err)
		}
		shared, ct = std.Encapsulate()
	default:
		t.Fatalf("unexpected type %T", k)
	}
	ss, err := k.Decapsulate(ct)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer ss.Destroy()
	if err := ss.WithBytesErr(func(p []byte) error {
		if !bytes.Equal(p, shared) {
			t.Error("the two sides hold different shared keys")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// parseDecapsulation opens data by whichever entry point the fixture's name
// calls for.
func parseDecapsulation(name string, data []byte, opts ...Option) (DecapsulationKey, error) {
	if strings.HasSuffix(name, "-encrypted") {
		return ParseDecapsulationKeyWithPassphrase(data, []byte(testPassphrase), opts...)
	}
	return ParseDecapsulationKey(data, opts...)
}

// TestParseDecapsulationKey_Fixtures opens what openssl writes, in each form
// that carries the seed, and proves the key is the one openssl derived.
func TestParseDecapsulationKey_Fixtures(t *testing.T) {
	for _, name := range []string{"mlkem768-both", "mlkem768-seed", "mlkem1024-both", "mlkem1024-seed", "mlkem1024-both-encrypted"} {
		t.Run(name, func(t *testing.T) {
			pemBytes, raw := mlkemFixture(t, name)
			for _, data := range [][]byte{pemBytes, raw} {
				before := bytes.Clone(data)
				k, err := parseDecapsulation(name, data)
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				if _, is1024 := k.(*MLKEM1024Key); is1024 != strings.HasPrefix(name, "mlkem1024") {
					t.Fatalf("got %T", k)
				}
				checkDecapsulationKey(t, k, mlkemFixturePub(t, name))
				if err := k.Destroy(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(data, before) {
					t.Fatal("the caller's file was changed")
				}
			}
		})
	}
}

// TestParseDecapsulationKey_WrongKind: files that are fine but not for this
// function get an error that says so, and never a nil one with a nil key.
func TestParseDecapsulationKey_WrongKind(t *testing.T) {
	fx := func(name string, wantPEM bool) []byte {
		p, raw := mlkemFixture(t, name)
		if wantPEM {
			return p
		}
		return raw
	}
	// Labels split so that no line of source is a PEM header.
	armour := func(typ string) []byte { return []byte(pemOfType(typ, "", "MAA=")) }
	pass := []byte(testPassphrase)
	edPEM, edRaw, _ := pkcs8Fixture(t, "ed25519-aes256-cbc-sha256")
	edPlain := pkcs8Around(oidEd25519, append([]byte{4, 32}, make([]byte, 32)...), nil)
	legacy := []byte(pemOfType("EC PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n", "MAA="))
	sec1 := []byte{0x30, 6, 2, 1, 1, 4, 1, 7}
	pkcs1 := []byte{0x30, 6, 2, 1, 0, 2, 1, 7}

	for _, tc := range []struct {
		name    string
		data    []byte
		plain   error // from ParseDecapsulationKey
		withPas error // from ParseDecapsulationKeyWithPassphrase
	}{
		{"encrypted PEM", fx("mlkem1024-both-encrypted", true), ErrEncryptedKey, nil},
		{"encrypted DER", fx("mlkem1024-both-encrypted", false), ErrEncryptedKey, nil},
		{"plain PEM", fx("mlkem768-both", true), nil, ErrNotEncrypted},
		{"plain DER", fx("mlkem768-both", false), nil, ErrNotEncrypted},
		{"ML-KEM-512", fx("mlkem512-both", true), ErrUnsupportedKey, ErrNotEncrypted},
		{"expanded only", fx("mlkem768-expanded", true), ErrUnsupportedKey, ErrNotEncrypted},
		{"expanded only, encrypted", fx("mlkem768-expanded-encrypted", true), ErrEncryptedKey, errPBES2NotMLKEM},
		{"Ed25519", edPlain, errNotDecapsulation, ErrNotEncrypted},
		{"Ed25519, encrypted PEM", edPEM, ErrEncryptedKey, errPBES2NotMLKEM},
		{"Ed25519, encrypted DER", edRaw, ErrEncryptedKey, errPBES2NotMLKEM},
		{"SEC 1", sec1, errNotDecapsulation, ErrNotEncrypted},
		{"PKCS#1", pkcs1, errNotDecapsulation, ErrNotEncrypted},
		{"SEC 1 PEM", armour("EC PRIVATE KEY"), errNotDecapsulation, errNotDecapsulation},
		{"PKCS#1 PEM", armour("RSA PRIVATE KEY"), errNotDecapsulation, errNotDecapsulation},
		{"OpenSSH PEM", armour(opensshPEMType), errNotDecapsulation, errNotDecapsulation},
		{"OpenSSH", append(bytes.Clone(opensshMagic), 0), errNotDecapsulation, errNotDecapsulation},
		{"legacy PEM encryption", legacy, ErrRetiredAlgorithm, ErrRetiredAlgorithm},
		{"another PEM type", armour("CERTIFICATE"), ErrUnsupportedKey, ErrUnsupportedKey},
		{"text", []byte("not a key"), errMalformed, errMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(k DecapsulationKey, err, want error) {
				t.Helper()
				if want == nil {
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					_ = k.Destroy()
					return
				}
				if k != nil {
					t.Fatalf("returned a %T", k)
				}
				if !errors.Is(err, want) {
					skipIfLockRefused(t, err)
					t.Fatalf("got %v, want %v", err, want)
				}
			}
			k, err := ParseDecapsulationKey(tc.data)
			check(k, err, tc.plain)
			k, err = ParseDecapsulationKeyWithPassphrase(tc.data, pass)
			check(k, err, tc.withPas)
		})
	}

	if _, err := ParseDecapsulationKey(nil); err == nil {
		t.Error("empty input was accepted")
	}
	if _, err := ParseDecapsulationKeyWithPassphrase(fx("mlkem1024-both-encrypted", true), nil); err == nil || !strings.Contains(err.Error(), "empty passphrase") {
		t.Errorf("empty passphrase: %v", err)
	}
	if _, err := ParseDecapsulationKeyWithPassphrase(fx("mlkem1024-both-encrypted", true), []byte("wrong")); !errors.Is(err, errPBES2Decrypt) {
		skipIfLockRefused(t, err)
		t.Errorf("wrong passphrase: %v", err)
	}
	// And the other way round: the signer parsers name the function to use.
	for _, name := range []string{"mlkem768-both", "mlkem1024-seed", "mlkem512-both"} {
		if _, err := ParsePrivateKey(fx(name, true)); !errors.Is(err, ErrUnsupportedKey) || !strings.Contains(err.Error(), "ParseDecapsulationKey") {
			skipIfLockRefused(t, err)
			t.Errorf("ParsePrivateKey on %s: %v", name, err)
		}
	}
	if _, err := ParsePrivateKeyWithPassphrase(fx("mlkem1024-both-encrypted", true), pass); !errors.Is(err, errPBES2Unsupported) {
		skipIfLockRefused(t, err)
		t.Errorf("ParsePrivateKeyWithPassphrase: %v", err)
	}
}

// TestParseDecapsulationKey_Rejects: every malformed variant of a good file,
// and the same file encrypted, where the answer is one fixed error whatever
// is wrong.
func TestParseDecapsulationKey_Rejects(t *testing.T) {
	_, raw := mlkemFixture(t, "mlkem768-both")
	seed, expanded := splitBothForm(t, raw)
	_, raw1024 := mlkemFixture(t, "mlkem1024-both")
	otherSeed, _ := splitBothForm(t, raw1024)
	pub := mlkemFixturePub(t, "mlkem768")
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
				b.AddASN1ObjectIdentifier(oidMLKEM768)
				b.AddASN1NULL()
			})
			b.AddASN1OctetString(seedForm(seed))
		})
		return b.BytesOrPanic()
	}
	file := func(oid asn1.ObjectIdentifier, priv []byte) []byte { return pkcs8Around(oid, priv, nil) }

	for _, tc := range []struct {
		name string
		data []byte
		want error // nil: must open
	}{
		{"control: seed", file(oidMLKEM768, seedForm(seed)), nil},
		{"control: both", file(oidMLKEM768, bothForm(seed, expanded)), nil},
		{"control: v2 public key", pkcs8Around(oidMLKEM768, bothForm(seed, expanded), pub), nil},
		{"v2 public key of another key", pkcs8Around(oidMLKEM768, seedForm(seed), badPub), errMalformed},
		{"v2 public key truncated", pkcs8Around(oidMLKEM768, seedForm(seed), pub[:32]), errMalformed},
		{"halves: another seed", file(oidMLKEM768, bothForm(otherSeed, expanded)), errMLKEMHalves},
		{"halves: s", file(oidMLKEM768, bothForm(seed, flip(0))), errMLKEMHalves},
		{"halves: ek", file(oidMLKEM768, bothForm(seed, flip(1152))), errMLKEMHalves},
		{"halves: H(ek)", file(oidMLKEM768, bothForm(seed, flip(len(expanded)-64))), errMLKEMHalves},
		{"halves: z", file(oidMLKEM768, bothForm(seed, flip(len(expanded)-1))), errMLKEMHalves},
		{"another parameter set's identifier", file(oidMLKEM1024, bothForm(seed, expanded)), errMalformed},
		{"algorithm parameters present", withParams(), errMalformed},
		{"seed short", file(oidMLKEM768, seedForm(seed[:63])), ErrBadSeedLength},
		{"seed long", file(oidMLKEM768, seedForm(append(bytes.Clone(seed), 0))), ErrBadSeedLength},
		{"seed empty", file(oidMLKEM768, seedForm(nil)), ErrBadSeedLength},
		{"seed without its tag", file(oidMLKEM768, seed), errMalformed},
		{"no key", file(oidMLKEM768, nil), errMalformed},
		{"both: expanded short", file(oidMLKEM768, bothForm(seed, expanded[1:])), errMalformed},
		{"both: expanded empty", file(oidMLKEM768, bothForm(seed, nil)), errMalformed},
		{"after the seed", file(oidMLKEM768, append(seedForm(seed), 5, 0)), errMalformed},
		{"after both", file(oidMLKEM768, append(bothForm(seed, expanded), 5, 0)), errMalformed},
		{"after the file", append(file(oidMLKEM768, seedForm(seed)), 5, 0), errMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(k DecapsulationKey, err, want error) {
				t.Helper()
				if want == nil {
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					checkDecapsulationKey(t, k, pub)
					_ = k.Destroy()
					return
				}
				if err == nil {
					_ = k.Destroy()
					t.Fatal("opened")
				}
				if !errors.Is(err, want) {
					skipIfLockRefused(t, err)
					t.Fatalf("got %v, want %v", err, want)
				}
			}
			k, err := ParseDecapsulationKey(tc.data)
			check(k, err, tc.want)
			want := tc.want
			if want != nil {
				want = errPBES2Decrypt
			}
			k, err = ParseDecapsulationKeyWithPassphrase(encryptPKCS8(t, tc.data, pbes2Spec{}), []byte(testPassphrase))
			check(k, err, want)
			if err != nil && err.Error() != "secmemcrypto: parse decapsulation key: "+errPBES2Decrypt.Error() {
				t.Errorf("the error says which check failed: %v", err)
			}
		})
	}
}

// TestMLKEMMatchesExpanded_EveryBit: openssl's encoding of each key matches
// this package's expansion of its seed, and with any one bit changed it does
// not. The first half is an independent check of the expansion too.
func TestMLKEMMatchesExpanded_EveryBit(t *testing.T) {
	type matcher interface{ MatchesExpanded(b []byte) bool }
	for name, expand := range map[string]func(*[kem.SeedSize]byte) (matcher, int){
		"mlkem768-both": func(s *[kem.SeedSize]byte) (matcher, int) {
			dk := new(kem.DecapsulationKey768)
			dk.Expand(s)
			return dk, kem.ExpandedSize768
		},
		"mlkem1024-both": func(s *[kem.SeedSize]byte) (matcher, int) {
			dk := new(kem.DecapsulationKey1024)
			dk.Expand(s)
			return dk, kem.ExpandedSize1024
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, raw := mlkemFixture(t, name)
			seed, expanded := splitBothForm(t, raw)
			dk, size := expand((*[kem.SeedSize]byte)(seed))
			if len(expanded) != size || !dk.MatchesExpanded(expanded) {
				t.Fatal("openssl's expanded key does not match the seed's expansion")
			}
			// One bit of every byte, a different one each time.
			for i := range expanded {
				bit := byte(1) << (i % 8)
				expanded[i] ^= bit
				if dk.MatchesExpanded(expanded) {
					t.Fatalf("byte %d, bit %d changed and it still matches", i, i%8)
				}
				expanded[i] ^= bit
			}
			if dk.MatchesExpanded(expanded[1:]) || dk.MatchesExpanded(append(expanded, 0)) || dk.MatchesExpanded(nil) {
				t.Fatal("matches at the wrong length")
			}
		})
	}
}

// TestParseDecapsulationKey_FailuresReleaseBuffers: the last checks of a parse,
// with every buffer allocated, leave none behind when they fail.
func TestParseDecapsulationKey_FailuresReleaseBuffers(t *testing.T) {
	_, raw := mlkemFixture(t, "mlkem768-both")
	seed, expanded := splitBothForm(t, raw)
	badPub := bytes.Clone(mlkemFixturePub(t, "mlkem768"))
	badPub[0] ^= 1
	badExpanded := bytes.Clone(expanded)
	badExpanded[0] ^= 1
	for _, bad := range [][]byte{
		pkcs8Around(oidMLKEM768, bothForm(seed, expanded), badPub),
		pkcs8Around(oidMLKEM768, bothForm(seed, badExpanded), nil),
		pkcs8Around(oidMLKEM768, seedForm(seed[1:]), nil),
	} {
		releasesBuffers(t, func() {
			if _, err := ParseDecapsulationKey(bad); err == nil {
				t.Fatal("opened")
			}
		})
	}
}

// FuzzParseDecapsulationKey: no input may panic or leak a buffer, and one that
// parses must yield a key that decapsulates what is encapsulated to it.
func FuzzParseDecapsulationKey(f *testing.F) {
	for _, name := range []string{"mlkem768-both", "mlkem768-seed", "mlkem768-expanded", "mlkem1024-both", "mlkem1024-seed", "mlkem512-both", "mlkem1024-both-encrypted"} {
		pemBytes, raw := mlkemFixture(f, name)
		f.Add(pemBytes)
		f.Add(raw)
	}
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := ParseDecapsulationKey(data)
		if err != nil {
			if k != nil {
				t.Fatal("error with a non-nil key")
			}
			return
		}
		defer k.Destroy()
		ek, err := k.EncapsulationKeyBytes()
		if err != nil {
			t.Fatal(err)
		}
		checkDecapsulationKey(t, k, ek)
	})
}
