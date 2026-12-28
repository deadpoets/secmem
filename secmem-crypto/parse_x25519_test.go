package secmemcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var x25519Fixtures = []string{"x25519", "x25519-encrypted", "x25519-scrypt-n1024-encrypted"}

func parseX25519(name string, data []byte, opts ...Option) (*X25519Key, error) {
	if strings.HasSuffix(name, "-encrypted") {
		return ParseX25519KeyWithPassphrase(data, []byte(testPassphrase), opts...)
	}
	return ParseX25519Key(data, opts...)
}

// checkX25519Key requires k to be pub's key, by its bytes and by agreeing on a
// secret with the standard library.
func checkX25519Key(t testing.TB, k *X25519Key, pub *ecdh.PublicKey) {
	t.Helper()
	got, err := k.PublicKey()
	if err != nil || !bytes.Equal(got[:], pub.Bytes()) {
		t.Fatalf("the public key is not the file's (err %v)", err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(pub)
	if err != nil {
		return // a fuzzed public key of low order: the library refuses it as well
	}
	ss, err := k.SharedSecret([32]byte(peer.PublicKey().Bytes()))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer ss.Destroy()
	if err := ss.WithBytesErr(func(p []byte) error {
		if !bytes.Equal(p, want) {
			t.Error("the two sides hold different secrets")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func x25519FixturePub(t testing.TB) *ecdh.PublicKey {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "pkcs8-x25519", "x25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("x25519.pub: not PEM")
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return pub.(*ecdh.PublicKey)
}

// TestParseX25519Key_Fixtures opens what openssl writes, and what Go does.
func TestParseX25519Key_Fixtures(t *testing.T) {
	check := func(name string, data []byte, pub *ecdh.PublicKey) {
		t.Helper()
		before := bytes.Clone(data)
		k, err := parseX25519(name, data)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("%s: %v", name, err)
		}
		checkX25519Key(t, k, pub)
		if err := k.Destroy(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, before) {
			t.Fatal("the caller's file was changed")
		}
	}
	for _, name := range x25519Fixtures {
		pemBytes, raw := seedKeyFixture(t, "pkcs8-x25519", name)
		check(name, pemBytes, x25519FixturePub(t))
		check(name, raw, x25519FixturePub(t))
	}
	std, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(std)
	if err != nil {
		t.Fatal(err)
	}
	check("Go", der, std.PublicKey())
}

// TestParseX25519Key_Rejects: malformed files and other kinds of key, as they
// are and encrypted, where the answer is one of two fixed errors. The
// containers are TestParseDecapsulationKey_WrongKind's: the code is the same.
func TestParseX25519Key_Rejects(t *testing.T) {
	scalar := fipsBytes(32)
	std, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	pub := std.PublicKey().Bytes()
	badPub := bytes.Clone(pub)
	badPub[31] ^= 1
	octets := func(b []byte) []byte { return append([]byte{4, byte(len(b))}, b...) }
	withParams := func() []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1Int64(0)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(oidX25519)
				b.AddASN1NULL()
			})
			b.AddASN1OctetString(octets(scalar))
		})
		return b.BytesOrPanic()
	}
	_, kemFile := mlkemFixture(t, "mlkem768-seed")
	for _, tc := range []struct {
		name string
		data []byte
		want error // nil: must open
	}{
		{"control", pkcs8Around(oidX25519, octets(scalar), nil), nil},
		{"control: v2 public key", pkcs8Around(oidX25519, octets(scalar), pub), nil},
		{"v2 public key of another key", pkcs8Around(oidX25519, octets(scalar), badPub), errMalformed},
		{"v2 public key truncated", pkcs8Around(oidX25519, octets(scalar), pub[:31]), errMalformed},
		{"v2 public key empty", pkcs8Around(oidX25519, octets(scalar), []byte{}), errMalformed},
		{"algorithm parameters present", withParams(), errMalformed},
		{"short", pkcs8Around(oidX25519, octets(scalar[:31]), nil), ErrBadScalarLength},
		{"long", pkcs8Around(oidX25519, octets(append(bytes.Clone(scalar), 0)), nil), ErrBadScalarLength},
		{"empty", pkcs8Around(oidX25519, octets(nil), nil), ErrBadScalarLength},
		{"unwrapped", pkcs8Around(oidX25519, scalar, nil), errMalformed},
		{"no key", pkcs8Around(oidX25519, nil, nil), errMalformed},
		{"after the scalar", pkcs8Around(oidX25519, append(octets(scalar), 5, 0), nil), errMalformed},
		{"Ed25519", pkcs8Around(oidEd25519, octets(scalar), nil), errNotX25519},
		{"ML-KEM", kemFile, errNotX25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(k *X25519Key, err, want error) {
				t.Helper()
				if want == nil {
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					checkX25519Key(t, k, std.PublicKey())
					_ = k.Destroy()
					return
				}
				if k != nil || !errors.Is(err, want) {
					skipIfLockRefused(t, err)
					t.Fatalf("got %v, %v, want %v", k, err, want)
				}
			}
			k, err := ParseX25519Key(tc.data)
			check(k, err, tc.want)
			want := tc.want
			switch {
			case errors.Is(want, ErrUnsupportedKey):
				want = errPBES2NotX25519
			case want != nil:
				want = errPBES2Decrypt
			}
			k, err = ParseX25519KeyWithPassphrase(encryptPKCS8(t, tc.data, pbes2Spec{}), []byte(testPassphrase))
			check(k, err, want)
			if err != nil && err.Error() != onePrefix("secmemcrypto: parse x25519 key", want).Error() {
				t.Errorf("the error says more than it may: %v", err)
			}
			if tc.want != nil {
				releasesBuffers(t, func() { _, _ = ParseX25519Key(tc.data) })
			}
		})
	}

	// The three parsers of PKCS#8 files send the caller to one another.
	good, _ := seedKeyFixture(t, "pkcs8-x25519", "x25519")
	if _, err := ParsePrivateKey(good); !errors.Is(err, ErrUnsupportedKey) || !strings.Contains(err.Error(), "ParseX25519Key") {
		t.Errorf("ParsePrivateKey: %v", err)
	}
	if _, err := ParseDecapsulationKey(good); !errors.Is(err, errNotDecapsulation) || !strings.Contains(err.Error(), "ParseX25519Key") {
		t.Errorf("ParseDecapsulationKey: %v", err)
	}
	enc, _ := seedKeyFixture(t, "pkcs8-x25519", "x25519-encrypted")
	if _, err := ParsePrivateKeyWithPassphrase(enc, []byte(testPassphrase)); !errors.Is(err, errPBES2Unsupported) {
		skipIfLockRefused(t, err)
		t.Errorf("ParsePrivateKeyWithPassphrase: %v", err)
	}
	if _, err := ParseX25519Key(enc); !errors.Is(err, ErrEncryptedKey) {
		t.Errorf("encrypted file: %v", err)
	}
	if _, err := ParseX25519KeyWithPassphrase(good, []byte(testPassphrase)); !errors.Is(err, ErrNotEncrypted) {
		t.Errorf("unencrypted file: %v", err)
	}
	if _, err := ParseX25519KeyWithPassphrase(enc, []byte("wrong")); !errors.Is(err, errPBES2Decrypt) {
		skipIfLockRefused(t, err)
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := ParseX25519KeyWithPassphrase(enc, nil); err == nil || !strings.Contains(err.Error(), "empty passphrase") {
		t.Errorf("empty passphrase: %v", err)
	}
	if _, err := ParseX25519Key(nil); err == nil {
		t.Error("empty input was accepted")
	}
}

// FuzzParseX25519Key: no input may panic, and one that parses must yield a key
// that agrees with the standard library.
func FuzzParseX25519Key(f *testing.F) {
	for _, name := range x25519Fixtures {
		pemBytes, raw := seedKeyFixture(f, "pkcs8-x25519", name)
		f.Add(pemBytes)
		f.Add(raw)
	}
	f.Add(pkcs8Around(oidX25519, append([]byte{4, 32}, fipsBytes(32)...), fipsBytes(32)))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := ParseX25519Key(data)
		if err != nil {
			if k != nil {
				t.Fatal("error with a non-nil key")
			}
			return
		}
		defer k.Destroy()
		raw, err := k.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ecdh.X25519().NewPublicKey(raw[:])
		if err != nil {
			t.Fatal(err)
		}
		checkX25519Key(t, k, pub)
	})
}
