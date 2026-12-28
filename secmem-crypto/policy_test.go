package secmemcrypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
	"golang.org/x/crypto/ssh"
)

// The tests in this file swap the package-level policy, so none of them may
// call t.Parallel(): a top-level test that does not is never run alongside
// the parallel ones.

// withPolicy runs fn with heapTransientsAllowed forced to allowed, restoring
// the shipped policy afterwards whatever fn does.
func withPolicy(t *testing.T, allowed bool, fn func()) {
	t.Helper()
	orig := heapTransientsAllowed
	defer func() { heapTransientsAllowed = orig }()
	heapTransientsAllowed = func() bool { return allowed }
	fn()
}

// TestHeapTransientsPolicy_DefaultIsRuntimeSecret pins the shipped policy to
// the runtime/secret posture, by identity as well as by value, so a revert to
// a permissive default fails here instead of shipping quietly.
func TestHeapTransientsPolicy_DefaultIsRuntimeSecret(t *testing.T) {
	if reflect.ValueOf(heapTransientsAllowed).Pointer() != reflect.ValueOf(secmem.RuntimeSecretActive).Pointer() {
		t.Fatal("heapTransientsAllowed is not secmem.RuntimeSecretActive; the gate's default has been changed")
	}
	if heapTransientsAllowed() != secmem.RuntimeSecretActive() {
		t.Fatalf("heapTransientsAllowed() = %v, RuntimeSecretActive() = %v", heapTransientsAllowed(), secmem.RuntimeSecretActive())
	}
}

// TestHeapTransientsPolicy_LegacyRefusesConstructors: with the policy
// refusing, as on every build without GOEXPERIMENT=runtimesecret, all four
// gated constructors (RSA and ECDSA, new and generate) refuse with
// ErrHeapTransients — before they look at their input, and without taking
// ownership of a buffer they were handed — and all four succeed once the
// caller passes AllowHeapTransients. X25519, which runs in place, and ML-KEM,
// which leaves nothing behind on either side, are not gated: they succeed under
// the same refusing policy.
func TestHeapTransientsPolicy_LegacyRefusesConstructors(t *testing.T) {
	withPolicy(t, false, func() {
		// Before the input is read: a nil buffer is refused by the gate, not
		// reported as a nil buffer.
		if _, err := NewRSASigner(nil); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Errorf("NewRSASigner(nil): %v, want ErrHeapTransients before input validation", err)
		}
		if _, err := NewECDSASigner(elliptic.P256(), nil); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Errorf("NewECDSASigner(nil): %v, want ErrHeapTransients before input validation", err)
		}
		if _, err := GenerateRSASigner(2048); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateRSASigner: %v, want ErrHeapTransients", err)
		}
		if _, err := GenerateECDSASigner(elliptic.P256()); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateECDSASigner: %v, want ErrHeapTransients", err)
		}

		// A refused constructor does not take ownership: the caller's buffer
		// is still live and still the caller's to destroy.
		der := mustBuffer(t, x509.MarshalPKCS1PrivateKey(testRSAKey()))
		defer func() { _ = der.Destroy() }()
		if _, err := NewRSASigner(der); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Fatalf("NewRSASigner: %v, want ErrHeapTransients", err)
		}
		if der.IsDestroyed() {
			t.Error("a refused NewRSASigner destroyed the caller's buffer; ownership must not transfer on failure")
		}

		ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		scalar, err := ek.Bytes()
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		sb := mustBuffer(t, scalar)
		defer func() { _ = sb.Destroy() }()
		if _, err := NewECDSASigner(elliptic.P256(), sb); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Fatalf("NewECDSASigner: %v, want ErrHeapTransients", err)
		}
		if sb.IsDestroyed() {
			t.Error("a refused NewECDSASigner destroyed the caller's buffer; ownership must not transfer on failure")
		}

		// X25519 runs in place, so the policy does not apply to it.
		xb := mustBuffer(t, bytes.Repeat([]byte{0x42}, 32))
		if k, err := NewX25519Key(xb); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("NewX25519Key under a refusing policy: %v, want success (X25519 is not gated)", err)
		} else {
			_ = k.Destroy()
		}
		if k, err := GenerateX25519Key(); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateX25519Key under a refusing policy: %v, want success (X25519 is not gated)", err)
		} else {
			_ = k.Destroy()
		}

		// ML-KEM leaves nothing on the heap, on either side, and is not gated.
		if k, err := GenerateMLKEM1024Key(); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateMLKEM1024Key under a refusing policy: %v, want success", err)
		} else {
			_ = k.Destroy()
		}
		seed := mustBuffer(t, bytes.Repeat([]byte{0x5A}, 64))
		defer func() { _ = seed.Destroy() }()
		if k, err := NewMLKEM768Key(seed); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("NewMLKEM768Key under a refusing policy: %v, want success", err)
		} else {
			_ = k.Destroy()
		}
		if k, err := GenerateMLKEM768Key(); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateMLKEM768Key under a refusing policy: %v, want success", err)
		} else {
			ekb, err := k.EncapsulationKeyBytes()
			if err != nil {
				t.Fatal(err)
			}
			if _, ss, err := Encapsulate768(ekb); err != nil {
				skipIfLockRefused(t, err)
				t.Errorf("Encapsulate768 under a refusing policy: %v, want success", err)
			} else {
				_ = ss.Destroy()
			}
			_ = k.Destroy()
		}

		// The error tells the caller every way out, what most can do first and
		// the opt-in last.
		_, err = GenerateECDSASigner(elliptic.P256())
		if err == nil {
			t.Fatal("GenerateECDSASigner under a refusing policy succeeded")
		}
		rest := err.Error()
		for _, want := range []string{"use an Ed25519 or ML-DSA key", "GOEXPERIMENT=runtimesecret", "HSM or KMS", "AllowHeapTransients"} {
			_, after, ok := strings.Cut(rest, want)
			if !ok {
				t.Fatalf("refusal message %q does not say %q, or not in that order", err, want)
			}
			rest = after
		}

		// The opt-in: all four proceed. The signers take ownership of der and
		// sb; the deferred Destroys above are then no-ops, Destroy being
		// idempotent.
		if s, err := NewRSASigner(der, AllowHeapTransients()); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("NewRSASigner with AllowHeapTransients: %v", err)
		} else {
			_ = s.Destroy()
		}
		if s, err := NewECDSASigner(elliptic.P256(), sb, AllowHeapTransients()); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("NewECDSASigner with AllowHeapTransients: %v", err)
		} else {
			_ = s.Destroy()
		}
		if s, err := GenerateRSASigner(2048, AllowHeapTransients()); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateRSASigner with AllowHeapTransients: %v", err)
		} else {
			_ = s.Destroy()
		}
		if s, err := GenerateECDSASigner(elliptic.P256(), AllowHeapTransients()); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateECDSASigner with AllowHeapTransients: %v", err)
		} else {
			_ = s.Destroy()
		}

		// A nil Option is ignored, not a panic and not an opt-in.
		if _, err := GenerateECDSASigner(elliptic.P256(), nil); !errors.Is(err, ErrHeapTransients) {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateECDSASigner(nil option): %v, want ErrHeapTransients", err)
		}
	})
}

// TestHeapTransientsPolicy_LegacyParsers: the parsers apply the same gate by
// key type. An Ed25519 or ML-DSA file parses without the option, because both
// sign in place; an EC or RSA file is refused without it and parses with it. Both
// entry points, every key type the parser reads.
func TestHeapTransientsPolicy_LegacyParsers(t *testing.T) {
	withPolicy(t, false, func() {
		for _, k := range parseTestKeys(t) {
			pkcs8, err := x509.MarshalPKCS8PrivateKey(k.priv)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("%s: marshal: %v", k.name, err)
			}
			gated := k.name != "ed25519" && !strings.HasPrefix(k.name, "ml-dsa")

			s, err := ParsePrivateKey(pkcs8)
			skipIfLockRefused(t, err)
			switch {
			case gated && !errors.Is(err, ErrHeapTransients):
				t.Errorf("ParsePrivateKey(%s) without the option: %v, want ErrHeapTransients", k.name, err)
			case !gated && err != nil:
				t.Errorf("ParsePrivateKey(%s) without the option: %v, want success (it signs in place)", k.name, err)
			}
			if s != nil {
				_ = s.Destroy()
			}
			if s, err := ParsePrivateKey(pkcs8, AllowHeapTransients()); err != nil {
				skipIfLockRefused(t, err)
				t.Errorf("ParsePrivateKey(%s) with AllowHeapTransients: %v", k.name, err)
			} else {
				_ = s.Destroy()
			}

			if !k.openssh {
				continue
			}
			block, err := ssh.MarshalPrivateKeyWithPassphrase(k.priv, "", []byte(testPassphrase))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("%s: marshal encrypted: %v", k.name, err)
			}
			file := pemEncodeToMemory(block)
			s, err = ParsePrivateKeyWithPassphrase(file, []byte(testPassphrase))
			skipIfLockRefused(t, err)
			switch {
			case gated && !errors.Is(err, ErrHeapTransients):
				t.Errorf("ParsePrivateKeyWithPassphrase(%s) without the option: %v, want ErrHeapTransients", k.name, err)
			case !gated && err != nil:
				t.Errorf("ParsePrivateKeyWithPassphrase(%s) without the option: %v, want success", k.name, err)
			}
			if s != nil {
				_ = s.Destroy()
			}
			if s, err := ParsePrivateKeyWithPassphrase(file, []byte(testPassphrase), AllowHeapTransients()); err != nil {
				skipIfLockRefused(t, err)
				t.Errorf("ParsePrivateKeyWithPassphrase(%s) with AllowHeapTransients: %v", k.name, err)
			} else {
				_ = s.Destroy()
			}
		}
	})
}

// TestHeapTransientsPolicy_RuntimeSecretAllows: with the policy allowing, as
// on a GOEXPERIMENT=runtimesecret build, nothing is refused and the option is
// not needed. Testable on any host because the policy is a package var.
func TestHeapTransientsPolicy_RuntimeSecretAllows(t *testing.T) {
	withPolicy(t, true, func() {
		if s, err := GenerateECDSASigner(elliptic.P256()); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("GenerateECDSASigner under an allowing policy: %v", err)
		} else {
			_ = s.Destroy()
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(testRSAKey())
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if s, err := ParsePrivateKey(pkcs8); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("ParsePrivateKey(rsa) under an allowing policy: %v", err)
		} else {
			_ = s.Destroy()
		}
	})
}

// TestErrors_OnePrefix: an error that wraps another of this package's names the
// package once, and errors.Is still finds every error in it.
func TestErrors_OnePrefix(t *testing.T) {
	p256 := encodings(t, testKeyNamed(t, "p256"))[0].data
	encrypted, _, _ := pkcs8Fixture(t, "ecdsa-p256-aes256-cbc-sha256")
	ed25519File, _, _ := pkcs8Fixture(t, "ed25519-iter1")
	legacy := []byte("-----BEGIN RSA PRIVATE" + " KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-CBC,00\n\nAAAA\n-----END RSA PRIVATE" + " KEY-----\n")
	pass := []byte(testPassphrase)

	for _, tc := range []struct {
		name string
		call func() error
		fips bool
		want []error
	}{
		{"generate ecdsa", func() error { _, err := GenerateECDSASigner(elliptic.P256()); return err }, false, []error{ErrHeapTransients}},
		{"generate rsa", func() error { _, err := GenerateRSASigner(2048); return err }, false, []error{ErrHeapTransients}},
		{"parse ec file", func() error { _, err := ParsePrivateKey(p256); return err }, false, []error{ErrHeapTransients}},
		{"parse encrypted ec file", func() error { _, err := ParsePrivateKeyWithPassphrase(encrypted, pass); return err }, false, []error{ErrHeapTransients}},
		{"weak rsa", func() error { _, err := GenerateRSASigner(1024, AllowHeapTransients()); return err }, false, []error{ErrUnsupportedKey, ErrRetiredAlgorithm}},
		{"parse garbage", func() error { _, err := ParsePrivateKey([]byte("garbage")); return err }, false, []error{errMalformed}},
		{"parse encrypted without passphrase", func() error { _, err := ParsePrivateKey(encrypted); return err }, false, []error{ErrEncryptedKey}},
		{"parse legacy pem", func() error { _, err := ParsePrivateKey(legacy); return err }, false, []error{ErrEncryptedKey, ErrRetiredAlgorithm}},
		{"parse legacy pem with passphrase", func() error { _, err := ParsePrivateKeyWithPassphrase(legacy, pass); return err }, false, []error{ErrUnsupportedKey, ErrRetiredAlgorithm}},
		{"parse unencrypted with passphrase", func() error { _, err := ParsePrivateKeyWithPassphrase(p256, pass); return err }, false, []error{ErrNotEncrypted}},
		{"parse signer as decapsulation key", func() error { _, err := ParseDecapsulationKey(p256); return err }, false, []error{ErrUnsupportedKey}},
		{"parse signer as x25519 key", func() error { _, err := ParseX25519KeyWithPassphrase(ed25519File, pass); return err }, false, []error{ErrUnsupportedKey}},
		{"fips generate", func() error { _, err := GenerateEd25519Signer(); return err }, true, []error{ErrFIPSMode}},
		{"fips argon2 pool", func() error { _, err := NewArgon2Pool(1, 64, 1); return err }, true, []error{ErrFIPSMode}},
		{"fips parse", func() error { _, err := ParsePrivateKeyWithPassphrase(encrypted, pass); return err }, true, []error{ErrFIPSMode}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFIPSMode(t, tc.fips, func() {
				withPolicy(t, false, func() {
					err := tc.call()
					if err == nil {
						t.Fatal("no error")
					}
					skipIfLockRefused(t, err)
					if msg := err.Error(); !strings.HasPrefix(msg, errPrefix) || strings.Count(msg, errPrefix) != 1 {
						t.Errorf("want the prefix %q once, at the start: %s", errPrefix, msg)
					}
					for _, want := range tc.want {
						if !errors.Is(err, want) {
							t.Errorf("errors.Is(err, %v) is false for %v", want, err)
						}
					}
				})
			})
		})
	}
}
