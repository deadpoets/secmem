package secmemcrypto

import (
	"bytes"
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
)

// Tests of ErrFIPSMode. Those that swap fipsMode must not call t.Parallel(),
// for the reason policy_test.go gives.

func withFIPSMode(t *testing.T, on bool, fn func()) {
	t.Helper()
	orig := fipsMode
	defer func() { fipsMode = orig }()
	fipsMode = func() bool { return on }
	fn()
}

// fipsGated is every exported function that does cryptography outside Go's
// module, with a call that succeeds when it is not refused. MLDSASigner's are
// added by fips_mldsa_test.go, where Go has them.
var fipsGated = map[string]func(t *testing.T, opts ...Option) error{
	"NewEd25519Signer": func(t *testing.T, opts ...Option) error {
		return fipsWrap(t, 32, func(b *secmem.SecureBuffer) error { _, err := NewEd25519Signer(b, opts...); return err })
	},
	"GenerateEd25519Signer": func(_ *testing.T, opts ...Option) error {
		s, err := GenerateEd25519Signer(opts...)
		return fipsDone(s.Destroy, err)
	},
	"NewX25519Key": func(t *testing.T, opts ...Option) error {
		return fipsWrap(t, 32, func(b *secmem.SecureBuffer) error { _, err := NewX25519Key(b, opts...); return err })
	},
	"GenerateX25519Key": func(_ *testing.T, opts ...Option) error {
		k, err := GenerateX25519Key(opts...)
		return fipsDone(k.Destroy, err)
	},
	"NewMLKEM768Key": func(t *testing.T, opts ...Option) error {
		return fipsWrap(t, 64, func(b *secmem.SecureBuffer) error { _, err := NewMLKEM768Key(b, opts...); return err })
	},
	"GenerateMLKEM768Key": func(_ *testing.T, opts ...Option) error {
		k, err := GenerateMLKEM768Key(opts...)
		return fipsDone(k.Destroy, err)
	},
	"NewMLKEM1024Key": func(t *testing.T, opts ...Option) error {
		return fipsWrap(t, 64, func(b *secmem.SecureBuffer) error { _, err := NewMLKEM1024Key(b, opts...); return err })
	},
	"GenerateMLKEM1024Key": func(_ *testing.T, opts ...Option) error {
		k, err := GenerateMLKEM1024Key(opts...)
		return fipsDone(k.Destroy, err)
	},
	"ParsePrivateKey": func(t *testing.T, opts ...Option) error {
		s, err := ParsePrivateKey(fipsKeyFile(t, nil), opts...)
		return fipsClose(s, err)
	},
	"ParsePrivateKeyWithPassphrase": func(t *testing.T, opts ...Option) error {
		s, err := ParsePrivateKeyWithPassphrase(fipsKeyFile(t, []byte("fips")), []byte("fips"), opts...)
		return fipsClose(s, err)
	},
	"ParseDecapsulationKey": func(t *testing.T, opts ...Option) error {
		data, _ := mlkemFixture(t, "mlkem768-both")
		k, err := ParseDecapsulationKey(data, opts...)
		if err != nil {
			return err
		}
		return k.Destroy()
	},
	"ParseDecapsulationKeyWithPassphrase": func(t *testing.T, opts ...Option) error {
		data, _ := mlkemFixture(t, "mlkem1024-both-encrypted")
		k, err := ParseDecapsulationKeyWithPassphrase(data, []byte(testPassphrase), opts...)
		if err != nil {
			return err
		}
		return k.Destroy()
	},
	"ParseX25519Key": func(t *testing.T, opts ...Option) error {
		data, _ := seedKeyFixture(t, "pkcs8-x25519", "x25519")
		k, err := ParseX25519Key(data, opts...)
		return fipsDone(k.Destroy, err)
	},
	"ParseX25519KeyWithPassphrase": func(t *testing.T, opts ...Option) error {
		data, _ := seedKeyFixture(t, "pkcs8-x25519", "x25519-encrypted")
		k, err := ParseX25519KeyWithPassphrase(data, []byte(testPassphrase), opts...)
		return fipsDone(k.Destroy, err)
	},
	"HMACInto": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error { return HMACInto(sha256.New, fipsBytes(32), nil, b, opts...) })
	},
	"HMACSHA256Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error { return HMACSHA256Into(fipsBytes(32), nil, b, opts...) })
	},
	"HKDFInto": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return HKDFInto(sha256.New, fipsBytes(32), nil, nil, b, opts...)
		})
	},
	"HKDFSHA256Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error { return HKDFSHA256Into(fipsBytes(32), nil, nil, b, opts...) })
	},
	"HMACSHA384Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 48, func(b *secmem.SecureBuffer) error { return HMACSHA384Into(fipsBytes(32), nil, b, opts...) })
	},
	"HKDFSHA384Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error { return HKDFSHA384Into(fipsBytes(32), nil, nil, b, opts...) })
	},
	"HMACSHA512Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 64, func(b *secmem.SecureBuffer) error { return HMACSHA512Into(fipsBytes(32), nil, b, opts...) })
	},
	"HKDFSHA512Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error { return HKDFSHA512Into(fipsBytes(32), nil, nil, b, opts...) })
	},
	"Argon2DeriveInto": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return Argon2DeriveInto([]byte("password"), fipsBytes(16), b, opts...)
		})
	},
	"Argon2IDKeyInto": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return Argon2IDKeyInto([]byte("password"), fipsBytes(16), 1, 64, 1, b, opts...)
		})
	},
	"Argon2Into": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return Argon2Into([]byte("password"), fipsBytes(16), Argon2Params{Time: 1, Memory: 64, Threads: 1}, b, opts...)
		})
	},
	"Argon2IntoContext": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return Argon2IntoContext(context.Background(), []byte("password"), fipsBytes(16), Argon2Params{Time: 1, Memory: 64, Threads: 1}, b, opts...)
		})
	},
	"NewArgon2Workspace": func(_ *testing.T, opts ...Option) error {
		w, err := NewArgon2Workspace(64, 1, opts...)
		if err != nil {
			return err
		}
		return w.Destroy()
	},
	"NewArgon2Pool": func(_ *testing.T, opts ...Option) error {
		p, err := NewArgon2Pool(1, 64, 1, opts...)
		if err != nil {
			return err
		}
		return p.Destroy()
	},
	"BcryptPBKDFInto": func(t *testing.T, opts ...Option) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return BcryptPBKDFInto([]byte("password"), fipsBytes(16), 1, b, opts...)
		})
	},
}

// fipsInside is every exported function whose cryptography the standard
// library does, with a call that must succeed in FIPS mode.
var fipsInside = map[string]func(t *testing.T) error{
	"GenerateECDSASigner": func(*testing.T) error {
		s, err := GenerateECDSASigner(elliptic.P256(), AllowHeapTransients())
		if err != nil {
			return err
		}
		digest := sha256.Sum256(nil)
		_, err = s.Sign(rand.Reader, digest[:], crypto.SHA256)
		return errors.Join(err, s.Destroy())
	},
	"NewECDSASigner": func(t *testing.T) error {
		return fipsWrap(t, 32, func(b *secmem.SecureBuffer) error {
			_, err := NewECDSASigner(elliptic.P256(), b, AllowHeapTransients())
			return err
		})
	},
	"GenerateRSASigner": func(*testing.T) error {
		s, err := GenerateRSASigner(2048, AllowHeapTransients())
		if err != nil {
			return err
		}
		return s.Destroy()
	},
	"Encapsulate768": func(t *testing.T) error {
		return fipsEncapsulate(t, func(o Option) (kemPublic, error) { return GenerateMLKEM768Key(o) }, Encapsulate768)
	},
	"Encapsulate1024": func(t *testing.T) error {
		return fipsEncapsulate(t, func(o Option) (kemPublic, error) { return GenerateMLKEM1024Key(o) }, Encapsulate1024)
	},
	"WithAESGCM": func(t *testing.T) error {
		return fipsWrapOut(t, 32, func(b *secmem.SecureBuffer) error {
			return WithAESGCM(b, func(cipher.AEAD) error { return nil })
		})
	},
	// Seal and Unseal are methods, which the source walk does not ask about.
	// They protect the key in memory and are no service of the key's, so they
	// are not gated, and must work in every mode.
	"Seal and Unseal": func(t *testing.T) error {
		k, err := GenerateEd25519Signer(AllowOutsideFIPSModule())
		if err != nil {
			return err
		}
		defer k.Destroy()
		return errors.Join(k.Seal(), k.Unseal(), signAndVerify(crypto.Hash(0))(k))
	},
	"GenerateDicewarePassphrase": func(*testing.T) error {
		b, err := GenerateDicewarePassphrase(6)
		if err != nil {
			return err
		}
		return b.Destroy()
	},
}

// fipsNeither is every other exported function, and why it needs no gate.
var fipsNeither = map[string]string{
	"NewRSASigner":           "as GenerateRSASigner; needs a DER key",
	"OpenInto":               "uses the caller's AEAD",
	"SealFrom":               "uses the caller's AEAD",
	"AsSSH":                  "wraps a signer that was itself gated or not",
	"BufferOptions":          "an option",
	"AllowHeapTransients":    "an option",
	"AllowOutsideFIPSModule": "an option",
}

type kemPublic interface {
	EncapsulationKeyBytes() ([]byte, error)
	Destroy() error
}

func fipsEncapsulate(t *testing.T, gen func(Option) (kemPublic, error), encap func([]byte, ...Option) ([]byte, *secmem.SecureBuffer, error)) error {
	t.Helper()
	k, err := gen(AllowOutsideFIPSModule())
	if err != nil {
		return err
	}
	ek, err := k.EncapsulationKeyBytes()
	if err := errors.Join(err, k.Destroy()); err != nil {
		return err
	}
	_, shared, err := encap(ek)
	if err != nil {
		return err
	}
	return shared.Destroy()
}

func fipsBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// fipsWrap gives fn a buffer of n key bytes. A constructor that takes it over
// leaves it alive until this destroys it, which is allowed twice; one that
// refuses must have left it usable.
func fipsWrap(t *testing.T, n int, fn func(*secmem.SecureBuffer) error) error {
	t.Helper()
	b := mustBuffer(t, fipsBytes(n))
	defer b.Destroy()
	err := fn(b)
	if errors.Is(err, ErrFIPSMode) && b.IsDestroyed() {
		t.Error("the refused call destroyed the caller's buffer")
	}
	return err
}

// fipsWrapOut is fipsWrap for an output buffer, which a refusal must not touch.
func fipsWrapOut(t *testing.T, n int, fn func(*secmem.SecureBuffer) error) error {
	t.Helper()
	b := mustBuffer(t, fipsBytes(n))
	defer b.Destroy()
	err := fn(b)
	if errors.Is(err, ErrFIPSMode) {
		if rerr := b.WithBytesErr(func(p []byte) error {
			if !bytes.Equal(p, fipsBytes(n)) {
				t.Error("the refused call wrote to the output buffer")
			}
			return nil
		}); rerr != nil {
			t.Error(rerr)
		}
	}
	return err
}

func fipsDone(destroy func() error, err error) error {
	if err != nil {
		return err
	}
	return destroy()
}

func fipsClose(s Signer, err error) error {
	if err != nil {
		return err
	}
	return s.Destroy()
}

// fipsKeyFile is an Ed25519 OpenSSH key file, encrypted if passphrase is set.
func fipsKeyFile(t *testing.T, passphrase []byte) []byte {
	t.Helper()
	s, err := GenerateEd25519Signer(AllowOutsideFIPSModule())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	var file *secmem.SecureBuffer
	if passphrase == nil {
		file, err = s.MarshalOpenSSHPrivateKey("fips")
	} else {
		file, err = s.MarshalOpenSSHPrivateKeyWithPassphrase("fips", passphrase)
	}
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer file.Destroy()
	var out []byte
	err = file.WithBytesErr(func(p []byte) error {
		out = bytes.Clone(p) //secmem:allow a throwaway key, wanted on the heap as a file read from disk would be
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFIPSMode_DefaultIsGo pins what decides whether the gate is shut.
func TestFIPSMode_DefaultIsGo(t *testing.T) {
	if reflect.ValueOf(fipsMode).Pointer() != reflect.ValueOf(fips140.Enabled).Pointer() {
		t.Fatal("fipsMode is not crypto/fips140.Enabled")
	}
}

// TestFIPSMode_EveryEntryPointClassified fails when an exported function is in
// none of the three lists above, so that a new one cannot ship without a
// decision about FIPS mode.
func TestFIPSMode_EveryEntryPointClassified(t *testing.T) {
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("reads the package source, which a wasm test binary is not run beside")
	}
	funcs, _ := parsePackageFuncs(t)
	seen := 0
	for name, fn := range funcs {
		if !fn.exported || fn.recv != "" {
			continue
		}
		seen++
		_, gated := fipsGated[name]
		_, inside := fipsInside[name]
		_, neither := fipsNeither[name]
		if strings.Contains(name, "MLDSA") && !gated {
			continue // fips_mldsa_test.go, which this toolchain may not build
		}
		if !gated && !inside && !neither {
			t.Errorf("%s: does it do cryptography outside Go's FIPS 140-3 module? Gate it with checkFIPS and add it to fipsGated, or list it in fipsInside or fipsNeither", name)
		}
	}
	if seen < 30 {
		t.Errorf("the source walk saw only %d exported functions", seen)
	}
}

func checkFIPSGate(t *testing.T, on bool) {
	t.Helper()
	for name, call := range fipsGated {
		t.Run(name, func(t *testing.T) {
			err := call(t)
			switch {
			case on && !errors.Is(err, ErrFIPSMode):
				skipIfLockRefused(t, err)
				t.Errorf("in FIPS mode: %v, want ErrFIPSMode", err)
			case !on && err != nil:
				skipIfLockRefused(t, err)
				t.Errorf("outside FIPS mode: %v", err)
			}
			if err := call(t, AllowOutsideFIPSModule()); err != nil {
				skipIfLockRefused(t, err)
				t.Errorf("with AllowOutsideFIPSModule: %v", err)
			}
		})
	}
	for name, call := range fipsInside {
		t.Run(name, func(t *testing.T) {
			err := call(t)
			if name == "WithAESGCM" && fips140.Enforced() {
				if err == nil || errors.Is(err, ErrFIPSMode) {
					t.Errorf("under fips140=only: %v, want the standard library's own refusal", err)
				}
				return
			}
			if err != nil {
				skipIfLockRefused(t, err)
				t.Errorf("runs inside Go's module and was refused: %v", err)
			}
		})
	}
}

// TestFIPSMode_Gate: with FIPS mode on, everything that does cryptography
// outside Go's module refuses, touches no buffer it was given, and works with
// the opt-out; what runs inside it is not refused. With it off nothing is.
func TestFIPSMode_Gate(t *testing.T) {
	for _, on := range []bool{false, true} {
		name := "off"
		if on {
			name = "on"
		}
		t.Run(name, func(t *testing.T) { withFIPSMode(t, on, func() { checkFIPSGate(t, on) }) })
	}
}

const fipsChildEnv = "SECMEMCRYPTO_FIPS_CHILD"

// TestFIPSMode_RealMode is TestFIPSMode_Gate in a process that Go itself runs
// in FIPS mode, both ways of turning it on. In the strict one a call that
// reached unapproved standard library code by mistake would fail there.
func TestFIPSMode_RealMode(t *testing.T) {
	if os.Getenv(fipsChildEnv) != "" {
		if !fips140.Enabled() {
			t.Fatal("FIPS mode is not on in the child")
		}
		checkFIPSGate(t, true)
		return
	}
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("a wasm test binary cannot start another process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"on", "only"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(exe, "-test.run=^TestFIPSMode_RealMode$", "-test.v", "-test.count=1")
			cmd.Env = append(os.Environ(), fipsChildEnv+"=1", "GODEBUG=fips140="+mode)
			out, err := cmd.CombinedOutput()
			if bytes.Contains(out, []byte("FIPS 140-3 mode is not supported")) || bytes.Contains(out, []byte("FIPS 140-3 mode is incompatible")) {
				t.Skipf("Go has no FIPS mode on this build: %s", bytes.TrimSpace(out))
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if !bytes.Contains(out, []byte("--- PASS: TestFIPSMode_RealMode/HMACInto")) {
				t.Fatalf("the child did not run the checks:\n%s", out)
			}
		})
	}
}
