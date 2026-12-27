package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/deadpoets/secmem"
)

// sealableKey is what every key type has in common.
type sealableKey interface {
	Seal() error
	Unseal() error
	Destroy() error
}

var _ sealableKey = (*X25519Key)(nil) // the others: Signer and DecapsulationKey

// keySealCase is one key type for the tests below. build takes over buf, a
// buffer the test keeps a reference to. private is every method that needs
// the private key; public returns the public key and must always work.
type keySealCase struct {
	name    string
	secret  func(t *testing.T) *secmem.SecureBuffer
	build   func(buf *secmem.SecureBuffer) (sealableKey, error)
	private map[string]func(k sealableKey) error
	public  func(k sealableKey) ([]byte, error)
	null    sealableKey // a nil pointer of the type
	// others returns the buffers a key holds besides buf, or is nil.
	others func(k sealableKey) []*secmem.SecureBuffer
}

func sealTestSecret(n int) func(t *testing.T) *secmem.SecureBuffer {
	return func(t *testing.T) *secmem.SecureBuffer {
		b := mustBuffer(t, bytes.Repeat([]byte{0x3c}, n))
		t.Cleanup(func() { _ = b.Destroy() })
		return b
	}
}

// signAndVerify signs with k and checks the signature with the public key.
func signAndVerify(opts crypto.SignerOpts) func(k sealableKey) error {
	return func(k sealableKey) error {
		s := k.(crypto.Signer)
		msg := []byte("message")
		if opts.HashFunc() != 0 {
			d := sha256.Sum256(msg)
			msg = d[:]
		}
		sig, err := s.Sign(rand.Reader, msg, opts)
		if err != nil {
			return err
		}
		ok := false
		switch pub := s.Public().(type) {
		case ed25519.PublicKey:
			ok = ed25519.Verify(pub, msg, sig)
		case *ecdsa.PublicKey:
			ok = ecdsa.VerifyASN1(pub, msg, sig)
		case *rsa.PublicKey:
			ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, msg, sig) == nil
		}
		if !ok {
			return errors.New("the signature does not verify")
		}
		return nil
	}
}

// marshalled destroys what a Marshal method returned.
func marshalled(b *secmem.SecureBuffer, err error) error {
	if err != nil {
		return err
	}
	return b.Destroy()
}

func borrowNothing([]byte) error { return nil }

func decapsulationCase(name string, null sealableKey, build func(*secmem.SecureBuffer, ...Option) (DecapsulationKey, error), encap func([]byte, ...Option) ([]byte, *secmem.SecureBuffer, error)) keySealCase {
	return keySealCase{
		name: name, null: null, secret: sealTestSecret(64),
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) { return build(buf) },
		private: map[string]func(sealableKey) error{
			"Decapsulate": func(k sealableKey) error {
				dk := k.(DecapsulationKey)
				ek, err := dk.EncapsulationKeyBytes()
				if err != nil {
					return err
				}
				ct, sent, err := encap(ek)
				if err != nil {
					return err
				}
				defer sent.Destroy()
				got, err := dk.Decapsulate(ct)
				if err != nil {
					return err
				}
				defer got.Destroy()
				return got.WithBytesErr(func(g []byte) error {
					if eq, err := sent.ConstantTimeEqual(g); err != nil || !eq {
						return errors.Join(err, errors.New("the two sides disagree"))
					}
					return nil
				})
			},
			"WithSeed": func(k sealableKey) error {
				return k.(interface {
					WithSeed(func([]byte) error) error
				}).WithSeed(borrowNothing)
			},
			"Marshal": func(k sealableKey) error {
				return marshalled(k.(interface {
					MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error)
				}).MarshalPKCS8PrivateKey())
			},
		},
		public: func(k sealableKey) ([]byte, error) { return k.(DecapsulationKey).EncapsulationKeyBytes() },
	}
}

// signerPublic encodes a signer's public key.
func signerPublic(k sealableKey) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(k.(crypto.Signer).Public())
}

// keySealCases is every key type; keyseal_mldsa_test.go adds MLDSASigner.
var keySealCases = []keySealCase{
	{
		name: "Ed25519Signer", null: (*Ed25519Signer)(nil), secret: sealTestSecret(ed25519.SeedSize),
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) { return NewEd25519Signer(buf) },
		private: map[string]func(sealableKey) error{
			"Sign":           signAndVerify(crypto.Hash(0)),
			"WithSeed":       func(k sealableKey) error { return k.(*Ed25519Signer).WithSeed(borrowNothing) },
			"MarshalPKCS8":   func(k sealableKey) error { return marshalled(k.(*Ed25519Signer).MarshalPKCS8PrivateKey()) },
			"MarshalOpenSSH": func(k sealableKey) error { return marshalled(k.(*Ed25519Signer).MarshalOpenSSHPrivateKey("")) },
			"AsSSH": func(k sealableKey) error {
				s, err := AsSSH(k.(crypto.Signer))
				if err != nil {
					return err
				}
				_, err = s.Sign(rand.Reader, []byte("message"))
				return err
			},
		},
		public: signerPublic,
	},
	{
		name: "ECDSASigner", null: (*ECDSASigner)(nil), secret: sealTestSecret(32),
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) {
			return NewECDSASigner(elliptic.P256(), buf, AllowHeapTransients())
		},
		private: map[string]func(sealableKey) error{
			"Sign":       signAndVerify(crypto.SHA256),
			"WithScalar": func(k sealableKey) error { return k.(*ECDSASigner).WithScalar(borrowNothing) },
		},
		public: signerPublic,
	},
	{
		name: "RSASigner", null: (*RSASigner)(nil),
		secret: func(t *testing.T) *secmem.SecureBuffer { return cloneRSADER(t) },
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) {
			return NewRSASigner(buf, AllowHeapTransients())
		},
		private: map[string]func(sealableKey) error{
			"Sign":    signAndVerify(crypto.SHA256),
			"WithDER": func(k sealableKey) error { return k.(*RSASigner).WithDER(borrowNothing) },
		},
		public: signerPublic,
	},
	{
		name: "X25519Key", null: (*X25519Key)(nil), secret: sealTestSecret(32),
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) { return NewX25519Key(buf) },
		private: map[string]func(sealableKey) error{
			"SharedSecret":      func(k sealableKey) error { return marshalled(k.(*X25519Key).SharedSecret([32]byte{9})) },
			"WithScalar":        func(k sealableKey) error { return k.(*X25519Key).WithScalar(borrowNothing) },
			"ConstantTimeEqual": func(k sealableKey) error { _, err := k.(*X25519Key).ConstantTimeEqual(k.(*X25519Key)); return err },
			"MarshalPKCS8":      func(k sealableKey) error { return marshalled(k.(*X25519Key).MarshalPKCS8PrivateKey()) },
		},
		public: func(k sealableKey) ([]byte, error) { p, err := k.(*X25519Key).PublicKey(); return p[:], err },
	},
	decapsulationCase("MLKEM768Key", (*MLKEM768Key)(nil),
		func(b *secmem.SecureBuffer, o ...Option) (DecapsulationKey, error) { return NewMLKEM768Key(b, o...) }, Encapsulate768),
	decapsulationCase("MLKEM1024Key", (*MLKEM1024Key)(nil),
		func(b *secmem.SecureBuffer, o ...Option) (DecapsulationKey, error) { return NewMLKEM1024Key(b, o...) }, Encapsulate1024),
}

func (c keySealCase) newKey(t *testing.T) (sealableKey, *secmem.SecureBuffer) {
	t.Helper()
	buf := c.secret(t)
	k, err := c.build(buf)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Destroy() })
	return k, buf
}

// sealSteps calls each of fs and stops the test at the first error.
func sealSteps(t *testing.T, fs ...func() error) {
	t.Helper()
	for i, f := range fs {
		if err := f(); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("step %d: %v", i+1, err)
		}
	}
}

// TestKeySeal: what Seal and Unseal promise, for every key type. Every method
// that needs the private key refuses while sealed and works again afterwards,
// the public key never stops working, both calls are idempotent, and Destroy
// works on a sealed key.
func TestKeySeal(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			k, buf := c.newKey(t)
			want, err := c.public(k)
			if err != nil {
				t.Fatal(err)
			}
			check := func(state string, wantErr error) {
				t.Helper()
				for name, use := range c.private {
					if err := use(k); !errors.Is(err, wantErr) {
						skipIfLockRefused(t, err)
						t.Errorf("%s, %s: %v, want %v", state, name, err, wantErr)
					}
				}
				if got, err := c.public(k); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s: public key = %x, %v, want %x", state, got, err, want)
				}
			}
			check("new", nil)
			for range 2 {
				sealSteps(t, k.Seal, k.Seal)
				if !buf.IsSealed() {
					t.Fatal("Seal left the key's buffer open")
				}
				check("sealed", secmem.ErrSealed)
				sealSteps(t, k.Unseal, k.Unseal)
				check("unsealed", nil)
			}

			// The buffer the caller made is the key's: one state, either way.
			sealSteps(t, buf.Seal)
			check("buffer sealed", secmem.ErrSealed)
			sealSteps(t, k.Unseal)
			if buf.IsSealed() {
				t.Error("the key's Unseal left the caller's buffer sealed")
			}
			check("buffer sealed, key unsealed", nil)

			sealSteps(t, k.Seal, k.Destroy)
			check("destroyed while sealed", secmem.ErrDestroyed)
			for name, f := range map[string]func() error{
				"Seal": k.Seal, "Unseal": k.Unseal, "nil Seal": c.null.Seal, "nil Unseal": c.null.Unseal,
			} {
				if err := f(); !errors.Is(err, secmem.ErrDestroyed) {
					t.Errorf("%s of a key that is gone: %v, want ErrDestroyed", name, err)
				}
			}
		})
	}
}

// TestKeySeal_ParsedKeys: a key loaded from a file can be sealed through the
// interface the parser returns, without knowing its type.
func TestKeySeal_ParsedKeys(t *testing.T) {
	ed, err := GenerateEd25519Signer()
	if err != nil {
		t.Skipf("GenerateEd25519Signer: %v", err)
	}
	defer ed.Destroy()
	edFile, err := ed.MarshalPKCS8PrivateKey()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer edFile.Destroy()
	var s Signer
	if err := edFile.WithBytesErr(func(b []byte) (err error) { s, err = ParsePrivateKey(b); return err }); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	sealSteps(t, s.Seal)
	if _, err := s.Sign(nil, []byte("m"), crypto.Hash(0)); !errors.Is(err, secmem.ErrSealed) {
		t.Errorf("Sign with a sealed parsed key: %v, want ErrSealed", err)
	}
	sealSteps(t, s.Unseal)
	if err := signAndVerify(crypto.Hash(0))(s); err != nil {
		t.Errorf("after Unseal: %v", err)
	}

	kem, err := GenerateMLKEM768Key()
	if err != nil {
		t.Skipf("GenerateMLKEM768Key: %v", err)
	}
	defer kem.Destroy()
	kemFile, err := kem.MarshalPKCS8PrivateKey()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer kemFile.Destroy()
	var dk DecapsulationKey
	if err := kemFile.WithBytesErr(func(b []byte) (err error) { dk, err = ParseDecapsulationKey(b); return err }); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer dk.Destroy()
	sealSteps(t, dk.Seal)
	if _, err := dk.Decapsulate(make([]byte, 1088)); !errors.Is(err, secmem.ErrSealed) {
		t.Errorf("Decapsulate with a sealed parsed key: %v, want ErrSealed", err)
	}
}

// TestKeySeal_WaitsForAnOperation holds a borrow of the private key open and
// seals meanwhile: Seal must not return before the borrow ends, and the key
// must be readable to the end of it.
func TestKeySeal_WaitsForAnOperation(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			k, buf := c.newKey(t)
			borrowed, release := make(chan struct{}), make(chan struct{})
			ended := make(chan error, 1)
			go func() {
				ended <- buf.WithBytesErr(func(b []byte) error {
					close(borrowed)
					<-release
					if b[0] == 0 && b[len(b)-1] == 0 { // faults if the page was closed
						return errors.New("the key was gone before the borrow ended")
					}
					return nil
				})
			}()
			<-borrowed
			sealed := make(chan error, 1)
			go func() { sealed <- k.Seal() }()
			select {
			case err := <-sealed:
				t.Errorf("Seal returned (%v) while the key was in use", err)
				sealed <- err
			case <-time.After(50 * time.Millisecond):
			}
			close(release)
			if err := <-ended; err != nil {
				t.Error(err)
			}
			if err := <-sealed; err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
		})
	}
}

// TestKeySeal_Concurrent: goroutines that hold a mutex from Unseal to Seal
// never see ErrSealed; goroutines that do not may see it, and nothing else.
func TestKeySeal_Concurrent(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			k, _ := c.newKey(t)
			use := c.private["Sign"]
			for _, name := range []string{"Decapsulate", "SharedSecret"} {
				if f := c.private[name]; f != nil {
					use = f
				}
			}
			for _, locked := range []bool{true, false} {
				var mu sync.Mutex
				var wg sync.WaitGroup
				failed := make(chan error, 4)
				for range 4 {
					wg.Go(func() {
						for range 5 {
							if locked {
								mu.Lock()
							}
							errU := k.Unseal()
							errOp := use(k)
							errS := k.Seal()
							if locked {
								mu.Unlock()
							}
							if !locked && errors.Is(errOp, secmem.ErrSealed) {
								errOp = nil
							}
							if err := errors.Join(errU, errOp, errS); err != nil {
								failed <- err
								return
							}
						}
					})
				}
				wg.Wait()
				close(failed)
				for err := range failed {
					skipIfLockRefused(t, err)
					t.Errorf("mutex held: %v: %v", locked, err)
				}
			}
			sealSteps(t, k.Unseal)
			if err := use(k); err != nil {
				t.Errorf("afterwards: %v", err)
			}
		})
	}
}
