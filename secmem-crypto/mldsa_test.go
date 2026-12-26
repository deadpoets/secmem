//go:build go1.27

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/deadpoets/secmem"

	keygen "github.com/deadpoets/secmem/secmem-crypto/internal/mldsa"
)

var (
	_ crypto.Signer        = (*MLDSASigner)(nil)
	_ crypto.MessageSigner = (*MLDSASigner)(nil)
)

var mldsaAllParams = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

// mldsaBudget raises the process's lock budget once: every signer holds
// about 92 KiB locked, and the parallel tests hold several at a time, which
// the default Windows working-set minimum does not cover. Raising it is what
// a program holding ML-DSA keys does at startup (see the type comment).
var mldsaBudget = sync.OnceFunc(func() { _, _ = secmem.EnsureMemlockLimit(64 << 20) })

func mldsaEach(t *testing.T, f func(t *testing.T, params mldsa.Parameters)) {
	t.Helper()
	mldsaBudget()
	for _, p := range mldsaAllParams {
		t.Run(p.String(), func(t *testing.T) {
			t.Parallel()
			f(t, p)
		})
	}
}

// mldsaSignerFromSeed builds a signer from seed.
func mldsaSignerFromSeed(t testing.TB, params mldsa.Parameters, seed []byte) *MLDSASigner {
	t.Helper()
	buf, err := secmem.NewBuffer(bytes.Clone(seed))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Skipf("NewBuffer: %v", err)
	}
	s, err := NewMLDSASigner(params, buf)
	if err != nil {
		_ = buf.Destroy()
		skipIfLockRefused(t, err)
		t.Fatalf("NewMLDSASigner: %v", err)
	}
	return s
}

// signDeterministicInPlace runs the standard library's deterministic sign on
// the key in s's buffer. The signer does not offer it; the test uses it to
// compare against known answers.
func signDeterministicInPlace(s *MLDSASigner, msg []byte) ([]byte, error) {
	var sig []byte
	err := s.keyBuf.WithBytesErr(func(region []byte) error {
		sk, err := mldsaRegionKey(region)
		if err != nil {
			return err
		}
		sig, err = sk.SignDeterministic(msg, nil)
		return err
	})
	return sig, err
}

// TestMLDSASigner_Accumulated is crypto/mldsa's own known-answer test
// (TestAccumulated, 100 keys per set) run through this type: each seed
// becomes a signer, and the public key and a deterministic signature made
// by the key in the locked buffer are hashed. The expected digests are the
// standard library's, so a copy into the buffer that lost or shifted any
// byte of the key fails here.
func TestMLDSASigner_Accumulated(t *testing.T) {
	want := map[string]string{
		"ML-DSA-44": "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4",
		"ML-DSA-65": "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199",
		"ML-DSA-87": "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b",
	}
	mldsaEach(t, func(t *testing.T, params mldsa.Parameters) {
		s := sha3.NewSHAKE128()
		o := sha3.NewSHAKE128()
		seed := make([]byte, mldsa.PrivateKeySize)
		for range 100 {
			_, _ = s.Read(seed)
			k := mldsaSignerFromSeed(t, params, seed)
			pk := k.Public().(*mldsa.PublicKey).Bytes()
			_, _ = o.Write(pk)
			sig, err := signDeterministicInPlace(k, nil)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("SignDeterministic: %v", err)
			}
			_, _ = o.Write(sig)
			if err := k.Destroy(); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
		}
		sum := make([]byte, 32)
		_, _ = o.Read(sum)
		if got := hex.EncodeToString(sum); got != want[params.String()] {
			t.Errorf("accumulated digest %s, want %s", got, want[params.String()])
		}
	})
}

func TestMLDSASigner_SignVerify(t *testing.T) {
	mldsaEach(t, func(t *testing.T, params mldsa.Parameters) {
		k, err := GenerateMLDSASigner(params)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("GenerateMLDSASigner: %v", err)
		}
		defer k.Destroy()
		if k.Parameters() != params {
			t.Fatalf("Parameters() = %v, want %v", k.Parameters(), params)
		}
		pub, ok := k.Public().(*mldsa.PublicKey)
		if !ok || pub.Parameters() != params {
			t.Fatalf("Public() = %T %v", k.Public(), pub)
		}
		msg := []byte("secmem ML-DSA sign/verify")

		sig, err := k.Sign(nil, msg, nil)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Sign: %v", err)
		}
		if len(sig) != params.SignatureSize() {
			t.Fatalf("signature is %d bytes, want %d", len(sig), params.SignatureSize())
		}
		if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
			t.Fatalf("Verify: %v", err)
		}
		// Hedged: two signatures of the same message differ.
		sig2, err := k.SignMessage(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("SignMessage: %v", err)
		}
		if bytes.Equal(sig, sig2) {
			t.Error("two signatures of one message are identical: signing is not hedged")
		}
		if err := mldsa.Verify(pub, msg, sig2, nil); err != nil {
			t.Fatalf("Verify(SignMessage): %v", err)
		}
		if err := mldsa.Verify(pub, []byte("another message"), sig, nil); err == nil {
			t.Error("a signature verified for a different message")
		}

		// Context string.
		ctx := &mldsa.Options{Context: "secmem-test"}
		sig, err = k.Sign(nil, msg, ctx)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Sign(context): %v", err)
		}
		if err := mldsa.Verify(pub, msg, sig, ctx); err != nil {
			t.Fatalf("Verify(context): %v", err)
		}
		if err := mldsa.Verify(pub, msg, sig, nil); err == nil {
			t.Error("a signature made under a context verified without it")
		}
		if _, err := k.Sign(nil, msg, &mldsa.Options{Context: strings.Repeat("x", 256)}); err == nil {
			t.Error("Sign accepted a 256-byte context")
		}

		// External μ, computed as FIPS 204 does for an empty context.
		h := sha3.NewSHAKE256()
		_, _ = h.Write(pub.Bytes())
		var tr [64]byte
		_, _ = h.Read(tr[:])
		h = sha3.NewSHAKE256()
		_, _ = h.Write(tr[:])
		_, _ = h.Write([]byte{0, 0})
		_, _ = h.Write(msg)
		mu := make([]byte, 64)
		_, _ = h.Read(mu)
		sig, err = k.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Sign(MLDSAMu): %v", err)
		}
		if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
			t.Fatalf("Verify of an external-μ signature: %v", err)
		}

		// A prehash is refused, not silently signed as a message.
		if _, err := k.Sign(nil, msg, crypto.SHA256); err == nil {
			t.Error("Sign accepted crypto.SHA256 opts")
		}
	})
}

// TestMLDSASigner_SeedRoundTrip: the seed WithSeed lends is the standard
// encoding — crypto/mldsa expands it to the same public key, and verifies
// the signer's signature under that key — and a signer rebuilt from it is
// the same key.
func TestMLDSASigner_SeedRoundTrip(t *testing.T) {
	mldsaEach(t, func(t *testing.T, params mldsa.Parameters) {
		k, err := GenerateMLDSASigner(params)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("GenerateMLDSASigner: %v", err)
		}
		defer k.Destroy()
		var seed []byte
		if err := k.WithSeed(func(s []byte) error {
			seed = bytes.Clone(s) //nolint:secmem-lint // test egress of a throwaway key, to check it against the standard library
			return nil
		}); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("WithSeed: %v", err)
		}
		if len(seed) != mldsa.PrivateKeySize {
			t.Fatalf("seed is %d bytes", len(seed))
		}
		std, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			t.Fatalf("mldsa.NewPrivateKey: %v", err)
		}
		if !k.Equal(std.PublicKey()) || !std.PublicKey().Equal(k.Public()) {
			t.Fatal("the seed does not expand to the signer's public key")
		}
		msg := []byte("round trip")
		sig, err := k.Sign(nil, msg, nil)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Sign: %v", err)
		}
		if err := mldsa.Verify(std.PublicKey(), msg, sig, nil); err != nil {
			t.Fatalf("stdlib key does not verify the signer's signature: %v", err)
		}
		want, err := std.SignDeterministic(msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := signDeterministicInPlace(k, msg)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("the key in the buffer signs differently from the standard library's key")
		}
		k2 := mldsaSignerFromSeed(t, params, seed)
		defer k2.Destroy()
		if !k2.Equal(k.Public()) {
			t.Fatal("a signer rebuilt from the seed has a different public key")
		}
		// The same seed under another parameter set is another key.
		other := mldsa.MLDSA65()
		if params == other {
			other = mldsa.MLDSA87()
		}
		k3 := mldsaSignerFromSeed(t, other, seed)
		defer k3.Destroy()
		if k3.Equal(k.Public()) || k3.Parameters() == params {
			t.Fatal("the same seed gave the same key under another parameter set")
		}
	})
}

func TestMLDSASigner_Validation(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	if _, err := GenerateMLDSASigner(mldsa.Parameters{}); !errors.Is(err, errMLDSAParams) {
		t.Errorf("GenerateMLDSASigner(zero params) = %v", err)
	}
	if _, err := NewMLDSASigner(mldsa.MLDSA65(), nil); err == nil {
		t.Error("NewMLDSASigner(nil) succeeded")
	}
	short, err := secmem.NewBuffer(make([]byte, 31))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Skipf("NewBuffer: %v", err)
	}
	defer short.Destroy()
	if _, err := NewMLDSASigner(mldsa.MLDSA65(), short); !errors.Is(err, ErrBadSeedLength) {
		t.Errorf("31-byte seed: %v, want ErrBadSeedLength", err)
	}
	if short.IsDestroyed() {
		t.Error("a failed constructor destroyed the caller's buffer")
	}
	seed, err := secmem.NewBuffer(make([]byte, 32))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Skipf("NewBuffer: %v", err)
	}
	defer seed.Destroy()
	if _, err := NewMLDSASigner(mldsa.Parameters{}, seed); !errors.Is(err, errMLDSAParams) {
		t.Errorf("NewMLDSASigner(zero params) = %v", err)
	}
	if seed.IsDestroyed() {
		t.Error("a failed constructor destroyed the caller's buffer")
	}
	_ = seed.Destroy()
	if _, err := NewMLDSASigner(mldsa.MLDSA65(), seed); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("destroyed seed: %v, want ErrDestroyed", err)
	}

	var nilSigner *MLDSASigner
	if nilSigner.Public() != nil || nilSigner.Equal(nil) || nilSigner.Destroy() != nil {
		t.Error("nil receiver misbehaves")
	}
	if _, err := nilSigner.Sign(nil, nil, nil); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("nil Sign: %v", err)
	}
	if err := nilSigner.WithSeed(func([]byte) error { return nil }); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("nil WithSeed: %v", err)
	}
}

// TestMLDSASigner_DestroyRefuses: after Destroy both buffers are gone, the
// signer refuses, and its public half keeps working. That Destroy and an
// emergency wipe zero the key is TestMLDSASignerRefusesAfterWipeAllSecrets.
func TestMLDSASigner_DestroyRefuses(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k, err := GenerateMLDSASigner(mldsa.MLDSA87())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	pub := k.Public()
	if err := k.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !k.keyBuf.IsDestroyed() || !k.seedBuf.IsDestroyed() {
		t.Error("Destroy left a buffer live")
	}
	if err := k.Destroy(); err != nil {
		t.Errorf("second Destroy: %v", err)
	}
	if _, err := k.Sign(nil, []byte("x"), nil); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("Sign after Destroy: %v, want ErrDestroyed", err)
	}
	if err := k.WithSeed(func([]byte) error { return nil }); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("WithSeed after Destroy: %v, want ErrDestroyed", err)
	}
	if !k.Equal(pub) || k.Public() == nil {
		t.Error("the public half stopped working after Destroy")
	}
}

// TestMLDSASigner_NoHeapExpansion: neither construction nor Sign puts an
// expanded key on the heap. crypto/mldsa's own constructor allocates two, 88
// KiB each, and is measured beside it as the control. The residue scan is
// what looks for the key's bytes; this fails faster and says why. Not
// parallel: it reads the process's allocation total.
func TestMLDSASigner_NoHeapExpansion(t *testing.T) {
	mldsaBudget()
	seed := bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize)
	warm := mldsaSignerFromSeed(t, mldsa.MLDSA87(), seed) // the self-check allocates, once
	defer warm.Destroy()
	allocated := func(f func()) uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	control := allocated(func() {
		if _, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed); err != nil {
			t.Error(err)
		}
	})
	if control < uint64(mldsaKeySize) {
		t.Fatalf("the control allocated %d bytes: this test is not measuring", control)
	}
	var k *MLDSASigner
	if n := allocated(func() { k = mldsaSignerFromSeed(t, mldsa.MLDSA87(), seed) }); n >= uint64(mldsaKeySize)/2 {
		t.Errorf("construction allocated %d heap bytes: room for expanded key material", n)
	}
	defer k.Destroy()
	if n := allocated(func() {
		if _, err := k.Sign(nil, []byte("x"), nil); err != nil {
			skipIfLockRefused(t, err)
			t.Error(err)
		}
	}); n >= uint64(mldsaKeySize)/2 {
		t.Errorf("Sign allocated %d heap bytes: room for expanded key material", n)
	}
}

// TestMLDSAExpansion_MatchesStandardLibrary compares internal/mldsa's
// expanded key with crypto/mldsa's, every byte, for random seeds. The
// self-check in mldsaLayoutErr does this once per process for one seed.
func TestMLDSAExpansion_MatchesStandardLibrary(t *testing.T) {
	t.Parallel()
	ours := new(keygen.PrivateKey)
	view := unsafe.Slice((*byte)(unsafe.Pointer(ours)), mldsaKeySize)
	for _, params := range mldsaAllParams {
		for range 200 {
			var seed [32]byte
			_, _ = rand.Read(seed[:])
			theirs, err := mldsa.NewPrivateKey(params, seed[:])
			if err != nil {
				t.Fatal(err)
			}
			if !keygen.ExpandInto(ours, &seed, mldsaSet(params)) {
				t.Fatalf("%s refused", params)
			}
			if !bytes.Equal(view, mldsaKeyBytes(theirs)) {
				t.Fatalf("%s: expansion of %x differs from the standard library's", params, seed)
			}
			if !bytes.Equal(ours.PublicBytes(), theirs.PublicKey().Bytes()) {
				t.Fatalf("%s: public key of %x differs", params, seed)
			}
		}
	}
	if keygen.ExpandInto(ours, new([32]byte), 0) {
		t.Error("an unknown parameter set was accepted")
	}
}

// TestMLDSAPrivateKey_PointerFree is the tripwire for the assumption the
// whole type rests on: crypto/mldsa.PrivateKey contains no pointer, so its
// value may live in memory the collector does not scan and be wiped with
// plain stores. It also pins the size this package allocates for it and
// checks that the reflective walk does catch a reference type.
func TestMLDSAPrivateKey_PointerFree(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	if err := mldsaLayoutErr(); err != nil {
		t.Fatalf("crypto/mldsa.PrivateKey is no longer pointer-free on this toolchain — MLDSASigner cannot hold it in a buffer: %v", err)
	}
	typ := reflect.TypeFor[mldsa.PrivateKey]()
	if int(typ.Size()) != mldsaKeySize {
		t.Fatalf("size %d, mldsaKeySize %d", typ.Size(), mldsaKeySize)
	}
	// 88 KiB of expanded key on go1.27: a much smaller value means the
	// standard library no longer keeps the expanded secrets in the struct,
	// and the claims in the type comment need re-measuring.
	if mldsaKeySize < 80<<10 {
		t.Fatalf("mldsa.PrivateKey is %d bytes; the type comment's account of it is stale", mldsaKeySize)
	}
	if typ.Align() > 8 {
		t.Fatalf("mldsa.PrivateKey needs %d-byte alignment", typ.Align())
	}
	withPtr := reflect.StructOf([]reflect.StructField{
		{Name: "A", Type: reflect.TypeFor[[4]uint32]()},
		{Name: "B", Type: reflect.StructOf([]reflect.StructField{{Name: "P", Type: reflect.TypeFor[*int]()}})},
	})
	if err := mldsaPointerFree(withPtr, "withPtr"); err == nil || !strings.Contains(err.Error(), "withPtr.B.P") {
		t.Errorf("a pointer field was not reported: %v", err)
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[[]byte](), reflect.TypeFor[string](), reflect.TypeFor[any](), reflect.TypeFor[map[int]int](), reflect.TypeFor[func()]()} {
		if err := mldsaPointerFree(typ, "x"); err == nil {
			t.Errorf("%v was accepted as pointer-free", typ)
		}
	}
}

// TestMLDSASigner_LayoutFailureRefuses: when the layout check fails, the
// constructor fails closed, before anything is expanded. Swaps a package
// var; not parallel.
func TestMLDSASigner_LayoutFailureRefuses(t *testing.T) {
	mldsaBudget()
	orig := mldsaLayoutErr
	defer func() { mldsaLayoutErr = orig }()
	mldsaLayoutErr = func() error { return errors.New("simulated pointer field") }
	if k, err := GenerateMLDSASigner(mldsa.MLDSA44()); err == nil {
		_ = k.Destroy()
		t.Fatal("constructor succeeded with a failing layout check")
	} else if !strings.Contains(err.Error(), "simulated") {
		skipIfLockRefused(t, err)
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestMLDSASigner_NotGated: nothing this type does leaves the key on the
// heap, so a build that refuses RSA and ECDSA keys builds it without opt-in.
func TestMLDSASigner_NotGated(t *testing.T) {
	mldsaBudget()
	withPolicy(t, false, func() {
		k, err := GenerateMLDSASigner(mldsa.MLDSA65())
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("GenerateMLDSASigner under a refusing policy: %v", err)
		}
		_ = k.Destroy()
		seed, err := secmem.NewBuffer(bytes.Repeat([]byte{0x5A}, 32))
		if err != nil {
			skipIfLockRefused(t, err)
			t.Skipf("NewBuffer: %v", err)
		}
		k, err = NewMLDSASigner(mldsa.MLDSA65(), seed)
		if err != nil {
			_ = seed.Destroy()
			skipIfLockRefused(t, err)
			t.Fatalf("NewMLDSASigner under a refusing policy: %v", err)
		}
		_ = k.Destroy()
	})
}

// TestMLDSASigner_Seal: Seal closes both buffers, the expanded key's too,
// and Unseal gives a working signer back. Both are idempotent.
func TestMLDSASigner_Seal(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k, err := GenerateMLDSASigner(mldsa.MLDSA65())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	defer k.Destroy()
	for range 2 {
		for range 2 {
			if err := k.Seal(); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("Seal: %v", err)
			}
		}
		if !k.keyBuf.IsSealed() || !k.seedBuf.IsSealed() {
			t.Fatalf("after Seal: expanded key sealed=%v, seed sealed=%v", k.keyBuf.IsSealed(), k.seedBuf.IsSealed())
		}
		if _, err := k.Sign(nil, []byte("x"), nil); !errors.Is(err, secmem.ErrSealed) {
			t.Errorf("Sign while sealed: %v, want ErrSealed", err)
		}
		if err := k.WithSeed(func([]byte) error { return nil }); !errors.Is(err, secmem.ErrSealed) {
			t.Errorf("WithSeed while sealed: %v, want ErrSealed", err)
		}
		for range 2 {
			if err := k.Unseal(); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("Unseal: %v", err)
			}
		}
		sig, err := k.Sign(nil, []byte("x"), nil)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Sign after Unseal: %v", err)
		}
		if err := mldsa.Verify(k.Public().(*mldsa.PublicKey), []byte("x"), sig, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if err := k.Destroy(); err != nil {
		t.Fatalf("Destroy while sealed: %v", err)
	}
	var none *MLDSASigner
	for name, err := range map[string]error{"Seal": k.Seal(), "Unseal": k.Unseal(), "nil Seal": none.Seal(), "nil Unseal": none.Unseal()} {
		if !errors.Is(err, secmem.ErrDestroyed) {
			t.Errorf("%s after Destroy: %v, want ErrDestroyed", name, err)
		}
	}
}

// TestMLDSASigner_SealFailureLeavesItUsable: the seed's buffer is gone, so
// Seal cannot finish, and must not leave the expanded key's sealed alone.
func TestMLDSASigner_SealFailureLeavesItUsable(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k := mldsaSignerFromSeed(t, mldsa.MLDSA44(), bytes.Repeat([]byte{0x11}, 32))
	defer k.Destroy()
	_ = k.seedBuf.Destroy()
	if err := k.Seal(); !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("Seal: %v, want ErrDestroyed", err)
	}
	if k.keyBuf.IsSealed() {
		t.Error("a failed Seal left the expanded key's buffer sealed")
	}
}

// TestMLDSASigner_DestroyedSeedRefuses: destroying the seed's buffer through
// a retained reference stops Sign, as for Ed25519Signer.
func TestMLDSASigner_DestroyedSeedRefuses(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k := mldsaSignerFromSeed(t, mldsa.MLDSA44(), bytes.Repeat([]byte{0x22}, 32))
	defer k.Destroy()
	_ = k.seedBuf.Destroy()
	if _, err := k.Sign(nil, []byte("x"), nil); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("Sign with a destroyed seed: %v, want ErrDestroyed", err)
	}
}

type mldsaHostileOpts struct{ f func() }

func (o mldsaHostileOpts) HashFunc() crypto.Hash { o.f(); return 0 }

// TestMLDSASigner_OptsPanicAndGoexit: SignerOpts is the caller's code. Its
// panic reaches the caller although Sign runs on another goroutine, a Goexit
// is an error and not a nil signature, and the signer still works.
func TestMLDSASigner_OptsPanicAndGoexit(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k := mldsaSignerFromSeed(t, mldsa.MLDSA44(), bytes.Repeat([]byte{0x44}, 32))
	defer k.Destroy()
	func() {
		defer func() {
			if r := recover(); r != "from opts" {
				t.Errorf("recovered %v, want the panic from opts", r)
			}
		}()
		_, _ = k.Sign(nil, []byte("x"), mldsaHostileOpts{func() { panic("from opts") }})
	}()
	if !secmem.RuntimeSecretActive() { // there it is the caller's goroutine that exits
		if sig, err := k.Sign(nil, []byte("x"), mldsaHostileOpts{runtime.Goexit}); err == nil || sig != nil {
			t.Errorf("Sign with a Goexit in opts = %d bytes, %v; want an error", len(sig), err)
		}
	}
	if _, err := k.Sign(nil, []byte("x"), nil); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("Sign afterwards: %v", err)
	}
}

// TestMLDSASigner_SealedSeedRefuses: sealing the seed buffer through a
// retained reference stops Sign, as for Ed25519Signer.
func TestMLDSASigner_SealedSeedRefuses(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	seed, err := secmem.NewBuffer(bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Skipf("NewBuffer: %v", err)
	}
	k, err := NewMLDSASigner(mldsa.MLDSA44(), seed)
	if err != nil {
		_ = seed.Destroy()
		skipIfLockRefused(t, err)
		t.Fatalf("NewMLDSASigner: %v", err)
	}
	defer k.Destroy()
	if err := seed.Seal(); err != nil {
		t.Skipf("Seal: %v", err)
	}
	if _, err := k.Sign(nil, []byte("x"), nil); !errors.Is(err, secmem.ErrSealed) {
		t.Errorf("Sign with a sealed seed: %v, want ErrSealed", err)
	}
	if err := seed.Unseal(); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if _, err := k.Sign(nil, []byte("x"), nil); err != nil {
		t.Errorf("Sign after Unseal: %v", err)
	}
}

func TestMLDSASigner_ConcurrentSign(t *testing.T) {
	mldsaBudget()
	t.Parallel()
	k, err := GenerateMLDSASigner(mldsa.MLDSA65())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	defer k.Destroy()
	pub := k.Public().(*mldsa.PublicKey)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Go(func() {
			msg := []byte{byte(i)}
			for range 4 {
				sig, err := k.Sign(nil, msg, nil)
				if err == nil {
					err = mldsa.Verify(pub, msg, sig, nil)
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		skipIfLockRefused(t, err)
		t.Error(err)
	}
}

const mldsaWipedChildEnv = "SECMEMCRYPTO_TEST_MLDSA_WIPED_CHILD"

// TestMLDSASignerRefusesAfterWipeAllSecrets is TestKeysRefuseAfterWipeAllSecrets
// for MLDSASigner, which exists only on go1.27: after an emergency wipe that
// leaves the buffers mapped, the expanded key in its buffer reads as zero
// through a view held from before the wipe, and Sign and WithSeed return
// secmem.ErrWiped and produce nothing — the standard library would refuse a
// zero key anyway, but the refusal must come from the buffer, not from it.
// Runs in a re-executed copy of the test binary, since the wipe reaches every
// buffer in the process.
func TestMLDSASignerRefusesAfterWipeAllSecrets(t *testing.T) {
	mldsaBudget()
	if os.Getenv(mldsaWipedChildEnv) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMLDSASignerRefusesAfterWipeAllSecrets$", "-test.v")
		cmd.Env = append(os.Environ(), mldsaWipedChildEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("child: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "--- SKIP") {
			t.Skipf("child skipped:\n%s", out)
		}
		return
	}

	k, err := GenerateMLDSASigner(mldsa.MLDSA44())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	defer func() { _ = k.Destroy() }()
	var keyView, seedView []byte
	// Views kept past the borrow on purpose: the buffers stay mapped after
	// WipeAllSecrets, and reading them through these is the proof.
	_ = k.keyBuf.WithBytesErr(func(b []byte) error { keyView = b; return nil })   //nolint:secmem-lint // see above
	_ = k.seedBuf.WithBytesErr(func(b []byte) error { seedView = b; return nil }) //nolint:secmem-lint // see above
	if bytes.Equal(keyView, make([]byte, len(keyView))) || bytes.Equal(seedView, make([]byte, len(seedView))) {
		t.Fatal("a buffer is zero before the wipe")
	}
	if sig, err := k.Sign(nil, []byte("before"), nil); err != nil || sig == nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Sign before the wipe: %v", err)
	}

	if err := secmem.WipeAllSecrets(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WipeAllSecrets: %v", err)
	}

	if !bytes.Equal(keyView, make([]byte, len(keyView))) {
		t.Error("the expanded key is not zero after WipeAllSecrets")
	}
	if !bytes.Equal(seedView, make([]byte, len(seedView))) {
		t.Error("the seed is not zero after WipeAllSecrets")
	}
	sig, err := k.Sign(nil, []byte("after"), nil)
	if !errors.Is(err, secmem.ErrWiped) || sig != nil {
		t.Errorf("Sign after WipeAllSecrets: sig=%d bytes err=%v, want secmem.ErrWiped", len(sig), err)
	}
	called := false
	if err := k.WithSeed(func([]byte) error { called = true; return nil }); !errors.Is(err, secmem.ErrWiped) || called {
		t.Errorf("WithSeed after WipeAllSecrets: called=%v err=%v, want secmem.ErrWiped", called, err)
	}
}
