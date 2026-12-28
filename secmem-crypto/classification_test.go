//go:build !race && !asan

// Allocation counts and the memory profile are only meaningful without the
// race detector's instrumentation, so the -race jobs do not compile this file.
// CI runs it in test-noescape (linux/amd64, linux/arm64, windows/amd64) and in
// test-386-linux.

package secmemcrypto

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"io"
	"testing"

	"github.com/deadpoets/secmem"
)

// These tests pin the classification of each entry point in the README's
// "What each signer actually buys you" table. A "contained" entry point
// puts no secret on the heap: for the ones that allocate nothing at all
// that is AllocsPerRun == 0, and for Ed25519 signing it is exactly one
// allocation, the public signature. A "transient" entry point copies the
// secret through the heap by construction — the count here only records
// that it does; what is wiped and what is not is pinned by the live-wipe
// and tripwire tests (livewipe_test.go, rsawipe_test.go) and the docs name
// the remainder. A count that moves in either direction
// means the table needs re-reading, not the assertion loosening.

func TestClassification_Contained_SealFrom(t *testing.T) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	pt, err := secmem.NewBuffer(make([]byte, 1024))
	if err != nil {
		t.Skipf("NewBuffer: %v", err)
	}
	defer pt.Destroy()
	dst := make([]byte, 0, 1024+gcm.Overhead())
	if _, err := SealFrom(dst, gcm, nonce, pt, nil); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	got := testing.AllocsPerRun(200, func() {
		_, _ = SealFrom(dst[:0], gcm, nonce, pt, nil)
	})
	if got > 0 {
		t.Errorf("SealFrom: %.1f allocs/op, want 0 — the plaintext must be read from the buffer in place", got)
	}
}

// TestClassification_Contained_Ed25519Sign pins Sign at one allocation —
// the 64-byte signature — for a message up to ed25519NonceStackBytes: the
// SHA-512 digests, the edwards25519 scalars and points, and the nonce
// pre-image are all stack locals inside the Scrub window. A longer message
// adds exactly one more, the heap nonce pre-image, which is wiped.
func TestClassification_Contained_Ed25519Sign(t *testing.T) {
	s, err := GenerateEd25519Signer()
	if err != nil {
		t.Skipf("GenerateEd25519Signer: %v", err)
	}
	defer s.Destroy()
	for _, tc := range []struct {
		name string
		msg  []byte
		want float64
	}{
		{"short", []byte("hello"), 1},
		{"at the stack limit", make([]byte, ed25519NonceStackBytes), 1},
		{"over the stack limit", make([]byte, ed25519NonceStackBytes+1), 2},
	} {
		if _, err := s.Sign(nil, tc.msg, nil); err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		got := testing.AllocsPerRun(100, func() {
			_, _ = s.Sign(nil, tc.msg, nil)
		})
		if got != tc.want {
			t.Errorf("Ed25519Signer.Sign(%s): %.1f allocs/op, want %.0f — a new heap copy of secret material has appeared, or one disappeared; re-audit ed25519direct.go", tc.name, got, tc.want)
		}
	}
}

// TestClassification_Transient records that the standard-library-backed
// entry points copy the secret through the heap: each allocates, and the
// README classifies them accordingly. The assertion is deliberately weak
// (> 0); the strong claims about these paths are the wipe tests named at
// the top of this file.
func TestClassification_Transient(t *testing.T) {
	digest := sha256.Sum256([]byte("classify me"))
	ec, err := GenerateECDSASigner(elliptic.P256(), AllowHeapTransients())
	if err != nil {
		t.Skipf("GenerateECDSASigner: %v", err)
	}
	defer ec.Destroy()
	rs := testRSASigner(t)
	for _, tc := range []struct {
		name string
		op   func()
	}{
		{"ECDSASigner.Sign", func() { _, _ = ec.Sign(rand.Reader, digest[:], crypto.SHA256) }},
		{"RSASigner.Sign", func() { _, _ = rs.Sign(rand.Reader, digest[:], crypto.SHA256) }},
	} {
		tc.op()
		if got := testing.AllocsPerRun(5, tc.op); got == 0 {
			t.Errorf("%s: 0 allocs/op — it no longer copies through the heap; promote it in the README table", tc.name)
		}
	}
}

// TestClassification_Contained_X25519 pins X25519Key as contained: the
// ladder runs over the borrowed scalar, so PublicKey allocates nothing and
// SharedSecret allocates exactly what the SecureBuffer it returns costs — a
// NewEmptyBuffer of the same size, measured alongside — and nothing more.
func TestClassification_Contained_X25519(t *testing.T) {
	x, err := GenerateX25519Key()
	if err != nil {
		t.Skipf("GenerateX25519Key: %v", err)
	}
	defer x.Destroy()
	peer, err := x.PublicKey()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if got := testing.AllocsPerRun(100, func() { _, _ = x.PublicKey() }); got != 0 {
		t.Errorf("X25519Key.PublicKey: %.1f allocs/op, want 0", got)
	}
	bufferOnly := testing.AllocsPerRun(100, func() {
		b, err := secmem.NewEmptyBuffer(32)
		if err == nil {
			_ = b.Destroy()
		}
	})
	shared := testing.AllocsPerRun(100, func() {
		s, err := x.SharedSecret(peer)
		if err == nil {
			_ = s.Destroy()
		}
	})
	if shared != bufferOnly {
		t.Errorf("X25519Key.SharedSecret: %.1f allocs/op, want %.1f (the returned SecureBuffer's own, and nothing else)", shared, bufferOnly)
	}
}

var classificationSink hash.Hash

// TestClassification_Contained_HKDFHMAC pins the HKDF and HMAC functions named
// after a hash as contained: the only allocation each makes is the one digest
// instance it asks the constructor for, to identify the hash — measured
// alongside, so the count is "the probe, and nothing else".
func TestClassification_Contained_HKDFHMAC(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	info := []byte("info")
	for _, tc := range []struct {
		name string
		size int
		// The probe through a constructor value, stored where it escapes, the
		// way the library receives it — a direct sha256.New() would stay on the
		// stack and count as nothing.
		ctor func() hash.Hash
		op   func(out *secmem.SecureBuffer) error
	}{
		{"HKDFSHA256Into", 32, sha256.New, func(out *secmem.SecureBuffer) error { return HKDFSHA256Into(secret, nil, info, out) }},
		{"HMACSHA256Into", 32, sha256.New, func(out *secmem.SecureBuffer) error { return HMACSHA256Into(secret, info, out) }},
		{"HKDFSHA384Into", 48, sha512.New384, func(out *secmem.SecureBuffer) error { return HKDFSHA384Into(secret, nil, info, out) }},
		{"HMACSHA384Into", 48, sha512.New384, func(out *secmem.SecureBuffer) error { return HMACSHA384Into(secret, info, out) }},
		{"HKDFSHA512Into", 64, sha512.New, func(out *secmem.SecureBuffer) error { return HKDFSHA512Into(secret, nil, info, out) }},
		{"HMACSHA512Into", 64, sha512.New, func(out *secmem.SecureBuffer) error { return HMACSHA512Into(secret, info, out) }},
	} {
		out, err := secmem.NewEmptyBuffer(tc.size)
		if err != nil {
			t.Skipf("NewEmptyBuffer: %v", err)
		}
		probeOnly := testing.AllocsPerRun(100, func() { classificationSink = tc.ctor() })
		if err := tc.op(out); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := testing.AllocsPerRun(100, func() { _ = tc.op(out) }); got != probeOnly {
			t.Errorf("%s: %.1f allocs/op, want %.1f (the hash probe alone)", tc.name, got, probeOnly)
		}
		_ = out.Destroy()
	}
}

// TestClassification_Contained_HMACEveryHash is the same for HMAC over every
// hash that runs in place: finding out that the constructor's digest is empty
// must cost no allocation, whatever its type.
func TestClassification_Contained_HMACEveryHash(t *testing.T) {
	key, info := []byte("key"), []byte("info")
	for _, h := range inPlaceHashes {
		out, err := secmem.NewEmptyBuffer(h.id.size())
		if err != nil {
			t.Skipf("NewEmptyBuffer: %v", err)
		}
		probeOnly := testing.AllocsPerRun(100, func() { classificationSink = h.new() })
		op := func() { _ = HMACInto(h.new, key, info, out) }
		op()
		if got := testing.AllocsPerRun(100, op); got != probeOnly {
			t.Errorf("HMACInto over %s: %.1f allocs/op, want %.1f (the hash probe alone)", h.name, got, probeOnly)
		}
		_ = out.Destroy()
	}
}

// TestClassification_EncapsulationKeyBytesDoesNotExpand pins the cache:
// the public key costs one allocation (the returned copy), where an expansion
// would add a goroutine and its closure.
func TestClassification_EncapsulationKeyBytesDoesNotExpand(t *testing.T) {
	mk, err := GenerateMLKEM768Key()
	if err != nil {
		t.Skipf("GenerateMLKEM768Key: %v", err)
	}
	defer mk.Destroy()
	if got := testing.AllocsPerRun(50, func() { _, _ = mk.EncapsulationKeyBytes() }); got != 1 {
		t.Errorf("EncapsulationKeyBytes: %.1f allocs/op, want 1 (the returned copy)", got)
	}
}
