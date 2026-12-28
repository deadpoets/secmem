package secmem

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// referenceKeystream is Seal's keystream computed with crypto/hmac, from the
// construction as sealauth.go writes it down rather than from its code.
func referenceKeystream(prekey []byte, id uint64, nonce []byte, total int) []byte {
	root := sha512.Sum512(prekey)
	var ks []byte
	for j := uint64(0); len(ks) < total; j++ {
		m := hmac.New(sha512.New, root[:])
		m.Write([]byte("secmem/seal/v1/enc"))
		_ = binary.Write(m, binary.BigEndian, id)
		m.Write(nonce)
		_ = binary.Write(m, binary.BigEndian, uint64(total))
		_ = binary.Write(m, binary.BigEndian, j)
		ks = m.Sum(ks)
	}
	return ks[:total]
}

// atRest copies the region as it sits while buf is sealed.
func atRest(t *testing.T, buf *SecureBuffer) []byte {
	t.Helper()
	if err := mprotectSecretMem(buf.region(), 1); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("mprotect READ: %v", err)
	}
	out := bytes.Clone(buf.region().inner)
	if err := mprotectSecretMem(buf.region(), 0); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("mprotect NONE: %v", err)
	}
	return out
}

// withoutPlatformCipher leaves only the keystream, so a test sees that layer
// by itself on Windows too. Swaps package vars: no t.Parallel in its callers.
func withoutPlatformCipher(t *testing.T) {
	t.Helper()
	orig := sealEncrypt
	sealEncrypt = func(secRegion) (bool, error) { return false, nil }
	t.Cleanup(func() { sealEncrypt = orig })
}

// TestSealXORKeystream_KnownAnswer pins the cipher: against an independent
// computation, across the chunk boundary, and against a fixed vector so that a
// change to the label or layout is a deliberate new version.
func TestSealXORKeystream_KnownAnswer(t *testing.T) {
	prekey := make([]byte, sealPrekeyLen)
	for i := range prekey {
		prekey[i] = byte(i * 7)
	}
	var nonce [sealNonceLen]byte
	for i := range nonce {
		nonce[i] = byte(0xF0 + i)
	}
	const id = 0x0123456789abcdef
	total := sealChunkLen + 4096 + 24 // ends inside a block
	want := referenceKeystream(prekey, id, nonce[:], total)

	got := make([]byte, total)
	for off := 0; off < total; off += sealChunkLen {
		sealXORKeystream(got[off:min(off+sealChunkLen, total)], prekey, id, &nonce, total, off)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("keystream disagrees with crypto/hmac")
	}
	const pinned = "8f01cb2225fb8de02f64a92e37032fb1edffe8871be06c3b47805b01be167822"
	if h := hex.EncodeToString(got[:32]); h != pinned {
		t.Fatalf("keystream starts %s, not the pinned vector; a changed construction needs a new label version", h)
	}
	if n := testing.AllocsPerRun(20, func() { sealXORKeystream(got[:4096], prekey, id, &nonce, total, 0) }); n != 0 && !asanEnabled {
		t.Fatalf("sealXORKeystream allocates %v times per call; the key must stay off the heap", n)
	}
}

// TestSeal_RegionIsKeystreamCiphertext checks the bytes a sealed region really
// holds: the whole region, canary slack included, XORed with the keystream for
// this buffer, nonce and prekey, and nothing else. Sizes span one page, and
// several Scrub windows.
func TestSeal_RegionIsKeystreamCiphertext(t *testing.T) {
	withoutPlatformCipher(t)
	for _, n := range []int{1, 32, 4096, 2*sealChunkLen + 100} {
		buf, want := newSealedBuffer(t, n)
		sealed := atRest(t, buf)

		var ks []byte
		if err := sealKeys.withPrekey(0, func(prekey []byte, _ uint64) error {
			ks = referenceKeystream(prekey, buf.janitorKey, buf.sealNonce[:], len(sealed))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := buf.Unseal(); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("%d bytes: Unseal: %v", n, err)
		}
		mustEqualContents(t, buf, want)
		for i, p := range buf.region().inner {
			if sealed[i] != p^ks[i] {
				t.Fatalf("%d bytes: sealed byte %d of %d is not plaintext XOR keystream", n, i, len(sealed))
			}
		}
		if err := buf.Destroy(); err != nil {
			t.Fatalf("%d bytes: Destroy after a seal cycle: %v", n, err)
		}
	}
}

// TestSeal_OptOutHasNoKeystream: the cipher needs the prekey the opt-out does
// without, and without the tag it would be malleable, so neither is applied.
// This is also the control for the test above: what the region held before.
func TestSeal_OptOutHasNoKeystream(t *testing.T) {
	withoutPlatformCipher(t)
	buf, want := newSealedBuffer(t, 64, WithUnauthenticatedSeal())
	if got := atRest(t, buf); !bytes.Equal(got[:64], want) {
		t.Fatal("an unauthenticated seal changed the bytes at rest")
	}
	if buf.sealCipher.Load() {
		t.Fatal("contents flagged as ciphertext, so their canary would never be checked")
	}
}

// TestSeal_KeystreamIsNeverReused: two regions under one keystream give away
// the XOR of their contents. Every path that encrypts must draw a nonce: a
// second Seal, and the Unseal that has to seal again because it could not
// restore the page protection.
func TestSeal_KeystreamIsNeverReused(t *testing.T) {
	withoutPlatformCipher(t)
	buf, want := newSealedBuffer(t, 64)
	seen := map[string]string{string(atRest(t, buf)[:64]): "first Seal"}
	check := func(step string) {
		t.Helper()
		ct := string(atRest(t, buf)[:64])
		if ct == string(want) {
			t.Fatalf("%s left plaintext at rest", step)
		}
		if prev, dup := seen[ct]; dup {
			t.Fatalf("%s produced the same ciphertext as %s", step, prev)
		}
		seen[ct] = step
	}

	if err := buf.Unseal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if err := buf.ReadOnly(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if err := buf.Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	check("second Seal")

	refused := errors.New("mprotect refused (injected)")
	orig := unsealRestoreReadOnly
	unsealRestoreReadOnly = func(secRegion, int) error { return refused }
	err := buf.Unseal()
	unsealRestoreReadOnly = orig
	if !errors.Is(err, refused) {
		skipIfLockRefused(t, err)
		t.Fatalf("Unseal = %v, want the injected failure", err)
	}
	check("the failed Unseal")

	if err := buf.Unseal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	mustEqualContents(t, buf, want)
}

// TestSeal_FailedSealRollsTheKeystreamBack: with a layer applied off Windows
// too, a Seal whose later step fails has to restore the plaintext everywhere.
func TestSeal_FailedSealRollsTheKeystreamBack(t *testing.T) {
	refused := errors.New("refused (injected)")
	for name, inject := range map[string]func() (restore func()){
		"platform cipher": func() func() {
			orig := sealEncrypt
			sealEncrypt = func(secRegion) (bool, error) { return false, refused }
			return func() { sealEncrypt = orig }
		},
		"page protection": func() func() {
			orig := sealProtect
			sealProtect = func(secRegion) error { return refused }
			return func() { sealProtect = orig }
		},
	} {
		t.Run(name, func(t *testing.T) {
			buf, want := newSealedBuffer(t, 64)
			if err := buf.Unseal(); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			restore := inject()
			err := buf.Seal()
			restore()
			if !errors.Is(err, refused) {
				skipIfLockRefused(t, err)
				t.Fatalf("Seal = %v, want the injected failure", err)
			}
			if buf.IsSealed() || buf.sealCipher.Load() {
				t.Fatal("a rolled-back Seal left the buffer sealed or flagged as ciphertext")
			}
			mustEqualContents(t, buf, want)
			if err := buf.Destroy(); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
		})
	}
}

// wipePrekey does to the prekey, and to nothing else, what WipeAllSecrets does.
func wipePrekey(t *testing.T) {
	t.Helper()
	sealKeys.mu.Lock()
	key := sealKeys.key
	sealKeys.mu.Unlock()
	if err := emergencyJanitor.wipeInPlace(key); err != nil {
		t.Fatalf("wiping the prekey: %v", err)
	}
}

// replacePrekey does what WipeAllSecrets and then another buffer's Seal do to
// the prekey: wipe it, and allocate the next generation.
func replacePrekey(t *testing.T) {
	t.Helper()
	wipePrekey(t)
	if err := sealKeys.withPrekey(0, func([]byte, uint64) error { return nil }); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("regenerating the prekey: %v", err)
	}
}

// TestSeal_PrekeyReplacedBetweenCipherAndTag forces the interleaving in which
// the prekey is wiped and regenerated after the region was encrypted and before
// it is tagged. A tag taken under the new prekey would verify, and Unseal would
// then hand out the region decrypted with the wrong keystream. The old key is
// gone, so the only right outcome is a buffer that says so.
func TestSeal_PrekeyReplacedBetweenCipherAndTag(t *testing.T) {
	buf, err := NewEmptyBuffer(64)
	if err != nil {
		t.Skipf("cannot lock: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	orig := sealEncrypt
	t.Cleanup(func() { sealEncrypt = orig })
	sealEncrypt = func(secRegion) (bool, error) { replacePrekey(t); return false, nil }

	if err := buf.Seal(); !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Fatalf("Seal = %v, want ErrWiped", err)
	}
	if !buf.IsSealed() {
		t.Fatal("the contents are ciphertext nobody can decrypt, and the buffer is open")
	}
	if err := buf.Unseal(); !errors.Is(err, ErrWiped) {
		skipIfLockRefused(t, err)
		t.Fatalf("Unseal = %v, want ErrWiped", err)
	}
	if err := buf.WithBytes(func([]byte) {}); !errors.Is(err, ErrSealed) {
		t.Fatalf("WithBytes = %v, want ErrSealed", err)
	}
	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy = %v: ciphertext must not be checked for a canary", err)
	}
}

// TestUnseal_PrekeyReplacedBetweenTagAndCipher is the same replacement during
// Unseal, after the tag verified and, on Windows, after the platform's layer
// came off. The buffer has to stay sealed, and a second Unseal must report the
// wipe and not a corruption.
func TestUnseal_PrekeyReplacedBetweenTagAndCipher(t *testing.T) {
	installSealCipher(t)
	buf, _ := newSealedBuffer(t, 64)
	orig := sealDecrypt
	t.Cleanup(func() { sealDecrypt = orig })
	replaced := false
	sealDecrypt = func(r secRegion) error {
		if !replaced {
			replaced = true
			replacePrekey(t)
		}
		return orig(r)
	}
	for i := range 2 {
		if err := buf.Unseal(); !errors.Is(err, ErrWiped) {
			skipIfLockRefused(t, err)
			t.Fatalf("Unseal #%d = %v, want ErrWiped", i+1, err)
		}
		if !buf.IsSealed() {
			t.Fatalf("Unseal #%d opened a buffer it could not decrypt", i+1)
		}
	}
	if !replaced {
		t.Fatal("the platform cipher never ran, so nothing was tested")
	}
	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy = %v", err)
	}
}

func benchmarkSealCycle(b *testing.B, n int, opts ...Option) {
	raw := make([]byte, n)
	rand.Read(raw)
	buf, err := NewBuffer(raw, opts...)
	if err != nil {
		b.Skipf("cannot lock: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	b.SetBytes(int64(buf.MappedLen()))
	for b.Loop() {
		if err := buf.Seal(); err != nil {
			b.Fatal(err)
		}
		if err := buf.Unseal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealUnseal_Page(b *testing.B)  { benchmarkSealCycle(b, 32) }
func BenchmarkSealUnseal_64KiB(b *testing.B) { benchmarkSealCycle(b, 64<<10) }
func BenchmarkSealUnseal_PageOptOut(b *testing.B) {
	benchmarkSealCycle(b, 32, WithUnauthenticatedSeal())
}
