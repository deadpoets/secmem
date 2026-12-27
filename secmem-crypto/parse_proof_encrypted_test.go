//go:build !race && !asan

// Allocation-site attribution needs an exact memory profile, which the race
// detector's instrumentation perturbs; the CI jobs without it, test-noescape
// and test-386-linux, run this.

package secmemcrypto

import (
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The passphrase paths make one heap allocation on purpose — the AES Block
// crypto/aes returns, whose round keys aeswipe.go clears — and must make no
// other. These proofs run the profiler at rate 1 over the encrypted parse
// and both marshal forms and fail on any allocation owned by the files that
// implement them, with the AES packages allowlisted alongside the core's
// buffer bookkeeping. A stray copy — the seed cloned into a []byte, the
// container marshalled through x/crypto, base64 encoded through a heap
// encoder — shows up here as a named allocation site.

var passphrasePathFiles = map[string]bool{
	"parse.go": true, "parse_openssh.go": true, "parse_encrypted.go": true,
	"marshal_openssh.go": true, "openssh_wire.go": true, "openssh_cipher.go": true,
	"openssh_chacha.go": true, "aeswipe.go": true,
	"pbes2.go": true, "pbkdf2_inplace.go": true, "hmac_inplace.go": true,
	"scrypt_inplace.go": true,
}

// withoutAESAllowance is the allowlist for a path that has no AES Block to
// account for: the chacha20-poly1305 files, whose core is this package's own
// and must allocate nothing.
func withoutAESAllowance(allowed []string) []string {
	out := make([]string, 0, len(allowed))
	for _, a := range allowed {
		if !strings.HasPrefix(a, "crypto/aes.") && !strings.HasPrefix(a, "crypto/internal/fips140/aes.") {
			out = append(out, a)
		}
	}
	return out
}

var passphrasePathAllowed = []string{
	"github.com/deadpoets/secmem.",    // SecureBuffer bookkeeping; the contents are off-heap
	"crypto/aes.",                     // the one Block, wiped before return
	"crypto/internal/fips140/aes.",    // where crypto/aes allocates it
	"golang.org/x/crypto/cryptobyte.", // not on these paths; kept for symmetry with the plain proof
	"crypto/rand.",                    // the salt and check bytes: crypto/rand's reader bookkeeping, not the bytes
	"crypto/internal/rand.",           // (IsDefaultReader boxes an interface); the bytes land in the caller's array
}

// proveNoOwnedAllocations runs fn once to warm lazily initialised state,
// then three measured times, and reports every allocation owned by files
// through an allowlist gap.
func proveNoOwnedAllocations(t *testing.T, files map[string]bool, allowed []string, fn func()) {
	t.Helper()
	old := runtime.MemProfileRate
	runtime.MemProfileRate = 1
	t.Cleanup(func() { runtime.MemProfileRate = old })

	fn()
	runtime.GC()
	runtime.GC()
	before := memProfileByStack()
	for range 3 {
		fn()
	}
	runtime.GC()
	runtime.GC()
	after := memProfileByStack()
	for stack, rec := range after {
		delta := rec.AllocObjects - before[stack].AllocObjects
		if delta <= 0 {
			continue
		}
		if site := ownedAllocation(rec, delta, files, allowed); site != "" {
			t.Errorf("allocated on the heap: %s", site)
		}
	}
}

func TestParsePrivateKeyWithPassphrase_AllocatesOnlyTheAESBlock(t *testing.T) {
	for _, k := range parseTestKeys(t) {
		if !k.openssh {
			continue // no OpenSSH form for P-224
		}
		block, err := ssh.MarshalPrivateKeyWithPassphrase(k.priv, "a comment", []byte(testPassphrase))
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		for form, data := range map[string][]byte{"pem": pemEncodeToMemory(block), "raw": block.Bytes} {
			t.Run(k.name+"/"+form, func(t *testing.T) {
				proveNoOwnedAllocations(t, passphrasePathFiles, passphrasePathAllowed, func() {
					s, err := ParsePrivateKeyWithPassphrase(data, []byte(testPassphrase), AllowHeapTransients())
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					s.Destroy()
				})
			})
		}
	}

	// The same proof over the files a real ssh-keygen wrote, which reach what
	// x/crypto never writes: the aes128 and aes192 modes, CBC, and
	// chacha20-poly1305, whose core has no AES Block to account for — so for
	// those files the AES packages come off the allowlist and nothing owned
	// may allocate at all.
	for _, name := range encryptedFixtures(t) {
		pemBytes, raw, _ := fixture(t, name)
		h, err := readOpenSSHHeader(raw)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		allowed := passphrasePathAllowed
		if string(h.cipher) == opensshCipherChaCha {
			allowed = withoutAESAllowance(allowed)
		}
		for form, data := range map[string][]byte{"pem": pemBytes, "raw": raw} {
			t.Run(name+"/"+form, func(t *testing.T) {
				proveNoOwnedAllocations(t, passphrasePathFiles, allowed, func() {
					s, err := ParsePrivateKeyWithPassphrase(data, []byte(testPassphrase), AllowHeapTransients())
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					s.Destroy()
				})
			})
		}
	}
}

// The same proof over every PKCS#8 PBES2 fixture: the in-place PBKDF2 and
// scrypt, the CBC decryption and the PrivateKeyInfo read may allocate
// nothing but the AES Block. The OID reads are cryptobyte's own
// allocations, not secret, and allowlisted as they are for the plain proof.
// For the scrypt files this is the proof that V — 16 MiB at openssl's
// defaults — is not on the heap: internal/scrypt is a different package, so
// by the ownership rule described at TestBcryptPBKDFInto_AllocatesNothing an
// allocation inside the fork is reported against scrypt_inplace.go, its
// caller, rather than hidden.
func TestParsePrivateKeyWithPassphrase_PKCS8AllocatesOnlyTheAESBlock(t *testing.T) {
	for _, name := range pkcs8Fixtures(t) {
		if strings.Contains(name, "600k") {
			continue // 4 x 600 000 iterations under the profiler proves nothing extra
		}
		pemBytes, raw, _ := pkcs8Fixture(t, name)
		for form, data := range map[string][]byte{"pem": pemBytes, "raw": raw} {
			t.Run(name+"/"+form, func(t *testing.T) {
				pkcs8LockBudget(t, raw)
				proveNoOwnedAllocations(t, passphrasePathFiles, passphrasePathAllowed, func() {
					s, err := ParsePrivateKeyWithPassphrase(data, []byte(testPassphrase), AllowHeapTransients())
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					s.Destroy()
				})
			})
		}
	}
}

func TestMarshalOpenSSHPrivateKey_AllocatesOnlyTheAESBlock(t *testing.T) {
	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer signer.Destroy()
	t.Run("plain", func(t *testing.T) {
		proveNoOwnedAllocations(t, passphrasePathFiles, passphrasePathAllowed, func() {
			buf, err := signer.MarshalOpenSSHPrivateKey("a comment")
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			buf.Destroy()
		})
	})
	t.Run("encrypted", func(t *testing.T) {
		proveNoOwnedAllocations(t, passphrasePathFiles, passphrasePathAllowed, func() {
			buf, err := signer.MarshalOpenSSHPrivateKeyWithPassphrase("a comment", []byte(testPassphrase))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			buf.Destroy()
		})
	})
}

// BcryptPBKDFInto is a stricter case than the paths above: it has no AES
// Block to account for, so nothing it owns may allocate at all. The
// workspace is a SecureBuffer whose contents are off-heap, the derived
// bytes go into the caller's buffer, and the salt is short enough not to
// spill. The owner set is the wrapper and the scratch helper it shares with
// the passphrase paths (openssh_wire.go), so a closure escaping in either
// is caught. Ownership is decided by the package prefix before the file
// name, so the identically named file in internal/bcryptpbkdf — a
// different package — is never the owner here, and an allocation inside
// the fork would be reported against its own caller rather than hidden.
func TestBcryptPBKDFInto_AllocatesNothing(t *testing.T) {
	out := newTestBuffer(t, aes256KeyIVLen)
	password, salt := []byte(testPassphrase), []byte("0123456789abcdef")
	files := map[string]bool{"bcrypt_pbkdf.go": true, "openssh_wire.go": true}
	allowed := []string{"github.com/deadpoets/secmem."} // SecureBuffer bookkeeping; the contents are off-heap
	proveNoOwnedAllocations(t, files, allowed, func() {
		if err := BcryptPBKDFInto(password, salt, 1, out); err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
	})
}
