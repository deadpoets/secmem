//go:build (linux || windows) && (amd64 || arm64) && !race

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"encoding"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"hash"
	"io"
	"reflect"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"unsafe"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/hkdf"
	xscrypt "golang.org/x/crypto/scrypt"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/bcryptpbkdf"
	"github.com/deadpoets/secmem/secmem-crypto/internal/scrypt"
)

// residueClass is what a scenario asserts; see residue_test.go.
type residueClass int

const (
	// residueContained: no encoding outside locked memory after
	// construction, between operations, after GC, or after Destroy.
	residueContained residueClass = iota
	// residueTransient: every operation leaves copies outside locked memory;
	// a runtimesecret build erases them within residueSettleRounds GC cycles.
	residueTransient
	// residueControlScrub: a heap copy made inside secmem.Scrub — erased by
	// the collector on a runtimesecret build, surviving it on a legacy one.
	// It pins the premise every transient verdict rests on.
	residueControlScrub
	// residueControlPlain: a heap copy made outside Scrub survives the
	// collector on every build.
	residueControlPlain
	// residueControlSpill: a copy the runtime saved when it preempted the
	// goroutine outside Scrub is there after use, on every build — the
	// general-purpose registers on the goroutine's own stack, the vector
	// registers in the per-P buffer asyncPreempt writes them to (see
	// residueVictimGODEBUG in residue_windows_test.go). How long each lasts
	// depends on what reuses that stack and on when the next preemption
	// overwrites that buffer, so only its presence is asserted.
	residueControlSpill
)

type residueScenario struct {
	name  string
	class residueClass
	nOps  int // operations per 'o' command; 0 means 32
	// minCore is the first core release whose behaviour the scenario's class
	// depends on, or "" when any will do. Against an older released core the
	// scenario is skipped with the reason; against a local or workspace tree
	// (no release version) it always runs.
	minCore string
	// needsPreemptSuppression marks a scenario whose class holds only where
	// Scrub blocks Go's asynchronous preemption — Linux, through the signal
	// mask. Where Capabilities.AsyncPreemptSuppressed is false (Windows and
	// Darwin, which have no signal to block), a preemption inside the window
	// copies the register file somewhere the window does not wipe, so the
	// scenario asserts the spill class there instead: the copies are present,
	// which is the platform's documented limit, measured rather than assumed.
	needsPreemptSuppression bool
	// needsPreemption marks the scenarios that exist to measure what an
	// asynchronous preemption leaves behind, and so must run with preemption
	// on. Every other scenario runs with it off where the platform cannot
	// suppress it, so that what the scan measures is this module rather than
	// the runtime: residueVictimGODEBUG in residue_windows_test.go has the
	// mechanism and the evidence. Getting this wrong is caught rather than
	// silent — a control that is no longer preempted finds nothing, which its
	// class asserts against.
	needsPreemption bool
	// heldStack marks the entry points that work on a stack of this module's
	// own (runHeld), which the collector does not move whatever core release
	// the module resolves. The others depend on scrubHoldsSince.
	heldStack bool
	// material runs in the parent: the secret the victim receives in a
	// SecureBuffer, public inputs, and every encoding to hunt for.
	material func(t *testing.T) (secret, aux []byte, pats []residuePattern)
	// victim runs in the child. It builds the object from buf (taking
	// ownership or not) and returns one operation and a destroy that
	// releases everything, buf included.
	victim func(buf *secmem.SecureBuffer, aux []byte) (op, destroy func() error, err error)
}

func (s residueScenario) ops() int {
	if s.nOps > 0 {
		return s.nOps
	}
	return 32
}

func residueScenarioByName(name string) (residueScenario, bool) {
	for _, s := range residueScenarios {
		if s.name == name {
			return s, true
		}
	}
	return residueScenario{}, false
}

const residueMessage = "secmem residue scan: the message every signing scenario signs"

var residueScenarios = []residueScenario{
	{
		name: "control/heap-copy-in-scrub", class: residueControlScrub,
		material: randomSecret(32, "secret"),
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			op := func() error {
				return secmem.ScrubErr(func() error {
					return buf.WithBytesErr(func(p []byte) error { residueHeapCopy(p); return nil })
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "control/heap-copy-outside-scrub", class: residueControlPlain,
		material: randomSecret(32, "secret"),
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error { residueHeapCopy(p); return nil })
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// A 32-byte copy leaves the secret's two halves in the registers it
		// moved them through; a goroutine then preempted asynchronously has
		// its register file saved where nothing erases it. This is what
		// Scrub's signal mask and register clear exist for, and the pair
		// below proves both halves of that. This side holds the preempted
		// goroutine at that depth until teardown (preemptedCopyHeld), so the
		// saved copy is present when the scan looks for it.
		name: "control/preempted-copy-outside-scrub", class: residueControlSpill, nOps: 4,
		needsPreemption: true,
		material:        randomSecret(32, "secret"),
		victim:          preemptedCopyHeld,
	},
	{
		// The copy runs inside two WithBytesErr borrows and no Scrub window,
		// and the spin — and the preemptions — come after both have returned.
		// What the copy left in the registers is gone only if the borrow
		// clears them on the way out.
		name: "WithBytesErr/copy-then-preempted", class: residueContained, nOps: 4,
		minCore:         "v0.6.0", // the borrow paths clear the registers from this release
		needsPreemption: true,     // it exists to observe one; suppressing it would prove nothing
		material:        randomSecret(32, "secret"),
		victim:          copyThenPreempted,
	},
	{
		name: "control/preempted-copy-in-scrub", class: residueContained, nOps: 4,
		minCore:                 "v0.6.0", // Scrub clears the general-purpose registers (arm64 memmove uses them) from this release
		needsPreemptSuppression: true,
		needsPreemption:         true,
		material:                randomSecret(32, "secret"),
		victim:                  preemptedCopy(true),
	},
	{
		name: "Ed25519Signer", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed := residueRandom(t, 32)
			return seed, nil, ed25519Patterns(seed)
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			s, err := NewEd25519Signer(buf)
			if err != nil {
				return nil, nil, err
			}
			return signOp(s, crypto.Hash(0), []byte(residueMessage)), s.Destroy, nil
		},
	},
	{
		name: "ParsePrivateKey/Ed25519-PKCS8", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed := residueRandom(t, 32)
			der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(seed))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil, ed25519Patterns(seed)
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			op := func() error {
				return buf.WithBytesErr(func(file []byte) error {
					parsed, err := ParsePrivateKey(file)
					if err != nil {
						return err
					}
					defer parsed.Destroy()
					return signOp(parsed, crypto.Hash(0), []byte(residueMessage))()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "ParsePrivateKeyWithPassphrase/Ed25519-OpenSSH", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed := residueRandom(t, 32)
			pass := residueRandom(t, 24)
			file := marshalEncryptedOpenSSH(t, seed, pass, 2)
			salt, rounds := openSSHKDFOptions(t, file)
			kiv := make([]byte, 48)
			if err := bcryptpbkdf.Derive(kiv, pass, salt, rounds, bcryptpbkdf.NewWorkspace()); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			pats := append(ed25519Patterns(seed), residuePattern{"passphrase", pass}, residuePattern{"bcrypt-key+iv", kiv})
			pats = append(pats, aesSchedulePatterns(t, "aes256", kiv[:32])...)
			aux := binary.BigEndian.AppendUint32(nil, uint32(len(file)))
			return append(file, pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			n := int(binary.BigEndian.Uint32(aux))
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					s, err := ParsePrivateKeyWithPassphrase(p[:n], p[n:])
					if err != nil {
						return err
					}
					defer s.Destroy()
					return signOp(s, crypto.Hash(0), []byte(residueMessage))()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The chacha20-poly1305 profile: a different KDF output length, a
		// Poly1305 key derived from the keystream, and a hand-written core
		// instead of crypto/aes. The file is the ssh-keygen fixture, so the
		// scan is against what the tool writes; the parent learns its seed by
		// parsing it, which is also what makes the patterns real.
		name: "ParsePrivateKeyWithPassphrase/Ed25519-OpenSSH-chacha", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pemBytes, _, _ := fixture(t, "ed25519-chacha-a1")
			pass := []byte(testPassphrase)
			seed := chachaFixtureSeed(t, pemBytes, pass)
			salt, rounds := kdfOptsOf(t, pemBytes)
			kiv := make([]byte, chachaOpenSSHKeyLen)
			if err := bcryptpbkdf.Derive(kiv, pass, salt, int(rounds), bcryptpbkdf.NewWorkspace()); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			var key [chachaKeyLen]byte
			var nonce [8]byte
			var block [chachaBlockSize]byte
			copy(key[:], kiv[:chachaKeyLen])
			chachaBlock(&block, &key, &nonce, 0)
			// Poly1305 splits its key into a clamped r and an s, and x/crypto
			// keeps both in a stack MAC state this module cannot wipe. s is
			// the poly1305-key pattern's tail window already; r is watched in
			// the clamped form it is stored in (RFC 8439 §2.5: the top four bits
			// of bytes 3, 7, 11, 15 and the low two of bytes 4, 8, 12 cleared).
			r := slices.Clone(block[:16])
			r[3], r[7], r[11], r[15] = r[3]&15, r[7]&15, r[11]&15, r[15]&15
			r[4], r[8], r[12] = r[4]&252, r[8]&252, r[12]&252
			// The passphrase is not a pattern here: the fixtures share a
			// fixed, low-entropy one, which would match unrelated memory.
			pats := append(ed25519Patterns(seed),
				residuePattern{"bcrypt-key", slices.Clone(kiv)},
				residuePattern{"poly1305-key", slices.Clone(block[:chachaKeyLen])},
				residuePattern{"poly1305-r", r},
			)
			aux := binary.BigEndian.AppendUint32(nil, uint32(len(pemBytes)))
			return append(slices.Clone(pemBytes), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			n := int(binary.BigEndian.Uint32(aux))
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					s, err := ParsePrivateKeyWithPassphrase(p[:n], p[n:])
					if err != nil {
						return err
					}
					defer s.Destroy()
					return signOp(s, crypto.Hash(0), []byte(residueMessage))()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The PKCS#8 PBES2 profile: PBKDF2 in place of bcrypt_pbkdf, run
		// over the in-place HMAC, and AES-CBC keyed from its output. The
		// file is the openssl fixture, so the scan is against what the tool
		// writes; the parent learns its seed by parsing it and derives the
		// key with the standard library, which is also what makes the
		// patterns real. The passphrase is not a pattern, as for the chacha
		// fixture: it is the fixed, low-entropy one every fixture shares.
		name: "ParsePrivateKeyWithPassphrase/Ed25519-PKCS8-PBES2", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pemBytes, raw, _ := pkcs8Fixture(t, "ed25519-aes256-cbc-sha256")
			pass := []byte(testPassphrase)
			seed := chachaFixtureSeed(t, pemBytes, pass)
			f, err := readPBES2(raw)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			if f.prf != hashSHA256 || f.keyLen != 32 {
				t.Fatalf("fixture is prf %d, key %d; the pattern below derives HMAC-SHA256 to 32 bytes", f.prf, f.keyLen)
			}
			key, err := pbkdf2.Key(sha256.New, testPassphrase, f.salt, f.iter, f.keyLen)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			pats := append(ed25519Patterns(seed), residuePattern{"pbkdf2-key", key})
			pats = append(pats, aesSchedulePatterns(t, "aes256", key)...)
			aux := binary.BigEndian.AppendUint32(nil, uint32(len(pemBytes)))
			return append(slices.Clone(pemBytes), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			n := int(binary.BigEndian.Uint32(aux))
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					s, err := ParsePrivateKeyWithPassphrase(p[:n], p[n:])
					if err != nil {
						return err
					}
					defer s.Destroy()
					return signOp(s, crypto.Hash(0), []byte(residueMessage))()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The same profile under scrypt, on the openssl fixture at N=1024:
		// 1 MiB of V, the code path of the 16 MiB default at a size the
		// scan's lock budget holds alongside everything else. What scrypt
		// adds to hunt for is B — the first PBKDF2's output, 1 KiB of it,
		// which is also V's first block — B as the mix leaves it, which is
		// what the second PBKDF2 hashes, and the key that comes out. The
		// parent computes them with the standard library's PBKDF2 around the
		// fork's own mix on the heap, and checks the key against x/crypto's
		// scrypt, so the patterns are the real intermediates.
		name: "ParsePrivateKeyWithPassphrase/Ed25519-PKCS8-scrypt", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pemBytes, raw, _ := pkcs8Fixture(t, "ed25519-scrypt-n1024")
			pkcs8LockBudget(t, raw)
			pass := []byte(testPassphrase)
			seed := chachaFixtureSeed(t, pemBytes, pass)
			f, err := readPBES2(raw)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			if !f.scrypt || f.keyLen != 32 {
				t.Fatalf("fixture is scrypt %v, key %d; the patterns below derive scrypt to 32 bytes", f.scrypt, f.keyLen)
			}
			b, err := pbkdf2.Key(sha256.New, testPassphrase, f.salt, 1, f.p*scrypt.BlockSize(f.r))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			mixed := slices.Clone(b)
			scrypt.Mix(mixed, f.n, f.r, make([]byte, scrypt.WorkSize(f.n, f.r)))
			key, err := pbkdf2.Key(sha256.New, testPassphrase, mixed, 1, f.keyLen)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			if want, err := xscrypt.Key(pass, f.salt, f.n, f.r, f.p, f.keyLen); err != nil || !bytes.Equal(key, want) {
				skipIfLockRefused(t, err)
				t.Fatalf("the parent's intermediates are not scrypt's (err %v): the patterns would hunt for nothing", err)
			}
			pats := append(ed25519Patterns(seed),
				residuePattern{"scrypt-B", b},
				residuePattern{"scrypt-B-mixed", mixed},
				residuePattern{"scrypt-key", key},
			)
			pats = append(pats, aesSchedulePatterns(t, "aes256", key)...)
			aux := binary.BigEndian.AppendUint32(nil, uint32(len(pemBytes)))
			return append(slices.Clone(pemBytes), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			n := int(binary.BigEndian.Uint32(aux))
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					s, err := ParsePrivateKeyWithPassphrase(p[:n], p[n:])
					if err != nil {
						return err
					}
					defer s.Destroy()
					return signOp(s, crypto.Hash(0), []byte(residueMessage))()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The salt is drawn fresh inside every export, so the derived key and
		// round keys cannot be predicted; the seed's and the passphrase's own
		// encodings can.
		name: "MarshalOpenSSHPrivateKeyWithPassphrase/Ed25519", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed := residueRandom(t, 32)
			pass := residueRandom(t, 24)
			return append(slices.Clone(seed), pass...), nil, append(ed25519Patterns(seed), residuePattern{"passphrase", pass})
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			seedBuf, err := secmem.NewEmptyBuffer(32)
			if err != nil {
				return nil, nil, err
			}
			if err := copyWithin(seedBuf, buf, 0, 32); err != nil {
				return nil, nil, err
			}
			s, err := NewEd25519Signer(seedBuf)
			if err != nil {
				return nil, nil, err
			}
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					out, err := s.MarshalOpenSSHPrivateKeyWithPassphraseParams("residue", p[32:], OpenSSHPassphraseParams{Rounds: 2})
					if err != nil {
						return err
					}
					return out.Destroy()
				})
			}
			return op, destroyAll(s.Destroy, buf.Destroy), nil
		},
	},
	{
		name: "Argon2IDKeyInto", class: residueContained, nOps: 8,
		material: argon2Material,
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(32)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(pw []byte) error {
					return Argon2IDKeyInto(pw, aux, residueArgon2Time, residueArgon2Memory, 1, out)
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "Argon2Workspace", class: residueContained, nOps: 8,
		material: argon2Material,
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			ws, err := NewArgon2Workspace(residueArgon2Memory, 1)
			if err != nil {
				return nil, nil, err
			}
			params := Argon2Params{Mode: Argon2id, Time: residueArgon2Time, Memory: residueArgon2Memory, Threads: 1}
			op := func() error {
				out, err := secmem.NewEmptyBuffer(32)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(pw []byte) error { return ws.Derive(pw, aux, params, out) })
			}
			return op, destroyAll(ws.Destroy, buf.Destroy), nil
		},
	},
	{
		name: "BcryptPBKDFInto", class: residueContained, nOps: 8,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pw, salt := residueRandom(t, 32), residueRandom(t, 16)
			kiv := make([]byte, 48)
			if err := bcryptpbkdf.Derive(kiv, pw, salt, 2, bcryptpbkdf.NewWorkspace()); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			return pw, salt, []residuePattern{{"password", pw}, {"output", kiv}}
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(48)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(pw []byte) error { return BcryptPBKDFInto(pw, aux, 2, out) })
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The AEAD key is the caller's and lives in the caller's cipher.AEAD
		// (public here, in aux); what these two functions keep off the heap is
		// the plaintext.
		name: "SealFrom+OpenInto/plaintext", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pt := residueRandom(t, 64)
			return pt, residueRandom(t, 32), []residuePattern{{"plaintext", pt}}
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			blk, err := aes.NewCipher(aux)
			if err != nil {
				return nil, nil, err
			}
			gcm, err := cipher.NewGCM(blk)
			if err != nil {
				return nil, nil, err
			}
			back, err := secmem.NewEmptyBuffer(64)
			if err != nil {
				return nil, nil, err
			}
			nonce := make([]byte, gcm.NonceSize())
			op := func() error {
				ct, err := SealFrom(nil, gcm, nonce, buf, nil)
				if err != nil {
					return err
				}
				return OpenInto(back, gcm, nonce, ct, nil)
			}
			return op, destroyAll(back.Destroy, buf.Destroy), nil
		},
	},
	{
		// Key and plaintext both in locked memory: the AEAD is lent by
		// WithAESGCM, and SealFrom and OpenInto run inside its callback.
		name: "WithAESGCM+SealFrom+OpenInto", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			key, pt := residueRandom(t, 32), residueRandom(t, 64)
			pats := append([]residuePattern{{"key", key}, {"plaintext", pt}}, aesSchedulePatterns(t, "aes256", key)...)
			layout, err := aesGCMLayoutReady()
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			blk, err := aes.NewCipher(key)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			g, err := cipher.NewGCM(blk)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			// The GHASH table is populated from its start and zero after, so
			// the pattern is its populated prefix.
			if table, ok := aesGCMViews(t, layout, g)["productTable"]; ok {
				n := len(table)
				for n > 0 && table[n-1] == 0 {
					n--
				}
				if n >= 16 && !isLowEntropy(table[:16]) {
					used := slices.Clone(table[:n])
					if tail := (n - 16) / 8 * 8; tail < 16 || !isLowEntropy(used[tail:tail+16]) {
						pats = append(pats, residuePattern{"ghash-table", used})
					} else {
						pats = append(pats, residuePattern{"ghash-table", used[:16]})
					}
				}
			}
			return append(slices.Clone(key), pt...), nil, pats
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			keyBuf, err := secmem.NewEmptyBuffer(32)
			if err != nil {
				return nil, nil, err
			}
			ptBuf, err := secmem.NewEmptyBuffer(64)
			if err != nil {
				return nil, nil, err
			}
			back, err := secmem.NewEmptyBuffer(64)
			if err != nil {
				return nil, nil, err
			}
			if err := copyWithin(keyBuf, buf, 0, 32); err != nil {
				return nil, nil, err
			}
			if err := copyWithin(ptBuf, buf, 32, 64); err != nil {
				return nil, nil, err
			}
			nonce := make([]byte, 12)
			op := func() error {
				return WithAESGCM(keyBuf, func(a cipher.AEAD) error {
					ct, err := SealFrom(nil, a, nonce, ptBuf, nil)
					if err != nil {
						return err
					}
					return OpenInto(back, a, nonce, ct, nil)
				})
			}
			return op, destroyAll(keyBuf.Destroy, ptBuf.Destroy, back.Destroy, buf.Destroy), nil
		},
	},
	{
		// Everything the seed expands to and everything decapsulation derives,
		// the recovered message included: internal/mlkem keeps it all on the
		// stack.
		name: "MLKEM768Key", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, m := residueRandom(t, 64), residueRandom(t, 32)
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				t.Fatal(err)
			}
			shared, ct, err := mlkemtest.Encapsulate768(dk.EncapsulationKey(), m)
			if err != nil {
				t.Fatal(err)
			}
			return seed, ct, mlkemPatterns(t, 3, seed, m, ct, shared, dk.EncapsulationKey().Bytes(), dk)
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			k, err := NewMLKEM768Key(buf)
			if err != nil {
				return nil, nil, err
			}
			return decapsulateOp(k, aux), k.Destroy, nil
		},
	},
	{
		// The sender side. crypto/mlkem derives G = SHA3-512(m || H(ek)) and
		// returns the shared key as G's first half; the second half is the
		// encryption randomness r, which with the public ciphertext gives m
		// back, and m the shared key. The victim drives Encapsulate768's own
		// wrapper through mlkemtest's derandomized encapsulation — the same
		// kemEncaps — with m in locked memory, so the scan knows m.
		name: "Encapsulate768/shared-key", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, _, m, shared := mlkemMaterial(t)
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			ek := dk.EncapsulationKey().Bytes()
			// The digest state that absorbed m || H(ek) is not a pattern of
			// its own: SHA3-512's rate is 72 bytes, so it holds m in the
			// clear, which "m" already hunts, next to H(ek), which is public
			// and stored in every encapsulation key.
			h := sha3.Sum256(ek)
			sum := sha3.Sum512(append(slices.Clone(m), h[:]...))
			if !bytes.Equal(sum[:32], shared) {
				t.Fatal("SHA3-512(m || H(ek)) does not start with the shared key; the derivation this scenario hunts for has changed")
			}
			return m, ek, []residuePattern{
				{"m", m},
				{"shared-key", sum[:32]},
				{"r", sum[32:]},
			}
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			ek, err := mlkem.NewEncapsulationKey768(aux)
			if err != nil {
				return nil, nil, err
			}
			op := func() error {
				_, ss, err := encapsulateInto(nil, func() (shared, ct []byte, err error) {
					err = buf.WithBytesErr(func(m []byte) error {
						var e error
						shared, ct, e = mlkemtest.Encapsulate768(ek, m)
						return e
					})
					return shared, ct, err
				})
				if err != nil {
					return err
				}
				return ss.Destroy()
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "MLKEM1024Key", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, m := residueRandom(t, 64), residueRandom(t, 32)
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				t.Fatal(err)
			}
			shared, ct, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), m)
			if err != nil {
				t.Fatal(err)
			}
			return seed, ct, mlkemPatterns(t, 4, seed, m, ct, shared, dk.EncapsulationKey().Bytes(), dk)
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			k, err := NewMLKEM1024Key(buf)
			if err != nil {
				return nil, nil, err
			}
			return decapsulateOp(k, aux), k.Destroy, nil
		},
	},
	{
		// A file in openssl's default form. Besides what the MLKEM768Key
		// scenario hunts, the expanded key is searched for as the file has it:
		// each packed polynomial of s.
		name: "ParseDecapsulationKey/ML-KEM-768-PKCS8", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			pemBytes, raw := mlkemFixture(t, "mlkem768-both")
			seed, expanded := splitBothForm(t, raw)
			m := residueRandom(t, 32)
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				t.Fatal(err)
			}
			shared, ct, err := mlkemtest.Encapsulate768(dk.EncapsulationKey(), m)
			if err != nil {
				t.Fatal(err)
			}
			pats := mlkemPatterns(t, 3, seed, m, ct, shared, dk.EncapsulationKey().Bytes(), dk)
			for i := range 3 {
				pats = append(pats, residuePattern{"packed s", expanded[i*384:][:384]})
			}
			return pemBytes, ct, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				return buf.WithBytesErr(func(file []byte) error {
					k, err := ParseDecapsulationKey(file)
					if err != nil {
						return err
					}
					defer k.Destroy()
					return decapsulateOp(k, aux)()
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// The unencrypted export, whose secret also exists as base64: the part
		// of each line of the file that depends on the seed.
		name: "MLKEM768Key.MarshalPKCS8PrivateKey", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed := residueRandom(t, 64)
			der := pkcs8Around(oidMLKEM768, seedForm(seed), nil)
			lines := bytes.Split(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), []byte("\n"))
			// 86 bytes of DER, the seed being the last 64: base64 of 48 and
			// 38 bytes, the first with 22 public ones, which take 30 characters.
			return seed, nil, []residuePattern{
				{"d", seed[:32]}, {"z", seed[32:]},
				{"base64, line 1", lines[1][30:]}, {"base64, line 2", lines[2][:50]},
			}
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			k, err := NewMLKEM768Key(buf)
			if err != nil {
				return nil, nil, err
			}
			op := func() error {
				file, err := k.MarshalPKCS8PrivateKey()
				if err != nil {
					return err
				}
				return file.Destroy()
			}
			return op, k.Destroy, nil
		},
	},
	{
		// The encrypted export, with the salt and IV given so that the scan
		// knows the derived key.
		name: "MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, pass, aux := residueRandom(t, 64), residueRandom(t, 24), residueRandom(t, pkcs8SaltLen+aes.BlockSize)
			key, err := pbkdf2.Key(sha256.New, string(pass), aux[:pkcs8SaltLen], 1000, 32)
			if err != nil {
				t.Fatal(err)
			}
			pats := []residuePattern{{"d", seed[:32]}, {"z", seed[32:]}, {"passphrase", pass}, {"pbkdf2-key", key}}
			pats = append(pats, aesSchedulePatterns(t, "aes256", key)...)
			return append(slices.Clone(seed), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			seedBuf, err := secmem.NewEmptyBuffer(64)
			if err != nil {
				return nil, nil, err
			}
			if err := borrowOrdered(buf, seedBuf, func(from, to []byte) error { copy(to, from); return nil }); err != nil {
				return nil, nil, err
			}
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					file, err := marshalPBES2(seedBuf, nil, mlkem768PKCS8, p[64:], pbes2File{prf: hashSHA256, iter: 1000, keyLen: 32, salt: aux[:pkcs8SaltLen], iv: aux[pkcs8SaltLen:]})
					if err != nil {
						return err
					}
					return file.Destroy()
				})
			}
			return op, destroyAll(seedBuf.Destroy, buf.Destroy), nil
		},
	},
	{
		// The same export as PKCS8PBKDF2SHA512 writes it. The passphrase is an
		// HMAC key here, so its padded forms and digest states count too.
		name: "MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphraseParams/SHA-512", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, pass, aux := residueRandom(t, 64), residueRandom(t, 24), residueRandom(t, pkcs8SaltLen+aes.BlockSize)
			key, err := pbkdf2.Key(sha512.New, string(pass), aux[:pkcs8SaltLen], 1000, 32)
			if err != nil {
				t.Fatal(err)
			}
			pats := []residuePattern{{"d", seed[:32]}, {"z", seed[32:]}, {"pbkdf2-key", key}}
			pats = append(pats, hmacKeyPatterns(t, "passphrase", pass, "sha512")...)
			pats = append(pats, aesSchedulePatterns(t, "aes256", key)...)
			return append(slices.Clone(seed), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			seedBuf, err := secmem.NewEmptyBuffer(64)
			if err != nil {
				return nil, nil, err
			}
			if err := borrowOrdered(buf, seedBuf, func(from, to []byte) error { copy(to, from); return nil }); err != nil {
				return nil, nil, err
			}
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					file, err := marshalPBES2(seedBuf, nil, mlkem768PKCS8, p[64:], pbes2File{prf: hashSHA512, iter: 1000, keyLen: 32, salt: aux[:pkcs8SaltLen], iv: aux[pkcs8SaltLen:]})
					if err != nil {
						return err
					}
					return file.Destroy()
				})
			}
			return op, destroyAll(seedBuf.Destroy, buf.Destroy), nil
		},
	},
	{
		// The scrypt export of an X25519 key, opened again. The patterns are the
		// parser's scrypt scenario's.
		name: "X25519Key.MarshalPKCS8PrivateKeyWithPassphraseParams+ParseX25519KeyWithPassphrase", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			scalar, pass, aux := residueRandom(t, 32), residueRandom(t, 24), residueRandom(t, pkcs8SaltLen+aes.BlockSize)
			clamped := slices.Clone(scalar)
			clamped[0] &= 248
			clamped[31] = clamped[31]&127 | 64
			b, err := pbkdf2.Key(sha256.New, string(pass), aux[:pkcs8SaltLen], 1, scrypt.BlockSize(8))
			if err != nil {
				t.Fatal(err)
			}
			mixed := slices.Clone(b)
			scrypt.Mix(mixed, 1024, 8, make([]byte, scrypt.WorkSize(1024, 8)))
			key, err := xscrypt.Key(pass, aux[:pkcs8SaltLen], 1024, 8, 1, 32)
			if err != nil {
				t.Fatal(err)
			}
			der := pkcs8Around(oidX25519, append([]byte{4, 32}, scalar...), nil)
			pats := []residuePattern{
				{"scalar", scalar}, {"clamped", clamped}, {"passphrase", pass}, {"PrivateKeyInfo", der[16:]},
				{"scrypt-B", b}, {"scrypt-B-mixed", mixed}, {"scrypt-key", key},
			}
			pats = append(pats, aesSchedulePatterns(t, "aes256", key)...)
			return append(slices.Clone(scalar), pass...), aux, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			scalarBuf, err := secmem.NewEmptyBuffer(32)
			if err != nil {
				return nil, nil, err
			}
			if err := borrowOrdered(buf, scalarBuf, func(from, to []byte) error { copy(to, from); return nil }); err != nil {
				return nil, nil, err
			}
			f := pbes2File{scrypt: true, n: 1024, r: 8, p: 1, keyLen: 32, salt: aux[:pkcs8SaltLen], iv: aux[pkcs8SaltLen:]}
			op := func() error {
				return buf.WithBytesErr(func(p []byte) error {
					file, err := marshalPBES2(scalarBuf, nil, x25519PKCS8, p[32:], f)
					if err != nil {
						return err
					}
					defer file.Destroy()
					return file.WithBytesErr(func(data []byte) error {
						k, err := ParseX25519KeyWithPassphrase(data, p[32:])
						if err != nil {
							return err
						}
						return k.Destroy()
					})
				})
			}
			return op, destroyAll(scalarBuf.Destroy, buf.Destroy), nil
		},
	},
	{
		// Encapsulate768/shared-key, for Encapsulate1024.
		name: "Encapsulate1024/shared-key", class: residueContained, heldStack: true,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			seed, m := residueRandom(t, 64), residueRandom(t, 32)
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				t.Fatal(err)
			}
			ek := dk.EncapsulationKey().Bytes()
			h := sha3.Sum256(ek)
			sum := sha3.Sum512(append(slices.Clone(m), h[:]...))
			return m, ek, []residuePattern{
				{"m", m},
				{"shared-key", sum[:32]},
				{"r", sum[32:]},
			}
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			ek, err := mlkem.NewEncapsulationKey1024(aux)
			if err != nil {
				return nil, nil, err
			}
			op := func() error {
				_, ss, err := encapsulateInto(nil, func() (shared, ct []byte, err error) {
					err = buf.WithBytesErr(func(m []byte) error {
						var e error
						shared, ct, e = mlkemtest.Encapsulate1024(ek, m)
						return e
					})
					return shared, ct, err
				})
				if err != nil {
					return err
				}
				return ss.Destroy()
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "ECDSASigner/P-256", class: residueTransient,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			d, err := k.Bytes()
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			return d, nil, beAndLE("d", d)
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			s, err := NewECDSASigner(elliptic.P256(), buf, AllowHeapTransients())
			if err != nil {
				return nil, nil, err
			}
			digest := sha256.Sum256([]byte(residueMessage))
			return signOp(s, crypto.SHA256, digest[:]), s.Destroy, nil
		},
	},
	{
		name: "RSASigner/2048", class: residueTransient, nOps: 16,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			var pats []residuePattern
			for _, v := range []struct {
				n string
				b []byte
			}{{"d", k.D.Bytes()}, {"p", k.Primes[0].Bytes()}, {"q", k.Primes[1].Bytes()},
				{"dP", k.Precomputed.Dp.Bytes()}, {"dQ", k.Precomputed.Dq.Bytes()}, {"qInv", k.Precomputed.Qinv.Bytes()}} {
				pats = append(pats, beAndLE(v.n, v.b)...)
			}
			fips, err := rsaFIPSKey(k)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			views, err := rsaFIPSSecretViews(fips)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			for _, v := range views {
				if len(v) >= 16 && !isLowEntropy(v[:16]) {
					pats = append(pats, residuePattern{"fips-form", slices.Clone(v)})
				}
			}
			return x509.MarshalPKCS1PrivateKey(k), nil, pats
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			s, err := NewRSASigner(buf, AllowHeapTransients())
			if err != nil {
				return nil, nil, err
			}
			digest := sha256.Sum256([]byte(residueMessage))
			return signOp(s, crypto.SHA256, digest[:]), s.Destroy, nil
		},
	},
	{
		name: "X25519Key", class: residueContained,
		material: x25519Material,
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			k, err := NewX25519Key(buf)
			if err != nil {
				return nil, nil, err
			}
			op := func() error {
				ss, err := k.SharedSecret([32]byte(aux))
				if err != nil {
					return err
				}
				return ss.Destroy()
			}
			return op, k.Destroy, nil
		},
	},
	{
		name: "HKDFSHA256Into", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			secret, salt := residueRandom(t, 32), residueRandom(t, 16)
			prk := hmacSHA256(salt, secret)
			out := make([]byte, 32)
			if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte(residueMessage)), out); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			pats := append([]residuePattern{{"secret", secret}, {"output", out}}, hmacKeyPatterns(t, "prk", prk, "sha256")...)
			return secret, salt, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(32)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(secret []byte) error {
					return HKDFSHA256Into(secret, aux, []byte(residueMessage), out)
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		name: "HMACSHA256Into", class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			secret := residueRandom(t, 32)
			pats := append([]residuePattern{{"output", hmacSHA256(secret, []byte(residueMessage))}}, hmacKeyPatterns(t, "key", secret, "sha256")...)
			return secret, nil, pats
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(32)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(secret []byte) error {
					return HMACSHA256Into(secret, []byte(residueMessage), out)
				})
			}
			return op, buf.Destroy, nil
		},
	},
	hkdfResidue("HKDFSHA384Into", "sha384", sha512.New384, HKDFSHA384Into),
	hmacResidue("HMACSHA384Into", "sha384", sha512.New384, HMACSHA384Into),
	hkdfResidue("HKDFSHA512Into", "sha512", sha512.New, HKDFSHA512Into),
	hmacResidue("HMACSHA512Into", "sha512", sha512.New, HMACSHA512Into),
	{
		// A secret too long for the stack region: the working region is a
		// locked buffer, and SHA-512's state is 64-bit words.
		name: "HKDFInto/SHA-512-long-secret", class: residueContained, nOps: 8,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			secret, salt := residueRandom(t, 3000), residueRandom(t, 16)
			m := hmac.New(sha512.New, salt)
			m.Write(secret)
			prk := m.Sum(nil)
			out := make([]byte, 64)
			if _, err := io.ReadFull(hkdf.New(sha512.New, secret, salt, []byte(residueMessage)), out); err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			pats := append([]residuePattern{{"secret", secret}, {"output", out}}, hmacKeyPatterns(t, "prk", prk, "sha512")...)
			return secret, salt, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(64)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(secret []byte) error {
					return HKDFInto(sha512.New, secret, aux, []byte(residueMessage), out)
				})
			}
			return op, buf.Destroy, nil
		},
	},
	{
		// An info too long for the stack region, over SHA3-256, whose HMAC
		// block is its 136-byte rate and whose state is the Keccak lanes.
		name: "HMACInto/SHA3-256-long-info", class: residueContained, nOps: 8,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			key, info := residueRandom(t, 32), residueRandom(t, 3000)
			m := hmac.New(func() hash.Hash { return sha3.New256() }, key)
			m.Write(info)
			pats := append([]residuePattern{{"output", m.Sum(nil)}}, hmacKeyPatterns(t, "key", key, "sha3-256")...)
			return key, info, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			op := func() error {
				out, err := secmem.NewEmptyBuffer(32)
				if err != nil {
					return err
				}
				defer out.Destroy()
				return buf.WithBytesErr(func(key []byte) error {
					return HMACInto(func() hash.Hash { return sha3.New256() }, key, aux, out)
				})
			}
			return op, buf.Destroy, nil
		},
	},
}

// ---------------------------------------------------------------- victims

// mlkemMaterial is a seed, a ciphertext encapsulated to its key with a known
// message m through the standard library's derandomized test helper, m, and
// the shared key.
func mlkemMaterial(t *testing.T) (seed, ct, m, shared []byte) {
	t.Helper()
	seed, m = residueRandom(t, 64), residueRandom(t, 32)
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	shared, ct, err = mlkemtest.Encapsulate768(dk.EncapsulationKey(), m)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	return seed, ct, m, shared
}

func decapsulateOp(k mlkemKey, ct []byte) func() error {
	return func() error {
		ss, err := k.Decapsulate(ct)
		if err != nil {
			return err
		}
		return ss.Destroy()
	}
}

// mlkemPatterns is every value that gives a decapsulation key of rank k, or
// the shared key of ct, away. stdKey is crypto/mlkem's expansion of seed.
func mlkemPatterns(t *testing.T, k byte, seed, m, ct, shared, ek []byte, stdKey any) []residuePattern {
	t.Helper()
	g := sha3.Sum512(append(slices.Clone(seed[:32]), k))
	h := sha3.Sum256(ek)
	kr := sha3.Sum512(append(slices.Clone(m), h[:]...))
	if !bytes.Equal(kr[:32], shared) {
		t.Fatal("SHA3-512(m || H(ek)) does not start with the shared key; the derivation these patterns come from has changed")
	}
	j := sha3.NewSHAKE256()
	j.Write(seed[32:])
	j.Write(ct)
	absorbed := sha3State(t, j)
	_, _ = j.Read(make([]byte, 32))
	pats := []residuePattern{
		{"d", seed[:32]},
		{"z", seed[32:]},
		{"s", mlkemSecretVector(t, int(k), stdKey)},
		{"sigma", g[32:]},
		{"m", m},
		{"r", kr[32:]},
		{"J(z||c)-absorbed", absorbed},
		{"J(z||c)-squeezed", sha3State(t, j)},
		{"shared-key", shared},
	}
	// The noise s and e are sampled from, and the encryption's r, e1 and e2:
	// each also gives the key or the message away. It is the head of the SHAKE
	// state it was squeezed from, so this finds that too. The polynomials
	// themselves are not searched for: before the NTT their few small
	// coefficients would match unrelated memory, and after it this test would
	// need an NTT of its own.
	for n := range 2 * k {
		pats = append(pats, residuePattern{"PRF(sigma)", sha3.SumSHAKE256(append(slices.Clone(g[32:]), n), 128)})
	}
	for n := range 2*k + 1 {
		pats = append(pats, residuePattern{"PRF(r)", sha3.SumSHAKE256(append(slices.Clone(kr[32:]), n), 128)})
	}
	return pats
}

// mlkemSecretVector reads the secret polynomials s out of a crypto/mlkem
// decapsulation key of rank k, in the layout both it and internal/mlkem use:
// 16-bit coefficients in memory order, little-endian on every platform this
// test runs on.
func mlkemSecretVector(t *testing.T, k int, stdKey any) []byte {
	t.Helper()
	s := reflect.ValueOf(stdKey).Elem().FieldByName("key").Elem().FieldByName("s")
	if s.Kind() != reflect.Array || s.Len() != k || s.Index(0).Len() != 256 {
		t.Fatalf("crypto/mlkem's s is a %v; want [%d][256]uint16", s.Type(), k)
	}
	var out []byte
	for i := range k {
		for j := range 256 {
			out = binary.LittleEndian.AppendUint16(out, uint16(s.Index(i).Index(j).Uint()))
		}
	}
	return out
}

var residueSink []byte

//go:noinline
func residueHeapCopy(p []byte) {
	b := make([]byte, len(p))
	copy(b, p)
	residueSink = b
	residueSink = nil
}

func signOp(s crypto.Signer, opts crypto.SignerOpts, digest []byte) func() error {
	return func() error {
		_, err := s.Sign(rand.Reader, digest, opts)
		return err
	}
}

func destroyAll(fs ...func() error) func() error {
	return func() error {
		var errs []error
		for _, f := range fs {
			errs = append(errs, f())
		}
		return errors.Join(errs...)
	}
}

// copyWithin copies src[off:off+n] into dst, locked memory to locked memory,
// inside a Scrub window: the copy moves the bytes through vector registers,
// and outside a window an asynchronous preemption before they are reused
// saves them onto the goroutine stack (control/preempted-copy-outside-scrub
// shows it, and an earlier version of this helper left seeds there).
func copyWithin(dst, src *secmem.SecureBuffer, off, n int) error {
	return secmem.ScrubErr(func() error {
		return src.WithBytesErr(func(s []byte) error {
			return dst.WithBytesErr(func(d []byte) error {
				copy(d, s[off:off+n])
				return nil
			})
		})
	})
}

var residueSpinAcc uint64

// preemptedCopyHeld is the outside-Scrub control. Each operation runs the
// copy on a goroutine of its own, which then keeps spinning at the same depth
// (residueSpinHold) until the next operation or the teardown releases it, so
// every asynchronous preemption saves the registers still holding the secret
// into a live frame of that goroutine, or into the runtime's per-P register
// buffers, again and again. The copy the scan looks for is therefore there
// when it looks.
//
// The in-Scrub twin cannot be held this way — a Scrub window that never ends
// would block the collector's stop-the-world — and does not need to be: it
// asserts that nothing is found. Spinning once and returning would not do on
// this side: the saved registers would have to survive in dead stack until
// the scan, against the harness's reply path writing over that stack and the
// collector moving it. On linux/arm64 they did not, about once in two hundred
// runs.
func preemptedCopyHeld(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
	dst, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		return nil, nil, err
	}
	var stop atomic.Bool
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for !stop.Load() {
			runtime.GC()
		}
	}()
	var (
		release *atomic.Bool // the current holder's
		held    = make(chan error, 8)
		holders int
	)
	letGo := func() error {
		if release == nil {
			return nil
		}
		release.Store(true)
		release = nil
		var first error
		for ; holders > 0; holders-- {
			if err := <-held; err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	op := func() error {
		if err := letGo(); err != nil {
			return err
		}
		rel, spun := new(atomic.Bool), new(atomic.Bool)
		release = rel
		holders++
		go func() {
			err := buf.WithBytesErr(func(s []byte) error {
				return dst.WithBytesErr(func(d []byte) error {
					copy(d, s[:32])
					residueSpinHold(200_000_000, spun, rel)
					return nil
				})
			})
			// A borrow that failed never reached the spin. Without this the
			// wait below would never end; the error surfaces at the next
			// letGo.
			spun.Store(true)
			held <- err
		}()
		for !spun.Load() {
			runtime.Gosched()
		}
		return nil
	}
	destroy := func() error {
		err := letGo() // the borrows end before Destroy, which waits for them
		stop.Store(true)
		<-collected
		return errors.Join(err, destroyAll(dst.Destroy, buf.Destroy)())
	}
	return op, destroy, nil
}

// residueSpinHold spins n iterations, reports that through spun, and then
// keeps spinning until release is set. It makes no calls, so the frames below
// it are never reused while it runs, and it touches few registers: those a
// 32-byte copy leaves the secret in (X0/X1 on amd64; R6, R7, R12 and R13 on
// arm64) stay as the copy left them. It must not be inlined: in the caller's
// frame the register allocator, short of low registers, reached for R6 and R7
// and overwrote the secret's first half on arm64.
//
//go:noinline
func residueSpinHold(n int, spun, release *atomic.Bool) {
	for i := 0; i < n; i++ {
		residueSpinAcc += uint64(i) ^ residueSpinAcc>>3
	}
	spun.Store(true)
	for !release.Load() {
		for i := 0; i < 1<<16; i++ {
			residueSpinAcc += uint64(i) ^ residueSpinAcc>>3
		}
	}
}

// residueSpin burns CPU without a call, so the scheduler can take the
// goroutine off it only by asynchronous preemption.
//
//go:noinline
func residueSpin(n int) {
	for i := 0; i < n; i++ {
		residueSpinAcc += uint64(i) ^ residueSpinAcc>>3
	}
}

// copyThenPreempted copies the secret between two locked buffers with nested
// WithBytesErr calls and then, after both have returned, spins while another
// goroutine collects continuously.
func copyThenPreempted(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
	dst, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		return nil, nil, err
	}
	var stop atomic.Bool
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for !stop.Load() {
			runtime.GC()
		}
	}()
	op := func() error {
		err := buf.WithBytesErr(func(s []byte) error {
			return dst.WithBytesErr(func(d []byte) error {
				copy(d, s[:32])
				return nil
			})
		})
		residueSpin(200_000_000)
		return err
	}
	destroy := func() error {
		stop.Store(true)
		<-collected
		return destroyAll(dst.Destroy, buf.Destroy)()
	}
	return op, destroy, nil
}

// preemptedCopy copies the secret between two locked buffers and, with the
// halves still in the registers, spins while another goroutine collects
// continuously — so the spin is asynchronously preempted — optionally
// inside a Scrub window.
func preemptedCopy(inScrub bool) func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
	return func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
		dst, err := secmem.NewEmptyBuffer(32)
		if err != nil {
			return nil, nil, err
		}
		var stop atomic.Bool
		collected := make(chan struct{})
		go func() {
			defer close(collected)
			for !stop.Load() {
				runtime.GC()
			}
		}()
		body := func() error {
			return buf.WithBytesErr(func(s []byte) error {
				return dst.WithBytesErr(func(d []byte) error {
					copy(d, s[:32])
					residueSpin(200_000_000)
					return nil
				})
			})
		}
		op := body
		if inScrub {
			op = func() error { return secmem.ScrubErr(body) }
		}
		destroy := func() error {
			stop.Store(true)
			<-collected
			return destroyAll(dst.Destroy, buf.Destroy)()
		}
		return op, destroy, nil
	}
}

// ---------------------------------------------------------------- patterns

func residueRandom(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	return b
}

func randomSecret(n int, label string) func(t *testing.T) ([]byte, []byte, []residuePattern) {
	return func(t *testing.T) ([]byte, []byte, []residuePattern) {
		s := residueRandom(t, n)
		return s, nil, []residuePattern{{label, s}}
	}
}

// beAndLE is a big-endian integer and its byte-reversed form, which is how
// math/big and bigmod limbs lay it out in little-endian memory.
func beAndLE(label string, be []byte) []residuePattern {
	le := slices.Clone(be)
	slices.Reverse(le)
	return []residuePattern{{label + "-be", be}, {label + "-le", le}}
}

func xorAll(b []byte, x byte) []byte {
	c := slices.Clone(b)
	for i := range c {
		c[i] ^= x
	}
	return c
}

// hkdfResidue is the HKDFSHA256Into scenario for another hash.
func hkdfResidue(name, alg string, h func() hash.Hash, derive func(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error) residueScenario {
	return residueScenario{
		name: name, class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			secret, salt := residueRandom(t, 32), residueRandom(t, 16)
			out := make([]byte, h().Size())
			if _, err := io.ReadFull(hkdf.New(h, secret, salt, []byte(residueMessage)), out); err != nil {
				t.Fatal(err)
			}
			prk := hkdf.Extract(h, secret, salt)
			pats := append([]residuePattern{{"secret", secret}, {"output", out}}, hmacKeyPatterns(t, "prk", prk, alg)...)
			return secret, salt, pats
		},
		victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
			return deriveResidueOp(buf, h().Size(), func(secret []byte, out *secmem.SecureBuffer) error {
				return derive(secret, aux, []byte(residueMessage), out)
			}), buf.Destroy, nil
		},
	}
}

// hmacResidue is the HMACSHA256Into scenario for another hash.
func hmacResidue(name, alg string, h func() hash.Hash, derive func(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error) residueScenario {
	return residueScenario{
		name: name, class: residueContained,
		material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
			secret := residueRandom(t, 32)
			m := hmac.New(h, secret)
			m.Write([]byte(residueMessage))
			return secret, nil, append([]residuePattern{{"output", m.Sum(nil)}}, hmacKeyPatterns(t, "key", secret, alg)...)
		},
		victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
			return deriveResidueOp(buf, h().Size(), func(secret []byte, out *secmem.SecureBuffer) error {
				return derive(secret, []byte(residueMessage), out)
			}), buf.Destroy, nil
		},
	}
}

// deriveResidueOp derives size bytes from the secret in buf and drops them.
func deriveResidueOp(buf *secmem.SecureBuffer, size int, derive func(secret []byte, out *secmem.SecureBuffer) error) func() error {
	return func() error {
		out, err := secmem.NewEmptyBuffer(size)
		if err != nil {
			return err
		}
		defer out.Destroy()
		return buf.WithBytesErr(func(secret []byte) error { return derive(secret, out) })
	}
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// hmacKeyPatterns covers everything an HMAC implementation derives from a
// key no longer than the hash's block that recovers the MAC: the key, the key
// XORed into the inner and outer pads, and the hash state after each pad
// block — SHA-2's chaining value in marshalled (big-endian) and in-memory
// (native little-endian words) order, or SHA-3's whole Keccak state. The
// states are key-equivalent: with them, anyone can compute the MAC.
func hmacKeyPatterns(t *testing.T, label string, key []byte, alg string) []residuePattern {
	t.Helper()
	var (
		newHash func() hash.Hash
		state   func(st []byte) []residuePattern
	)
	switch alg {
	case "sha256":
		newHash = sha256.New
		state = func(st []byte) []residuePattern { // "sha\x03", h[0..7] as big-endian uint32
			cv := slices.Clone(st[4:36])
			return []residuePattern{{"state-be", cv}, {"state-mem", wordSwap(cv, 4)}}
		}
	case "sha384", "sha512": // one state, of which SHA-384 outputs a part
		newHash = sha512.New
		if alg == "sha384" {
			newHash = sha512.New384
		}
		state = func(st []byte) []residuePattern { // "sha\x04" or "sha\x07", h[0..7] as big-endian uint64
			cv := slices.Clone(st[4:68])
			return []residuePattern{{"state-be", cv}, {"state-mem", wordSwap(cv, 8)}}
		}
	case "sha3-256":
		newHash = func() hash.Hash { return sha3.New256() }
		state = func(st []byte) []residuePattern { // "sha\x08", rate, a[200]
			return []residuePattern{{"state", slices.Clone(st[5:205])}}
		}
	default:
		t.Fatalf("hmacKeyPatterns: unknown hash %q", alg)
	}
	pats := []residuePattern{{label, key}, {label + "^ipad", xorAll(key, 0x36)}, {label + "^opad", xorAll(key, 0x5c)}}
	for _, pad := range []struct {
		name string
		x    byte
	}{{"inner", 0x36}, {"outer", 0x5c}} {
		h := newHash()
		block := make([]byte, h.BlockSize())
		copy(block, key)
		for i := range block {
			block[i] ^= pad.x
		}
		h.Write(block)
		st, err := h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		for _, p := range state(st) {
			pats = append(pats, residuePattern{label + "-" + pad.name + "-" + p.label, p.b})
		}
	}
	return pats
}

// wordSwap reverses each w-byte word of b.
func wordSwap(b []byte, w int) []byte {
	c := slices.Clone(b)
	for i := 0; i+w <= len(c); i += w {
		slices.Reverse(c[i : i+w])
	}
	return c
}

// sha3State is the 200-byte Keccak state of d, from its marshalled form
// ("sha\x09" magic, rate byte, state, n, direction).
func sha3State(t *testing.T, d *sha3.SHAKE) []byte {
	t.Helper()
	st, err := d.MarshalBinary()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if len(st) != 4+1+200+2 {
		t.Fatalf("SHAKE marshalled state is %d bytes; the layout this test reads has changed", len(st))
	}
	return slices.Clone(st[5:205])
}

// ed25519Patterns covers the seed and everything RFC 8032 signing derives
// from it that recovers the key: the expanded secret h = SHA-512(seed), the
// private scalar in edwards25519's internal (Montgomery-domain) layout, the
// nonce digest for residueMessage and the nonce scalar in both layouts — a
// nonce and its signature together give the private scalar.
func ed25519Patterns(seed []byte) []residuePattern {
	h := sha512.Sum512(seed)
	s, _ := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	nonce := sha512.Sum512(append(slices.Clone(h[32:]), residueMessage...))
	r, _ := edwards25519.NewScalar().SetUniformBytes(nonce[:])
	return []residuePattern{
		{"seed", seed},
		{"h[:32]", slices.Clone(h[:32])},
		{"h[32:]", slices.Clone(h[32:])},
		{"scalar-mem", scalarMemory(s)},
		{"nonce-digest", nonce[:]},
		{"nonce-scalar", r.Bytes()},
		{"nonce-scalar-mem", scalarMemory(r)},
	}
}

func scalarMemory(s *edwards25519.Scalar) []byte {
	//nolint:gosec // G103: reading this test's own Scalar value to learn its in-memory layout.
	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(s)), unsafe.Sizeof(*s)))
}

// aesSchedulePatterns is the expanded AES key schedule, encryption and
// decryption, exactly as crypto/aes lays it out on this architecture.
func aesSchedulePatterns(t *testing.T, label string, key []byte) []residuePattern {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	var pats []residuePattern
	for _, f := range aesRoundKeyFields {
		v, err := aesRoundKeys(blk, f)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		// Only the populated words: (rounds+1)*4 of the array.
		n := (len(key) + 28) * 4
		pats = append(pats, residuePattern{label + "-" + f, slices.Clone(v[:n])})
	}
	return pats
}

const (
	residueArgon2Time   = 1
	residueArgon2Memory = 1024 // KiB
)

func argon2Material(t *testing.T) ([]byte, []byte, []residuePattern) {
	pw, salt := residueRandom(t, 32), residueRandom(t, 16)
	out := argon2.IDKey(pw, salt, residueArgon2Time, residueArgon2Memory, 1, 32)
	// H0 per RFC 9106 §3.2: parallelism, tag length, memory, time, version,
	// type, then each of P, S, K, X length-prefixed.
	var in []byte
	for _, v := range []uint32{1, 32, residueArgon2Memory, residueArgon2Time, 0x13, 2} {
		in = binary.LittleEndian.AppendUint32(in, v)
	}
	for _, part := range [][]byte{pw, salt, nil, nil} {
		in = binary.LittleEndian.AppendUint32(in, uint32(len(part)))
		in = append(in, part...)
	}
	h0 := blake2b.Sum512(in)
	return pw, salt, []residuePattern{{"password", pw}, {"H0", h0[:]}, {"output", out}}
}

func x25519Material(t *testing.T) ([]byte, []byte, []residuePattern) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	shared, err := priv.ECDH(peer.PublicKey())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	scalar := priv.Bytes()
	clamped := slices.Clone(scalar)
	clamped[0] &= 248
	clamped[31] &= 127
	clamped[31] |= 64
	return scalar, peer.PublicKey().Bytes(), []residuePattern{{"scalar", scalar}, {"clamped", clamped}, {"shared", shared}}
}

// chachaFixtureSeed opens the fixture and reads back the seed it holds, so
// the scan hunts for the key the victim will actually load.
func chachaFixtureSeed(t *testing.T, pemBytes, pass []byte) []byte {
	t.Helper()
	s, err := ParsePrivateKeyWithPassphrase(pemBytes, pass)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	ed, ok := s.(*Ed25519Signer)
	if !ok {
		t.Fatalf("fixture parsed as %T, want *Ed25519Signer", s)
	}
	var seed []byte
	if err := ed.WithSeed(func(b []byte) error {
		seed = slices.Clone(b) //secmem:allow the parent builds the scan's patterns from it
		return nil
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	return seed
}

// marshalEncryptedOpenSSH writes seed as an aes256-ctr, bcrypt-protected
// OpenSSH key file at the given cost.
func marshalEncryptedOpenSSH(t *testing.T, seed, pass []byte, rounds int) []byte {
	t.Helper()
	buf, err := secmem.NewBuffer(slices.Clone(seed))
	if err != nil {
		t.Skipf("NewBuffer: %v", err)
	}
	s, err := NewEd25519Signer(buf)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	out, err := s.MarshalOpenSSHPrivateKeyWithPassphraseParams("residue", pass, OpenSSHPassphraseParams{Rounds: rounds})
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer out.Destroy()
	var file []byte
	if err := out.WithBytesErr(func(p []byte) error {
		file = slices.Clone(p) //secmem:allow parent side: the scan needs the file it hunts the victim's memory for
		return nil
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	return file
}

// openSSHKDFOptions reads the bcrypt salt and rounds from an openssh-key-v1
// PEM file.
func openSSHKDFOptions(t *testing.T, file []byte) ([]byte, int) {
	t.Helper()
	blk, _ := pem.Decode(file)
	if blk == nil {
		t.Fatal("not PEM")
	}
	b := blk.Bytes
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		t.Fatal("not openssh-key-v1")
	}
	b = b[len(magic):]
	str := func() []byte {
		if len(b) < 4 {
			t.Fatal("truncated")
		}
		n := binary.BigEndian.Uint32(b)
		if int(n) > len(b)-4 {
			t.Fatal("truncated")
		}
		s := b[4 : 4+n]
		b = b[4+n:]
		return s
	}
	_ = str() // cipher
	_ = str() // kdf
	opts := str()
	b = opts
	salt := str()
	if len(b) != 4 {
		t.Fatal("bad kdf options")
	}
	return slices.Clone(salt), int(binary.BigEndian.Uint32(b))
}
