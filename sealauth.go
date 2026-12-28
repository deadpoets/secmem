// sealauth.go encrypts and authenticates the sealed state.
//
// Seal encrypts the region under a key that exists only while it is being
// used, so whatever reads the memory of a dormant buffer without going through
// its PROT_NONE mapping reads ciphertext: a RAMBleed side channel, a process
// dump, a debugger. Then it takes a keyed tag over the bytes it leaves at
// rest, and Unseal verifies that before anything reads them, so a bit that
// changed after the tag was taken — a Rowhammer flip, a DRAM soft error, a
// stray write that landed before the page became PROT_NONE — is refused with
// ErrIntegrity instead of being handed out as the secret. (A stray write
// before the tag is tagged as if it belonged there.) A one-bit fault in a
// dormant signing key is not a nuisance: a signature made under a key that
// differs from the real one in a known position can reveal that bit of the
// real key.
//
// The tag is keyed, never a bare hash. An unkeyed digest of a password-sized
// secret sitting on the Go heap would be an offline guess-confirmation
// oracle; the keyed tag is none to a reader who does not have the prekey.
//
// # The prekey
//
// The key is derived from a 16 KiB prekey, not held as 32 or 64 bytes. That
// is the OpenSSH key-shielding design and it is aimed at RAMBleed-class
// reads: an attacker who recovers bits of physical memory through a
// data-dependent Rowhammer side channel reads slowly and imperfectly, and a
// key that is SHA-512 of 16 KiB demands every one of those 131072 bits
// exactly right. The prekey is allocated once per process, lazily on the
// first Seal, in a locked region registered with the janitor like any other
// secret. It is never reallocated while it is live, because a victim that
// re-allocates is a victim whose pages an attacker can place.
//
// The root key SHA-512(prekey) is recomputed on the stack for every tag and
// never cached: cached, it would be exactly the small, long-lived target the
// prekey exists to avoid. The derivation runs inside a Scrub window.
//
// Someone who reads the whole prekey exactly, together with the ciphertext and
// the nonce, can decrypt. A full memory image holds all three.
//
// # Construction
//
//	R      = SHA-512(prekey)
//	ks[j]  = HMAC-SHA-512(R, "secmem/seal/v1/enc" || id || nonce || len || j)
//	tag    = HMAC-SHA-512(R, "secmem/seal/v1/mac" || id || nonce || len || SHA-512(bytes))[:32]
//
// where id is the buffer's janitor key, nonce is 16 fresh bytes per Seal, j
// counts 64-byte blocks and bytes is the whole inner region as it sits at
// rest. The region, canary slack included, is XORed with ks; on Windows
// CryptProtectMemory then encrypts the result; the tag comes last.
//
// The nonce is drawn in sealEncipher and nowhere else, immediately before the
// keystream it selects is used. Two plaintexts under one nonce would give away
// their difference, so every path that encrypts again goes through there. XOR
// also passes a flipped bit straight through to the plaintext, so the cipher
// is never applied without the tag: WithUnauthenticatedSeal turns off both.
//
// HMAC-SHA-512 in counter mode rather than AES-CTR or ChaCha20: the standard
// library's AES keeps its key schedule on the heap, where nothing can wipe it,
// and it does not export a ChaCha20.
//
// The cipher and the tag each borrow the prekey, and WipeAllSecrets can replace
// it between the two. A buffer encrypted under one generation and tagged under
// the next would verify and then decrypt to garbage, so sealGen is set by the
// cipher and every later step refuses a different generation with ErrWiped.
//
// For the tag, hash-then-MAC lets the message hash be a one-shot
// directly over the region, and HMAC is the standard library's one-shot
// SHA-512 twice over a stack scratch, the shape secmem-crypto's in-place HMAC
// uses and residue-tests. Nothing here allocates (pinned by a test) and
// nothing secret is captured by a closure.
//
// The construction has a version in its label so that a later change is a
// new label, not a silent reinterpretation of old tags. No tag ever leaves
// the process, so there is nothing to migrate.
//
// # What this does not do
//
// It detects a change; it does not prevent one, and it does not detect a
// flip in the in-use window between Unseal and Seal. A flip in the prekey
// makes every sealed buffer unrecoverable — fail-closed, deliberately. So
// does wiping it: once WipeAllSecrets has zeroed the prekey, a sealed buffer
// that pass could not reach holds ciphertext nobody can decrypt.

package secmem

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	// sealPrekeyLen is the prekey size — OpenSSH's choice, see above.
	sealPrekeyLen = 16 << 10
	sealRootLen   = sha512.Size
	sealBlockLen  = sha512.BlockSize
	sealTagLen    = 32
	sealNonceLen  = 16

	// prekeyAttempts bounds withPrekey's retries.
	prekeyAttempts = 100

	// sealChunkLen is how much one Scrub window encrypts. A window holds off
	// asynchronous preemption on Linux, and with it a garbage collection
	// waiting to stop this goroutine, so a large buffer is done in pieces. A
	// multiple of sealRootLen, so every piece starts on a keystream block.
	sealChunkLen = 64 << 10
)

// The domain-separation labels. Byte arrays, not string constants, so they are
// copied into the stack message rather than referenced.
//
//nolint:gochecknoglobals // constant labels
var (
	sealLabelMac = [...]byte{'s', 'e', 'c', 'm', 'e', 'm', '/', 's', 'e', 'a', 'l', '/', 'v', '1', '/', 'm', 'a', 'c'}
	sealLabelEnc = [...]byte{'s', 'e', 'c', 'm', 'e', 'm', '/', 's', 'e', 'a', 'l', '/', 'v', '1', '/', 'e', 'n', 'c'}
)

// sealKeyring is the process's prekey. One per process; see the file comment
// for why it is allocated once and never moved.
//
// After WipeAllSecrets the region holds zeros and wiped is set. A zeroed
// prekey must never derive a key, so the next Seal allocates a fresh one and
// bumps gen. A buffer sealed under an earlier generation survived the wipe
// through errWipeSkipped, or was made after the wipe had started; its Unseal
// reports ErrWiped rather than a misleading ErrIntegrity.
type sealKeyring struct {
	mu     sync.Mutex // guards region, lock, wiped, key, gen — the init state
	region secRegion
	lock   *bufferRWLock
	wiped  *atomic.Bool
	key    uint64 // janitor key
	gen    uint64
}

var sealKeys sealKeyring //nolint:gochecknoglobals // one prekey per process, by design

// withPrekey runs fn with the live prekey under the keyring's shared lock. need
// is the generation the caller must have: if that prekey is gone it returns
// ErrWiped. 0 takes any, and makes a prekey if there is none. The lock is a leaf: nothing is
// acquired while it is held, so taking it under a buffer's exclusive lock
// cannot deadlock against the janitor's passes, which lock one region at a
// time.
func (k *sealKeyring) withPrekey(need uint64, fn func(prekey []byte, gen uint64) error) error {
	// Each further round takes another WipeAllSecrets. The bound only keeps a
	// program that wipes in a loop from holding the caller here.
	for range prekeyAttempts {
		k.mu.Lock()
		gone := k.lock == nil || k.wiped.Load()
		if need != 0 && (gone || k.gen != need) {
			k.mu.Unlock()
			return ErrWiped
		}
		if gone {
			if err := k.initLocked(); err != nil {
				k.mu.Unlock()
				return err
			}
		}
		lock, region, wiped, gen := k.lock, k.region, k.wiped, k.gen
		k.mu.Unlock()

		lock.rLock()
		if wiped.Load() {
			// Wiped between the check above and the lock. The caller's region is
			// not necessarily part of that pass: a buffer made after it started
			// is not. Go round for a fresh prekey, or for ErrWiped if the caller
			// needs this one.
			lock.rUnlock()
			continue
		}
		return func() error {
			defer lock.rUnlock()
			return fn(region.inner[:sealPrekeyLen], gen)
		}()
	}
	return errors.New("secmem: seal prekey: wiped each time before it could be used")
}

// initLocked allocates and fills a prekey, releasing a wiped predecessor's
// mapping first. Caller holds k.mu.
func (k *sealKeyring) initLocked() error { return k.initWith(allocSecretMem) }

// initWith is initLocked with the allocator as a parameter, so a test can
// hand it a region whose pages are larger than the prekey.
func (k *sealKeyring) initWith(alloc func(int) (secRegion, []byte, allocInfo, error)) error {
	if k.lock != nil {
		// The emergency wipe left the old region mapped and zero; reclaim it
		// the way an owner's Destroy would. Nothing can be borrowing it: every
		// withPrekey saw wiped and let go of the lock.
		_ = emergencyJanitor.release(k.key, false)
		k.lock, k.region, k.wiped, k.key = nil, secRegion{}, nil, 0
	}
	region, data, _, err := alloc(sealPrekeyLen)
	if err != nil {
		return fmt.Errorf("secmem: seal prekey: %w", err)
	}
	// The prekey is the first sealPrekeyLen bytes of the region. That is the
	// whole region where 16 KiB is a page multiple, and less than it where
	// pages are larger (64 KiB on some arm64 and ppc64 kernels); requiring
	// the two to be equal made every Seal fail there. The bytes after the
	// prekey stay zero and are never read. They carry no canary, so the
	// janitor gets the empty layout: once filled the region is read-only for
	// the rest of its life, and a stray write to them faults.
	if len(data) != sealPrekeyLen || len(region.inner) < sealPrekeyLen {
		secureWipeSlice(region.inner)
		_ = freeSecretMem(region)
		return errors.New("secmem: seal prekey: allocation is not the size asked for")
	}
	lock, wiped := newBufferRWLock(), new(atomic.Bool)
	key, err := emergencyJanitor.register(region, canaryLayout{}, lock, nil, wiped)
	if err != nil {
		secureWipeSlice(region.inner)
		_ = freeSecretMem(region)
		return fmt.Errorf("secmem: seal prekey: %w", err)
	}
	// Registered before it is filled, like every buffer (see fillInitial), so
	// there is no instant at which a live prekey is unreachable by the wipe.
	if err := fillPrekey(region, lock, wiped); err != nil {
		_ = emergencyJanitor.release(key, false)
		return fmt.Errorf("secmem: seal prekey: %w", err)
	}
	k.region, k.lock, k.wiped, k.key = region, lock, wiped, key
	k.gen++
	return nil
}

// fillPrekey writes a fresh prekey into a region the janitor already knows, and
// makes it read-only for the rest of its life: a stray write then faults
// instead of silently re-keying every sealed buffer. The janitor's wipe lifts
// that again.
//
// Both steps are under the region's exclusive lock. A wipe makes the region
// writable and then writes to it; a protection change without the lock could
// land between the two, and the wipe would fault and end the process with the
// other secrets unwiped. If a wipe took the region first this returns ErrWiped,
// as fillInitial does. The caller releases the region on any error, after the
// lock is free.
func fillPrekey(region secRegion, lock *bufferRWLock, wiped *atomic.Bool) error {
	lock.lock()
	defer lock.unlock()
	if wiped.Load() {
		return ErrWiped
	}
	if _, err := rand.Read(region.inner[:sealPrekeyLen]); err != nil {
		return err
	}
	return protectNewRegion(region, 1 /*PROT_READ*/)
}

// protectNewRegion is the protection change made while a registered region is
// still being set up. A package var solely so a test can start a wipe at that
// point; production always runs mprotectSecretMem.
var protectNewRegion = mprotectSecretMem //nolint:gochecknoglobals // test seam.

// sealPRFState is HMAC-SHA-512 with the key pads prepared once: (R ^ ipad)
// with room for a message after it, (R ^ opad) with room for the inner
// digest. A stack value; done wipes it.
type sealPRFState struct {
	ipad  [sealBlockLen + sealBlockLen]byte
	opad  [sealBlockLen + sealRootLen]byte
	inner [sealRootLen]byte
}

func (st *sealPRFState) init(root *[sealRootLen]byte) {
	copy(st.ipad[:], root[:])
	copy(st.opad[:], root[:])
	for i := range sealBlockLen {
		st.ipad[i] ^= 0x36
		st.opad[i] ^= 0x5c
	}
}

// prf writes HMAC-SHA-512(R, msg) to out. msg is at most sealBlockLen bytes.
func (st *sealPRFState) prf(out *[sealRootLen]byte, msg []byte) {
	n := sealBlockLen + copy(st.ipad[sealBlockLen:], msg)
	st.inner = sha512.Sum512(st.ipad[:n])
	copy(st.opad[sealBlockLen:], st.inner[:])
	*out = sha512.Sum512(st.opad[:])
}

func (st *sealPRFState) done() {
	secureWipeSlice(st.ipad[:])
	secureWipeSlice(st.opad[:])
	secureWipeSlice(st.inner[:])
}

// sealComputeTag derives the at-rest tag for data under the given prekey,
// buffer identity and nonce. Every secret intermediate — the root key, the
// pads, the digests — is a local wiped before return; the caller runs it in
// a Scrub window for the frame and register residue.
func sealComputeTag(tag *[sealTagLen]byte, prekey []byte, id uint64, nonce *[sealNonceLen]byte, data []byte) {
	// The prekey is 16 KiB of crypto/rand output, not a password: it has no
	// shortage of entropy to stretch, and a slow hash here would only make
	// every Seal and Unseal slower.
	root := sha512.Sum512(prekey)
	var st sealPRFState
	st.init(&root)
	secureWipeSlice(root[:])

	// Hash-then-MAC: the digest of the secret bytes is the MAC's message, a
	// stack local keyed and wiped below, never stored or compared on its own.
	// What it needs is collision resistance, not the cost of a password hash;
	// CodeQL sees secret bytes going into a fast hash and asks for the latter.
	// codeql[go/weak-sensitive-data-hashing]
	d := sha512.Sum512(data)
	var msg [len(sealLabelMac) + 8 + sealNonceLen + 8 + sha512.Size]byte
	n := copy(msg[:], sealLabelMac[:])
	binary.BigEndian.PutUint64(msg[n:], id)
	n += 8
	n += copy(msg[n:], nonce[:])
	binary.BigEndian.PutUint64(msg[n:], uint64(len(data)))
	n += 8
	copy(msg[n:], d[:])

	var out [sealRootLen]byte
	st.prf(&out, msg[:])
	copy(tag[:], out[:sealTagLen])

	secureWipeSlice(out[:])
	secureWipeSlice(d[:])
	st.done()
}

// sealXORKeystream XORs chunk, which starts off bytes into a region of total
// bytes, with the keystream for the given prekey, identity and nonce. Applying
// it twice restores the input. off is a multiple of sealRootLen. Its secrets
// are locals wiped before return, as in sealComputeTag, and the caller runs it
// in a Scrub window.
func sealXORKeystream(chunk, prekey []byte, id uint64, nonce *[sealNonceLen]byte, total, off int) {
	root := sha512.Sum512(prekey)
	var st sealPRFState
	st.init(&root)
	secureWipeSlice(root[:])

	var msg [len(sealLabelEnc) + 8 + sealNonceLen + 8 + 8]byte
	n := copy(msg[:], sealLabelEnc[:])
	binary.BigEndian.PutUint64(msg[n:], id)
	n += 8
	n += copy(msg[n:], nonce[:])
	binary.BigEndian.PutUint64(msg[n:], uint64(total)) //nolint:gosec // G115: the length of a mapping, never negative
	n += 8

	var ks [sealRootLen]byte
	for j := uint64(off) / sealRootLen; len(chunk) > 0; j++ { //nolint:gosec // G115: an offset into a mapping, never negative
		binary.BigEndian.PutUint64(msg[n:], j)
		st.prf(&ks, msg[:])
		chunk = chunk[subtle.XORBytes(chunk, chunk, ks[:]):]
	}

	secureWipeSlice(ks[:])
	st.done()
}

// sealKeystream applies the keystream to the whole region: it encrypts
// plaintext and decrypts ciphertext. When encrypting it records the prekey's
// generation; when decrypting it requires the recorded one. It fails only
// before the first byte changes, so the region is never half done. Caller
// holds s.mu with the region writable.
func (s *SecureBuffer) sealKeystream(encrypt bool) error {
	need := s.sealGen
	if encrypt {
		need = 0
	}
	return sealKeys.withPrekey(need, func(prekey []byte, gen uint64) error {
		s.sealGen = gen
		inner := s.region().inner
		for off := 0; off < len(inner); off += sealChunkLen {
			Scrub(func() {
				chunk := inner[off:min(off+sealChunkLen, len(inner))]
				sealXORKeystream(chunk, prekey, s.janitorKey, &s.sealNonce, len(inner), off)
			})
		}
		return nil
	})
}

// sealEncipher turns the region's plaintext into what Seal leaves at rest: the
// keystream, unless the buffer opted out with WithUnauthenticatedSeal, and then
// the platform's cipher where there is one. Each layer is recorded as it is
// applied, so after an error sealDecipher undoes exactly what was done. Caller
// holds s.mu with the region writable.
func (s *SecureBuffer) sealEncipher() error {
	s.sealTagged = false
	if s.sealAuth {
		if _, err := rand.Read(s.sealNonce[:]); err != nil {
			return err
		}
		if err := s.sealKeystream(true); err != nil {
			return err
		}
		s.sealStream = true
		s.sealCipher.Store(true)
	}
	applied, err := sealEncrypt(s.region())
	if err != nil {
		return err
	}
	if applied {
		s.sealPlatform = true
		s.sealCipher.Store(true)
	}
	return nil
}

// sealDecipher undoes the layers sealEncipher recorded, last one first. On an
// error the contents are still ciphertext, sealCipher stays set, and calling it
// again continues from the layer that failed. Caller holds s.mu with the region
// writable.
func (s *SecureBuffer) sealDecipher() error {
	if s.sealPlatform {
		if err := sealDecrypt(s.region()); err != nil {
			return err
		}
		s.sealPlatform = false
		s.sealTagged = false // the tag described the bytes with this layer on
	}
	if s.sealStream {
		if err := s.sealKeystream(false); err != nil {
			return err
		}
		s.sealStream = false
		s.sealTagged = false
	}
	s.sealCipher.Store(false)
	return nil
}

// sealAuthenticate takes the tag over region.inner as it is right now, under
// the nonce and prekey generation sealEncipher used. Caller holds s.mu with
// the region readable.
func (s *SecureBuffer) sealAuthenticate() error {
	if err := s.sealTagUnderPrekey(&s.sealTag); err != nil {
		return err
	}
	s.sealTagged = true
	return nil
}

// sealVerify recomputes the tag over region.inner and compares it in constant
// time with the one Seal took. Caller holds s.mu with the region readable.
func (s *SecureBuffer) sealVerify() error {
	var want [sealTagLen]byte
	if err := s.sealTagUnderPrekey(&want); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want[:], s.sealTag[:]) != 1 {
		return ErrIntegrity
	}
	return nil
}

// sealTagUnderPrekey computes the tag over region.inner into tag, or returns
// ErrWiped if the prekey is no longer the one the region was encrypted under.
func (s *SecureBuffer) sealTagUnderPrekey(tag *[sealTagLen]byte) error {
	return sealKeys.withPrekey(s.sealGen, func(prekey []byte, _ uint64) error {
		Scrub(func() {
			sealComputeTag(tag, prekey, s.janitorKey, &s.sealNonce, s.region().inner)
		})
		return nil
	})
}
