// rsa.go provides RSASigner, a crypto.Signer whose RSA private key lives
// DER-encoded in a SecureBuffer between operations.

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"
)

// RSASigner is a crypto.Signer whose RSA private key lives DER-encoded
// (PKCS#1 or PKCS#8) in a [secmem.SecureBuffer] between operations.
//
// Honesty caveat — transient materialization, at RSA scale: every Sign call
// parses the RSAPrivateKey structure where it lies in the buffer (for PKCS#8
// DER, the element inside the wrapper: the DER itself is never copied) into
// a full *rsa.PrivateKey on the Go heap — D, both
// primes, and the CRT exponents as big.Ints, plus the standard library's
// FIPS-form key (a second copy of every secret integer as bigmod limbs,
// which x509's parser builds and every Sign uses) — signs with the standard
// library, then wipes both: the FIPS-form key by reflection through its
// unexported fields (the layout is pinned by a tripwire test
// and Sign returns an error, not a signature, when it cannot be located)
// and every exported big.Int limb by hand.
//
// What that leaves on the heap, per operation, in go1.26 — unreachable
// from here, and not zeroed on a build without GOEXPERIMENT=runtimesecret:
//
//   - The parse's big-endian []byte copies of N, D, P, Q, Dp, Dq and Qinv
//     that crypto/rsa makes with big.Int.Bytes to build the FIPS-form key
//     (Dp and Dq are retained inside it and so are wiped; the other five
//     are dropped once converted), and the []byte that Validate fills
//     from each big.Int to compare the two forms.
//   - The modular-arithmetic scratch of the signature itself: bigmod Nats
//     holding the blinded message, the two CRT half-exponentiations and
//     the Montgomery tables built from p and q.
//
// math/big's pooled division scratch is not among them: for a two-prime
// key nothing on this path divides, and the one derivation this module
// performs itself — the CRT exponents of an OpenSSH-format key — is
// computed over stack arrays. A deprecated multi-prime key
// is the exception: crypto/rsa derives its CRT values with math/big, whose
// scratch is returned to a sync.Pool unwiped.
//
// On a runtimesecret build every one of those objects is allocated inside
// the surrounding [secmem.ScrubErr] and erased by the runtime at the first
// garbage collection after it becomes unreachable, not when Sign returns; on
// every other build they are reclaimed by the collector,
// not zeroed. RSA has no compact secret form — no 32-byte seed to guard —
// so custody at rest means custody of the whole DER blob, and the
// per-operation heap exposure is proportionally larger than
// [ECDSASigner]'s. If transient heap copies of the full private key are
// outside your threat model's tolerance, keep RSA keys in an HSM or KMS;
// this type's job is to be honest about that line, not to blur it.
//
// Because of that, the constructors refuse on a build where those copies
// are never erased — every build without GOEXPERIMENT=runtimesecret — with
// an error wrapping [ErrHeapTransients], unless the caller passes
// [AllowHeapTransients]. The refusal is the default so that choosing this
// residual is visible at the call site rather than discovered in a heap
// dump. README, "What each signer actually buys you", sets out when opting
// in is reasonable.
//
// Each Sign re-runs DER parsing, key validation, and CRT precomputation —
// the price of not keeping a live heap key; the benchmarks measure it. The
// modular exponentiation dominates for 2048-bit keys and up.
//
// RSASigner deliberately implements only crypto.Signer, not
// crypto.Decrypter: RSA decryption (and PKCS#1 v1.5 decryption especially)
// carries padding-oracle risk that deserves its own design pass, not a
// free ride on a signing type.
//
// The public key is captured once at construction and cached: Public and
// Equal keep working after Destroy or while sealed. Concurrent Sign calls
// are safe (the underlying buffer takes a read lock per borrow). A signer that
// nothing refers to any more is wiped and released by the garbage collector:
// see [Signer], also for its use as a TLS key.
//
// Suite: CNSA 1.0 from 3072 bits; not CNSA below that. NIST-approved. Not quantum-resistant. For CNSA 2.0 use [MLDSASigner] with ML-DSA-87.
type RSASigner struct {
	derBuf *secmem.SecureBuffer
	// Where the RSAPrivateKey (PKCS#1) structure sits in derBuf: all of it,
	// or the content of a PKCS#8 wrapper's OCTET STRING. Sign parses that
	// span in place; handing the wrapper to crypto/x509 instead would have
	// it copy the whole key to the heap first.
	keyOff, keyLen int
	pub            *rsa.PublicKey
}

// NewRSASigner wraps an RSA private key, DER-encoded as PKCS#1 ("RSA
// PRIVATE KEY") or PKCS#8 ("PRIVATE KEY"), already held in a SecureBuffer.
// The encoding is auto-detected once at construction; the key is validated
// (n = p·q, e·d ≡ 1) by crypto/x509's parser. On success the RSASigner owns
// derBuf — call [RSASigner.Destroy] to release it. On failure, ownership is
// not transferred.
//
// From PEM, use [ParsePrivateKey] or [ParsePrivateKeyWithPassphrase], which
// decode straight into a SecureBuffer; [encoding/pem] puts the DER on the heap.
//
// A modulus under 2048 bits is refused with an error wrapping
// [ErrUnsupportedKey] and [ErrRetiredAlgorithm]; there is no way to opt in.
// A modulus over 16384 bits, a prime over 8192, a public
// exponent over 24 bits (or even, or 1), or more than five primes is refused
// from the encoded lengths, before the standard library validates the key —
// work that grows with the square of those sizes, on DER that may have come
// from a file. [ParsePrivateKey] and [ParsePrivateKeyWithPassphrase] reach
// this constructor for every container, so the rule is the same for all.
//
// On a build without GOEXPERIMENT=runtimesecret (Windows, macOS, and Linux
// without the experiment) this refuses with an error wrapping
// [ErrHeapTransients] unless opts include [AllowHeapTransients], because
// every signature this type makes leaves copies of the private key on the
// heap that nothing erases there. The check runs before the key is read.
func NewRSASigner(derBuf *secmem.SecureBuffer, opts ...Option) (*RSASigner, error) {
	return newRSASigner(derBuf, resolveOptions(opts))
}

// newRSASigner is NewRSASigner with its options already resolved, shared with
// GenerateRSASigner and the parsers so the gate is decided once per call.
func newRSASigner(derBuf *secmem.SecureBuffer, o options) (*RSASigner, error) {
	if err := o.checkHeapTransients("secmemcrypto: new rsa signer"); err != nil {
		return nil, err
	}
	if derBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if err := bufferGone(derBuf); err != nil {
		return nil, fmt.Errorf("secmemcrypto: new rsa signer: %w", err)
	}

	var (
		pub            *rsa.PublicKey
		keyOff, keyLen int
	)
	err := secmem.ScrubErr(func() error {
		return derBuf.WithBytesErr(func(der []byte) (err error) {
			pkcs1, lerr := locatePKCS1(der)
			if lerr != nil {
				return lerr
			}
			if pkcs1 == nil {
				return rejectNonRSAPKCS8(der)
			}
			if err := checkPKCS1Size(pkcs1); err != nil {
				return err
			}
			key, perr := parsePKCS1(pkcs1)
			if perr != nil {
				return perr
			}
			// pkcs1 is a sub-slice of der; its position is what Sign needs.
			off, ok := subsliceOffset(der, pkcs1)
			if !ok {
				return errors.Join(errors.New("secmemcrypto: internal: RSA key not located inside its buffer"), wipeRSAPrivateKey(key))
			}
			keyOff, keyLen = off, len(pkcs1)
			defer func() { err = errors.Join(err, wipeRSAPrivateKey(key)) }()
			// Copy the embedded struct out so nothing retains the transient
			// *PrivateKey — holding &key.PublicKey would keep the whole key,
			// including its internal FIPS form, reachable forever.
			pubCopy := key.PublicKey
			pub = &pubCopy
			return nil
		})
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: new rsa signer", err)
	}
	return &RSASigner{derBuf: derBuf, keyOff: keyOff, keyLen: keyLen, pub: pub}, nil
}

// GenerateRSASigner generates a fresh RSA key of the given bit size with
// [rsa.GenerateKey] and stores it PKCS#1-DER-encoded in a new SecureBuffer.
//
// Honesty caveat: RSA key generation is inherently a heap operation —
// candidate primes, primality-test scratch, and the finished key all
// materialize in ordinary memory, and only the finished key — its exported
// big.Int limbs, its FIPS-form copy, and the DER — can be wiped from here
// (the rest is erased by [secmem.ScrubErr] on GOEXPERIMENT=runtimesecret
// builds, otherwise GC-reclaimed, not zeroed). If that one-time window
// matters to your threat model, generate RSA keys in an HSM/KMS and import
// the DER instead.
//
// bits must be between 2048 and 16384, the sizes [NewRSASigner] accepts.
//
// On a build without GOEXPERIMENT=runtimesecret (Windows, macOS, and Linux
// without the experiment) this refuses with an error wrapping
// [ErrHeapTransients] unless opts include [AllowHeapTransients], because
// every signature this type makes leaves copies of the private key on the
// heap that nothing erases there. The check runs before a key is generated.
func GenerateRSASigner(bits int, opts ...Option) (*RSASigner, error) {
	o := resolveOptions(opts)
	if err := o.checkHeapTransients("secmemcrypto: generate rsa key"); err != nil {
		return nil, err
	}
	if bits < rsaMinModulusBits {
		return nil, onePrefix(fmt.Sprintf("secmemcrypto: generate rsa key: %d bits", bits), errWeakRSA)
	}
	if bits > rsaMaxModulusBits {
		return nil, fmt.Errorf("secmemcrypto: generate rsa key: %d bits is too large (the maximum is %d)", bits, rsaMaxModulusBits)
	}
	var buf *secmem.SecureBuffer
	err := secmem.ScrubErr(func() (err error) {
		key, gerr := rsa.GenerateKey(rand.Reader, bits)
		if gerr != nil {
			return gerr
		}
		defer func() { err = errors.Join(err, wipeRSAPrivateKey(key)) }()
		// NewBuffer wipes its source slice on every path, success or
		// failure (see its doc), so the DER — a complete private key on the
		// plain heap — is gone either way. The wipe below is belt and
		// braces: it costs nothing and does not depend on the core's
		// contract staying what it is.
		der := x509.MarshalPKCS1PrivateKey(key)
		var berr error
		buf, berr = o.buf.newBuffer(der)
		if berr != nil {
			secmem.SecureWipe(der)
		}
		return berr
	})
	if err != nil {
		_ = buf.Destroy() // set if only the wipe failed
		return nil, onePrefix("secmemcrypto: generate rsa key", err)
	}
	s, err := newRSASigner(buf, o)
	if err != nil {
		_ = buf.Destroy()
		return nil, err
	}
	return s, nil
}

// Public implements crypto.Signer. It returns a fresh *rsa.PublicKey copy
// on every call, so a caller mutating the returned key's N cannot corrupt
// the cached one. Returns nil on a nil receiver.
func (s *RSASigner) Public() crypto.PublicKey {
	if s == nil || s.pub == nil {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).Set(s.pub.N), E: s.pub.E}
}

// Sign implements crypto.Signer, delegating to [rsa.PrivateKey.Sign]:
// pass a [crypto.Hash] as opts for PKCS#1 v1.5 signatures, or
// *[rsa.PSSOptions] for PSS. opts must be non-nil. digest must be the
// opts-hash of the message (with the PKCS#1 v1.5 legacy exception that
// opts.HashFunc() == 0 signs digest directly).
//
// random is passed through to the standard library; pass
// [crypto/rand.Reader]. (PKCS#1 v1.5 signing is deterministic and ignores
// it; since Go 1.26, PSS always draws salt from a secure internal source
// and ignores the actual Reader unless GODEBUG=cryptocustomrand=1.)
//
// See the type comment for what Sign does and does not guarantee about
// where key bytes live during the operation.
func (s *RSASigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s == nil || s.derBuf == nil {
		return nil, fmt.Errorf("secmemcrypto: rsa sign: %w", secmem.ErrDestroyed)
	}
	if opts == nil {
		return nil, errors.New("secmemcrypto: rsa sign: nil opts (pass the digest's crypto.Hash, or *rsa.PSSOptions)")
	}
	// A typed nil passes the interface check above but would nil-deref
	// inside crypto/rsa after the key is already materialized.
	if pss, ok := opts.(*rsa.PSSOptions); ok && pss == nil {
		return nil, errors.New("secmemcrypto: rsa sign: nil *rsa.PSSOptions (pass a non-nil *rsa.PSSOptions, or the digest's crypto.Hash for PKCS#1 v1.5)")
	}
	var sig []byte
	err := secmem.ScrubErr(func() error {
		return s.derBuf.WithBytesErr(func(der []byte) (err error) {
			if s.keyOff < 0 || s.keyLen < 0 || s.keyOff+s.keyLen > len(der) {
				return errors.New("secmemcrypto: key buffer is shorter than the key it was built with")
			}
			priv, perr := parsePKCS1(der[s.keyOff : s.keyOff+s.keyLen])
			if perr != nil {
				return perr
			}
			defer func() { err = errors.Join(err, wipeRSAPrivateKey(priv)) }()
			var serr error
			sig, serr = priv.Sign(random, digest, opts)
			return serr
		})
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: rsa sign", err)
	}
	return sig, nil
}

// WithDER borrows the DER-encoded private key for the duration of fn — the
// deliberate egress point for persisting the key. The bytes are exactly
// what was provided to [NewRSASigner] (or PKCS#1 DER for a generated key).
// The slice is valid ONLY inside fn and must not be retained; any copy fn
// makes leaves secmem's protection and becomes the caller's responsibility.
// Returns an error wrapping [secmem.ErrDestroyed] or [secmem.ErrSealed]
// when the key is no longer accessible.
func (s *RSASigner) WithDER(fn func(der []byte) error) error {
	if s == nil || s.derBuf == nil {
		return fmt.Errorf("secmemcrypto: with der: %w", secmem.ErrDestroyed)
	}
	return s.derBuf.WithBytesErr(fn)
}

// Equal reports whether s's public key equals x. Pass a public key
// (typically other.Public()), not another *RSASigner: the comparison
// type-asserts x to *rsa.PublicKey and any other type compares false
// without error. Returns false on a nil receiver.
func (s *RSASigner) Equal(x crypto.PublicKey) bool {
	if s == nil || s.pub == nil {
		return false
	}
	return s.pub.Equal(x)
}

// Seal closes the key while it is idle, as [secmem.SecureBuffer.Seal] does a
// buffer: until [RSASigner.Unseal], Sign and WithDER return an error wrapping
// [secmem.ErrSealed]. Public and Equal keep working. It waits for an operation
// in progress. Idempotent. See [Signer], "Sealing an idle key".
func (s *RSASigner) Seal() error {
	if s == nil {
		return sealKey(nil)
	}
	return sealKey(s.derBuf)
}

// Unseal reverses [RSASigner.Seal]. On an error the key stays sealed; a key
// whose contents changed while it was sealed fails with [secmem.ErrIntegrity].
// Idempotent.
func (s *RSASigner) Unseal() error {
	if s == nil {
		return unsealKey(nil)
	}
	return unsealKey(s.derBuf)
}

// Destroy wipes and releases the underlying DER buffer. Destroy is
// idempotent and nil-receiver safe. Further calls to Sign or WithDER return
// an error wrapping [secmem.ErrDestroyed]; Public and Equal remain safe to
// call, since the cached public key is not secret.
func (s *RSASigner) Destroy() error {
	if s == nil {
		return nil
	}
	return s.derBuf.Destroy()
}

// subsliceOffset returns where inner starts within outer, given that inner
// was obtained by slicing outer. Two slices of one array end at the same
// place, so the offset is the difference of their capacities; the address
// comparison confirms it rather than trusting how inner was sliced.
func subsliceOffset(outer, inner []byte) (int, bool) {
	off := cap(outer) - cap(inner)
	if len(inner) == 0 || off < 0 || off+len(inner) > len(outer) || &outer[off] != &inner[0] {
		return 0, false
	}
	return off, true
}

// parsePKCS1 parses an RSAPrivateKey structure with the standard library.
// For a key that arrived as PKCS#8 this is still the right call, on the
// wrapped element: x509.ParsePKCS8PrivateKey does exactly this for an RSA
// key, after copying the element to the heap.
func parsePKCS1(pkcs1 []byte) (*rsa.PrivateKey, error) {
	key, err := x509.ParsePKCS1PrivateKey(pkcs1)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: parse PKCS#1: %w", err)
	}
	return key, nil
}

// rejectNonRSAPKCS8 is the constructor's answer for a PKCS#8 structure
// whose algorithm is not RSA: an error that says what the key is and where
// to take it. The algorithm identifier is read in place and nothing is
// parsed — asking crypto/x509 what the structure holds would put that key on
// the heap to answer, in copies this package can only partly wipe (and, for
// key types the standard library adds later, not at all).
func rejectNonRSAPKCS8(der []byte) error {
	in := cryptobyte.String(der)
	var seq, version, alg, oid cryptobyte.String
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1(&version, cbasn1.INTEGER) ||
		!seq.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) {
		return errNotRSADER
	}
	switch {
	case bytes.Equal(oid, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}): // id-ecPublicKey
		return errors.New("secmemcrypto: PKCS#8 DER holds an ECDSA key, not RSA (store its raw scalar in a SecureBuffer and use NewECDSASigner)")
	case bytes.Equal(oid, []byte{0x2b, 0x65, 0x70}): // id-Ed25519
		return errors.New("secmemcrypto: PKCS#8 DER holds an Ed25519 key, not RSA (store its seed in a SecureBuffer and use NewEd25519Signer)")
	case bytes.Equal(oid, []byte{0x2b, 0x65, 0x6e}), bytes.Equal(oid, []byte{0x2b, 0x65, 0x6f}): // id-X25519, id-X448
		return errors.New("secmemcrypto: PKCS#8 DER holds an ECDH (X25519/X448) key, not RSA (store its scalar in a SecureBuffer and use X25519Key)")
	default:
		return errors.New("secmemcrypto: PKCS#8 DER holds a key of another algorithm, not RSA")
	}
}

// wipeRSAPrivateKey zeroes the secret material of a transiently
// materialized *rsa.PrivateKey: the FIPS-form key inside Precomputed
// (wipeRSAFIPSKey, by reflection — its error is returned, and means the
// key is still live on the heap), then D, the primes, and every CRT
// precomputation big.Int. The public N/E are left intact (callers may have
// copied the embedded PublicKey, which shares N).
//
// Like [wipeECDSAPrivateKey] it is a package var so a test can wrap it to
// prove Sign's deferred wipe fires on the live transient; production always
// runs the value defined here.
var wipeRSAPrivateKey = func(key *rsa.PrivateKey) error {
	if key == nil {
		return nil
	}
	err := wipeRSAFIPSKey(key)
	wipeBigInt(key.D)
	for _, p := range key.Primes {
		wipeBigInt(p)
	}
	wipeBigInt(key.Precomputed.Dp)
	wipeBigInt(key.Precomputed.Dq)
	wipeBigInt(key.Precomputed.Qinv)
	// CRTValues is deprecated but Precompute still fills it in for
	// multi-prime keys — deprecated secrets still need wiping.
	//nolint:staticcheck // SA1019: see above
	//lint:ignore SA1019 wiping the deprecated CRTValues secrets is the point
	crt := key.Precomputed.CRTValues
	for i := range crt {
		wipeBigInt(crt[i].Exp)
		wipeBigInt(crt[i].Coeff)
		wipeBigInt(crt[i].R)
	}
	runtime.KeepAlive(key)
	return err
}
