package secmemcrypto

import (
	"crypto/fips140"
	"errors"
	"fmt"
	"strings"

	"github.com/deadpoets/secmem"
)

// ErrHeapTransients is returned, wrapped, when a call would copy secret
// material through the Go heap on a build where nothing erases those copies.
// It refuses the key types whose every signature copies the private key,
// [RSASigner] and [ECDSASigner], and [HKDFInto] and [HMACInto] over a hash
// that has no in-place implementation.
//
// That is every build except linux/amd64 and linux/arm64 compiled with
// GOEXPERIMENT=runtimesecret: Windows, macOS, and Linux without the
// experiment. There the standard library's per-operation copies of the scalar
// or the key (listed in each type's doc and in the README under "What each
// signer actually buys you") are reclaimed by the collector but never zeroed,
// so a heap dump of a process that signs can contain the key whether or not
// the durable copy lives in a SecureBuffer.
//
// Returned by [NewRSASigner], [GenerateRSASigner], [NewECDSASigner],
// [GenerateECDSASigner], by [ParsePrivateKey] and
// [ParsePrivateKeyWithPassphrase] for an RSA or EC key file, and by
// [HKDFInto] and [HMACInto] given a hash other than SHA-2 or SHA-3, which
// have no in-place implementation. The refusal happens before the key is
// handed to the standard library, so a refused call makes none of the heap
// copies it exists to prevent. A caller who accepts that residual passes
// [AllowHeapTransients]; a caller who does not should build with the
// experiment or keep the key in an HSM or KMS. Ed25519, X25519, ML-KEM and
// ML-DSA keys, which this module operates on in locked memory and on a stack
// it wipes, are never refused for this. Nor are [Encapsulate768] and
// [Encapsulate1024], which wipe the one heap slice the standard library
// makes.
var ErrHeapTransients = errors.New("secmemcrypto: operation would leave key material on the unprotected heap on this build")

// ErrFIPSMode is returned, wrapped, when Go's FIPS 140-3 mode is on
// ([crypto/fips140.Enabled]) and a call would do cryptography outside the
// standard library's FIPS 140-3 module, which is the only code a validation of
// Go covers. This module has its own implementations of several algorithms, so
// that it can wipe what they leave behind, and none of them is part of that
// module. Without this error nothing would report it: not even
// GODEBUG=fips140=only sees code outside the standard library.
//
// Refused: every constructor and generator of [Ed25519Signer], [X25519Key],
// [MLKEM768Key], [MLKEM1024Key] and MLDSASigner; [ParsePrivateKey] for an
// Ed25519 or ML-DSA file; [ParsePrivateKeyWithPassphrase] for any file, since the
// passphrase is stretched here; [ParseDecapsulationKey] and
// [ParseDecapsulationKeyWithPassphrase], [ParseX25519Key] and
// [ParseX25519KeyWithPassphrase]; [HMACInto], [HKDFInto] and their forms named
// after a hash; and the Argon2 and bcrypt_pbkdf functions. A buffer passed to a
// refused constructor stays the caller's.
//
// Not refused, because the standard library does the cryptography:
// [RSASigner], [ECDSASigner], [Encapsulate768], [Encapsulate1024], and
// [WithAESGCM] (which the standard library itself refuses under
// GODEBUG=fips140=only). [OpenInto] and [SealFrom] use the AEAD the caller gives
// them.
// That a call is not refused does not make a program compliant.
//
// [AllowOutsideFIPSModule] lifts the refusal.
var ErrFIPSMode = errors.New("secmemcrypto: FIPS 140-3 mode is on and this operation runs outside Go's FIPS 140-3 module")

// Option configures a constructor, parser or derivation in this package.
// Every exported function that allocates a [secmem.SecureBuffer] takes them,
// and every key type remembers the ones it was built with, for the buffers
// its methods allocate later.
type Option func(*options)

type options struct {
	allowHeapTransients bool
	allowOutsideFIPS    bool
	buf                 bufferOptions
}

// bufferOptions is the core options a call was given through
// [BufferOptions], and the only way this package allocates: every
// SecureBuffer it creates — a key, an output, a scratch workspace — comes
// from one of the two methods below, so an option given at the call site
// reaches all of them. A key type keeps the value it was constructed with.
// bufferoptions_test.go fails if anything else in the package calls a core
// constructor.
type bufferOptions []secmem.Option

func (b bufferOptions) newEmptyBuffer(size int) (*secmem.SecureBuffer, error) {
	return secmem.NewEmptyBuffer(size, b...)
}

// newBuffer is secmem.NewBuffer: raw is wiped whether or not it succeeds.
func (b bufferOptions) newBuffer(raw []byte) (*secmem.SecureBuffer, error) {
	return secmem.NewBuffer(raw, b...)
}

// BufferOptions passes core options to every [secmem.SecureBuffer] the call
// allocates: the buffer a constructor or generator returns inside its key,
// the outputs a key's methods return later ([X25519Key.SharedSecret],
// [MLKEM768Key.Decapsulate], [MLKEM1024Key.Decapsulate], the Marshal
// forms — a key keeps the options it was built with), and the locked scratch a
// derivation or a parser uses and frees within the call.
//
// Any core option passes through — for example [secmem.WithInsecureFallback]
// or [secmem.WithUnauthenticatedSeal]. [secmem.WithInsecureFallback] is the
// one that trades protection for portability. Without it this package is
// secure-memory-only: on a platform with no lockable off-heap memory every
// allocating call fails with an error wrapping
// [secmem.ErrNoSecureMemory]. With it, there, the same calls succeed on
// plain heap memory with none of the protections this module's documentation
// describes — the buffers report Capabilities().Insecure — which is the
// core's trade, made visible at the call site in the core's own words:
//
//	secmemcrypto.GenerateEd25519Signer(
//		secmemcrypto.BufferOptions(secmem.WithInsecureFallback()))
//
// On Linux, macOS and Windows it changes nothing. A buffer the caller
// allocates and hands in (a seed, an out) is the caller's, and is governed
// by the options the caller gave the core for it, not by this one.
//
// The name follows [AllowHeapTransients] rather than the core's With form:
// in this package With… names the scoped borrows ([WithAESGCM],
// [Ed25519Signer.WithSeed]).
func BufferOptions(opts ...secmem.Option) Option {
	return func(o *options) {
		// A fresh backing array each time: options values are copied, and
		// an append into shared spare capacity would let one call's options
		// overwrite another's.
		o.buf = append(o.buf[:len(o.buf):len(o.buf)], opts...)
	}
}

// AllowHeapTransients lets [RSASigner] and [ECDSASigner] be built, and
// [HKDFInto] and [HMACInto] run over a hash other than SHA-2 or SHA-3, on a
// build where their per-operation heap copies are never erased.
// Without it, the constructors and the parsers refuse such keys there with
// [ErrHeapTransients].
//
// Pass it when the durable key in locked memory is what you want and the
// transients are an accepted residual: a process that loads a key and uses
// it rarely spends most of its life with the key only in the buffer. Do not
// pass it to make an error go away on a service that signs
// continuously — that process has an unwiped copy of the key on the heap at
// almost every moment, and the buffer does not change that. It has no
// effect on a GOEXPERIMENT=runtimesecret build, where nothing is refused, nor
// on Ed25519, X25519, ML-KEM or ML-DSA, which never make the copies.
func AllowHeapTransients() Option {
	return func(o *options) { o.allowHeapTransients = true }
}

// AllowOutsideFIPSModule lets a call go ahead in FIPS 140-3 mode although it
// does its cryptography outside the standard library's FIPS 140-3 module;
// without it such calls return [ErrFIPSMode]. A key built with it keeps working
// for its whole life. Pass it for a use that does not have to be validated. It
// has no effect when FIPS mode is off, and does not change what
// GODEBUG=fips140=only makes the standard library itself refuse.
func AllowOutsideFIPSModule() Option {
	return func(o *options) { o.allowOutsideFIPS = true }
}

// fipsMode reports whether Go's FIPS 140-3 mode is on. It cannot change while
// the program runs, which is why checking it at construction is enough. A
// package var so that a test can exercise both answers; fips_test.go pins the
// default.
var fipsMode = fips140.Enabled

// checkFIPS is the gate every entry point calls that does cryptography outside
// Go's module, before it touches key material. op names it for the error.
// TestFIPSMode_EveryEntryPointClassified fails for one that is neither gated
// nor listed as running inside the module.
func (o options) checkFIPS(op string) error {
	if o.allowOutsideFIPS || !fipsMode() {
		return nil
	}
	return onePrefix(op, fmt.Errorf("%w (pass AllowOutsideFIPSModule if this use does not need a validated module)", ErrFIPSMode))
}

// resolveOptions folds opts into one value. A nil Option is ignored.
//
// The no-options case returns before the fold on purpose: an Option is
// called with a pointer to the value being built, which moves that value to
// the heap, and the functions whose allocation counts classification_test.go
// pins (the in-place HMAC and HKDF) resolve their options on every call.
func resolveOptions(opts []Option) options {
	if len(opts) == 0 {
		return options{}
	}
	return foldOptions(opts)
}

func foldOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// heapTransientsAllowed decides whether RSASigner and ECDSASigner may be built
// on this build without an explicit AllowHeapTransients. It is true exactly where the runtime erases the heap
// copies those types make — at the next garbage collection, not when the
// operation returns: a GOEXPERIMENT=runtimesecret build on linux/amd64 or
// linux/arm64.
//
// A package var, not a direct call, so a test can exercise both outcomes
// on any build; policy_test.go pins that its default is
// secmem.RuntimeSecretActive, so this cannot quietly become permissive.
var heapTransientsAllowed = secmem.RuntimeSecretActive

// checkHeapTransientsHash is the same gate for HMACInto and HKDFInto given
// a hash that has no in-place implementation; its remedy names the hashes
// that do.
func (o options) checkHeapTransientsHash(op string) error {
	if o.allowHeapTransients || heapTransientsAllowed() {
		return nil
	}
	return onePrefix(op, fmt.Errorf("%w (use a SHA-2 or SHA-3 hash, which run in place, build with GOEXPERIMENT=runtimesecret on linux/amd64 or linux/arm64, or pass AllowHeapTransients to accept the residual)", ErrHeapTransients))
}

// checkHeapTransients is the gate every RSA and ECDSA constructor
// calls before touching key material; op names the constructor for the
// error.
func (o options) checkHeapTransients(op string) error {
	if o.allowHeapTransients || heapTransientsAllowed() {
		return nil
	}
	return onePrefix(op, fmt.Errorf("%w (%s)", ErrHeapTransients, heapTransientsRemedy))
}

// heapTransientsRemedy is what the refusal of an RSA or EC key tells the caller
// to do: what most can do first, the opt-out last.
const heapTransientsRemedy = "use an Ed25519 or ML-DSA key, build with GOEXPERIMENT=runtimesecret on linux/amd64 or linux/arm64, keep the key in an HSM or KMS, or pass AllowHeapTransients to accept the residual"

// errPrefix begins this package's errors. onePrefix keeps it to once in a
// message.
const errPrefix = "secmemcrypto: "

// onePrefix is fmt.Errorf("%s: %w", op, err) for an err that may be one of this
// package's own: op carries the prefix, and err's text goes in without it.
func onePrefix(op string, err error) error {
	return &wrappedError{op + ": " + strings.ReplaceAll(err.Error(), errPrefix, ""), err}
}

type wrappedError struct {
	msg string
	err error
}

func (e *wrappedError) Error() string { return e.msg }
func (e *wrappedError) Unwrap() error { return e.err }
