// parse.go is the ingress counterpart of marshal_openssh.go: it turns a
// private-key file into one of this package's signers with the key material
// written straight into locked memory. The common route — pem.Decode, then
// ssh.ParseRawPrivateKey or crypto/x509 — materialises the whole key on the
// Go heap twice over (the decoded DER, then the parsed *PrivateKey with its
// big.Int limbs), and nothing can wipe either copy. Here the base64 body is
// decoded into a SecureBuffer, the structure is read in place with
// zero-copy cursors, and the secret is copied once, into the buffer the
// signer will own. The parser puts nothing secret on the heap for any key
// type; what the RSA and ECDSA signer constructors then do is in their docs.

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"
)

// ErrEncryptedKey is returned by [ParsePrivateKey] for a passphrase-protected
// key: an OpenSSH file with a cipher or KDF other than "none", a PKCS#8
// "ENCRYPTED PRIVATE KEY" block (PEM or bare DER), or a legacy PEM block
// with Proc-Type / DEK-Info headers. A protected OpenSSH file and a PKCS#8
// PBES2 file open with [ParsePrivateKeyWithPassphrase]. Legacy PEM
// encryption, and PKCS#8 files under PBES1, the PKCS#12 PBEs or PBES2 over
// DES, 3DES or RC2, never will: for those the error also wraps
// [ErrRetiredAlgorithm] and names the command that converts the file.
// [ParseDecapsulationKey] and [ParseX25519Key] return it for a protected
// PKCS#8 file too.
var ErrEncryptedKey = errors.New("secmemcrypto: private key is passphrase-protected")

// ErrRetiredAlgorithm marks a refusal that is a decision rather than a gap:
// the input names a construction that should not be in use, and this
// package will not grow support for it. Errors that wrap it also wrap
// [ErrEncryptedKey] or [ErrUnsupportedKey], so existing checks keep
// working; test for this one when you want to tell "convert the file" from
// "wait for a release".
//
// It marks keys too weak to sign with: RSA under 2048 bits and ECDSA on
// P-224. No conversion helps those; generate a new key. The rest of what it
// marks is password-based key-file encryption, of two kinds: legacy PEM
// encryption, and the PKCS#8 schemes listed below. Legacy PEM encryption is
// the Proc-Type / DEK-Info headers openssl wrote before PKCS#8, and
// ssh-keygen before the OpenSSH format. Its key is MD5 of the passphrase and
// an 8-byte salt, run once (OpenSSL's EVP_BytesToKey), which is not a
// password KDF in any modern sense: there is no cost parameter to raise, so
// an offline guess costs one or two MD5 calls. The ciphertext is then
// unauthenticated CBC, so it is malleable and gives a padding oracle to
// anything that reports decryption failures. Supporting it would mean
// implementing all of that, correctly, to make files that should be
// re-encrypted keep working — which is the opposite of the service this
// package is trying to do. `ssh-keygen -p -f key` and `openssl pkey -in key
// -out key` both rewrite such a file in a format this package reads.
//
// The PKCS#8 side of the same decision: PBES1 and the PKCS#12
// password-based encryption schemes — a KDF iterating MD2, MD5 or SHA-1
// over the passphrase, then DES, 3DES, RC2 or RC4 — and PBES2 over DES,
// 3DES or RC2, are refused the same way. `openssl pkcs8 -topk8 -v2
// aes-256-cbc` rewrites any of them in a form this package reads.
//
// It is deliberately NOT returned for things that are merely unimplemented
// — the AES-GCM schemes of PBES2, the OpenSSH ciphers this package does not
// run, an unknown KDF — because those may yet arrive, and a caller should
// be able to tell the two apart. Nor is it returned for a file refused for
// what it would cost — a PBKDF2 count over [MaxPBKDF2Iterations], scrypt
// parameters over [MaxScryptMemory] or [MaxScryptWork]: the algorithm is
// one this package runs, and the same key under ordinary parameters opens.
var ErrRetiredAlgorithm = errors.New("secmemcrypto: retired algorithm, permanently unsupported")

// errLegacyPEM is the PEM refusal that carries ErrRetiredAlgorithm (the
// PKCS#8 ones are in pbes2.go). It is built once, with the remedy in it,
// so that both entry points say the same thing: ParsePrivateKey wraps it
// in ErrEncryptedKey and ParsePrivateKeyWithPassphrase in
// ErrUnsupportedKey, each keeping the sentinel it always returned.
var errLegacyPEM = fmt.Errorf("%w: legacy PEM encryption (Proc-Type / DEK-Info headers); re-encrypt it with ssh-keygen -p or openssl pkey", ErrRetiredAlgorithm)

// ErrUnsupportedKey is returned by [ParsePrivateKey] and
// [ParsePrivateKeyWithPassphrase] for a well-formed key of a kind this
// package has no signer for: DSA, FIDO (sk-*) keys, certificates, X25519/X448
// (agreement keys, not signers — see [ParseX25519Key]), ML-KEM (see
// [ParseDecapsulationKey]), RSA-PSS parameterised PKCS#8, ML-DSA files
// without the seed (any ML-DSA file in a build made with Go 1.26), RSA under
// 2048 bits, and curves other than P-256/384/521 (P-224 and small RSA also
// wrap [ErrRetiredAlgorithm], except from an encrypted PKCS#8 file, whose
// refusals say less). [ParsePrivateKeyWithPassphrase] also returns it for a
// protection scheme it does not run, as its documentation lists.
// [ParseDecapsulationKey] and [ParseDecapsulationKeyWithPassphrase] return it
// for every key that is not ML-KEM-768 or ML-KEM-1024 with its seed, and
// [ParseX25519Key] and [ParseX25519KeyWithPassphrase] for every key that is
// not X25519.
var ErrUnsupportedKey = errors.New("secmemcrypto: unsupported private key type")

// errMalformed is the inner error for every structural failure. It carries no
// detail on purpose: the detail would be bytes of a private-key file.
var errMalformed = errors.New("malformed private key")

// Signer is what every signing key type in this package satisfies:
// [Ed25519Signer], [ECDSASigner], [RSASigner] and, in builds made with Go
// 1.27 or later, [MLDSASigner]. It is the static type [ParsePrivateKey]
// returns; type-switch on it when the algorithm matters.
//
// # As a TLS key
//
// Each of them works as the PrivateKey of a [crypto/tls.Certificate], for a
// server or a client:
//
//	Type           Go                     Public returns       TLS versions
//	Ed25519Signer  every supported one    ed25519.PublicKey    1.2, 1.3
//	ECDSASigner    every supported one    *ecdsa.PublicKey     1.2, 1.3
//	RSASigner      every supported one    *rsa.PublicKey       1.2, 1.3
//	MLDSASigner    1.27 and later         *mldsa.PublicKey     1.3 only
//
// ECDSASigner and RSASigner copy the key to the heap for every handshake, and
// are refused on an ordinary build: see [AllowHeapTransients]. crypto/tls sees
// only this interface, never the private key. One key can sign any number of
// handshakes at the same time. The Ed25519Signer example named "tlsClient"
// builds the Certificate from a chain and a key, and checks that they belong
// together.
//
// # Who releases the key
//
// Call Destroy when you know that nothing uses the key any more. When you
// cannot know, because a [crypto/tls.Config] or a connection pool holds it, let
// it go: once nothing refers to the key, the garbage collector wipes and
// releases its memory, at some later collection, and logs a warning. That does
// not happen for keys still in use when the process ends. Call
// [secmem.WipeAllSecrets] at the end of an orderly shutdown to wipe those. All
// of this holds for [DecapsulationKey] and [X25519Key] too.
//
// # Sealing an idle key
//
// Seal is for a key that is loaded and then seldom used. Until Unseal its
// memory cannot be read, by this package or by a stray read elsewhere in the
// process; everything that needs the private key returns an error wrapping
// [secmem.ErrSealed]. The public key stays available, and Destroy works.
// [secmem.SecureBuffer.Seal] says what sealing does and does not protect
// against. All of this holds for [DecapsulationKey] and [X25519Key] too.
//
// Nothing unseals a key for you: call Unseal, use the key, call Seal. Handle
// the error from Unseal: it fails if the memory changed while sealed, and on
// Windows if the pages cannot be locked again. There is no need to ask whether
// a key is sealed, because both calls do nothing when there is nothing to do.
//
// The calls are not counted: one Seal seals the key for every goroutine that
// holds it. It waits for an operation already running, but the next one then
// fails. Goroutines that share a key need a mutex held from Unseal to Seal.
//
// Sealing and unsealing once takes up to about 0.2 ms on a 2025 desktop, and
// about 2.5 ms for an [MLDSASigner], where an Ed25519 signature takes 0.03 ms.
// Leave a key that is in constant use unsealed.
//
// A key built from a buffer you made, by [NewEd25519Signer] for example, still
// lives in that buffer. If you kept a reference, sealing or unsealing the
// buffer does the same to the key, and the other way round. Use the key's
// methods: an [MLDSASigner] has a second buffer that only they reach.
//
// # Only this package implements Signer
//
// The unexported method sees to that, so that a later minor release can add
// methods to Signer without breaking a program. To test code that takes a
// Signer, embed the interface in a struct and define the methods the test
// needs:
//
//	type fakeSigner struct{ secmemcrypto.Signer }
//
//	func (fakeSigner) Public() crypto.PublicKey { return testKey }
//
// With the interface left nil, a method the fake does not define panics. Set
// it to a real key to pass those calls on. [DecapsulationKey] works the same
// way.
type Signer interface {
	crypto.Signer
	// Seal closes the key while it is idle. On an error the key may still be
	// open. Idempotent.
	Seal() error
	// Unseal reverses Seal. On an error the key stays sealed. Idempotent.
	Unseal() error
	// Capabilities reports which protections the memory that holds the key
	// got; see [Ed25519Signer.Capabilities].
	Capabilities() secmem.Capabilities
	// Destroy wipes and releases the key material. Idempotent.
	Destroy() error

	isSigner()
}

var (
	_ Signer = (*Ed25519Signer)(nil)
	_ Signer = (*ECDSASigner)(nil)
	_ Signer = (*RSASigner)(nil)
)

func (*Ed25519Signer) isSigner() {}
func (*ECDSASigner) isSigner()   {}
func (*RSASigner) isSigner()     {}

// ParsePrivateKey parses an unencrypted private key and returns a signer that
// holds it in a [secmem.SecureBuffer]. The caller owns the result and must
// call Destroy.
//
// Accepted encodings, PEM-armoured or as raw bytes:
//   - OpenSSH ("OPENSSH PRIVATE KEY", ssh-keygen's default since 7.8) holding
//     an ssh-ed25519, ecdsa-sha2-nistp{256,384,521}, or ssh-rsa key;
//   - PKCS#8 ("PRIVATE KEY") holding an RSA, EC (named curve), Ed25519 or, in
//     builds made with Go 1.27 or later, ML-DSA key;
//   - SEC 1 ("EC PRIVATE KEY") with a named curve;
//   - PKCS#1 ("RSA PRIVATE KEY").
//
// Where the file carries the public key as well (every OpenSSH file, SEC 1
// and PKCS#8 v2 optionally), it is checked against the one derived from the
// private half and a mismatch is an error.
//
// An ML-DSA file (RFC 9881) must hold the 32-byte seed, alone, as Go writes it,
// or together with the expanded key, as openssl does by default. The two are
// checked against each other and a mismatch is an error. A file with the
// expanded key alone is [ErrUnsupportedKey]: the seed, which is what an
// [MLDSASigner] keeps, cannot be recovered from it.
//
// Passphrase-protected keys return an error wrapping [ErrEncryptedKey] (see
// [ParsePrivateKeyWithPassphrase]); other kinds, [ErrUnsupportedKey]. Errors
// never carry key bytes. What they repeat from the file is the name of
// something it asked for, and both kinds of name are bounded. A label — a PEM
// block type or an OpenSSH algorithm, cipher or KDF name — is quoted whole
// only when it is at most 32 bytes of printable ASCII; a longer printable
// label is quoted to 32 bytes with its length noted, and one with any other
// byte is described by its length alone. An ASN.1 object identifier — an
// algorithm, curve, KDF or cipher this package does not support — is printed
// in dotted form up to 16 arcs and 64 characters, and described by its size
// beyond that. So a hostile file cannot put kilobytes, or control characters,
// into a log line through the error.
//
// An RSA or EC key is refused with an error wrapping [ErrHeapTransients] on
// a build without GOEXPERIMENT=runtimesecret, unless opts include
// [AllowHeapTransients]: the signer it would return copies the private key
// through the heap on every signature, and nothing erases those copies
// there. The refusal comes before the key is handed to the standard library.
// Ed25519 and ML-DSA keys sign in place and are not refused for this, so a
// program that only holds those needs no option for it on any build. In
// FIPS 140-3 mode it is Ed25519 and ML-DSA keys that are refused, with
// [ErrFIPSMode], unless opts include [AllowOutsideFIPSModule].
//
// What the parser itself puts on the heap: the PEM type, the algorithm
// identifiers, the public key, and the returned error — none secret. The
// decoded key structure lives in a SecureBuffer for the duration of the
// call and is wiped before return; the seed, scalar, or DER the signer
// keeps is copied into it directly, and an OpenSSH-format RSA key's CRT
// exponents, which the file omits, are computed over stack arrays rather
// than with math/big. The module's tests pin that for every container.
//
// What the signer constructors then put on the heap is theirs, and is not
// nothing: [NewECDSASigner] runs [ecdsa.ParseRawPrivateKey], which builds a
// bigmod.Nat and a FIPS-form key holding the scalar, and then a big.Int D
// that is wiped; the first two are dropped unreachable. [NewRSASigner] parses
// the DER once more with crypto/x509 into big.Ints and a FIPS-form key, both
// wiped, leaving the []byte copies its type doc lists. [NewEd25519Signer]
// derives the public key on the stack and through one wiped scalar, and
// [NewMLDSASigner] puts nothing secret there. The whole parse runs inside one
// [secmem.ScrubErr], so on a GOEXPERIMENT=runtimesecret build the dropped
// objects are erased by the runtime; elsewhere they are left to the
// collector.
//
// data is the caller's: it is neither wiped nor retained. Read the file into a
// SecureBuffer — [secmem.NewEmptyBuffer] sized to the file, filled with
// [secmem.SecureBuffer.ReadFrom] — and call this from inside its
// WithBytesErr, then Destroy it — or, for an ordinary []byte, wipe it with
// [secmem.SecureWipe] afterwards.
//
// Suite: set by the key in the file. For CNSA 2.0 that is ML-DSA-87.
func ParsePrivateKey(data []byte, opts ...Option) (Signer, error) {
	if len(data) == 0 {
		return nil, errors.New("secmemcrypto: parse private key: empty input")
	}
	var s Signer
	err := secmem.ScrubErr(func() error {
		var perr error
		s, perr = parsePrivateKey(data, resolveOptions(opts))
		return perr
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: parse private key", err)
	}
	return s, nil
}

//nolint:gochecknoglobals // immutable format constants and OIDs.
var (
	pemBegin       = []byte("-----BEGIN ")
	pemEnd         = []byte("-----END ")
	pemDashes      = []byte("-----")
	opensshMagic   = []byte("openssh-key-v1\x00")
	oidRSA         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidEd25519     = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidX25519      = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidMLDSA44     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidMLKEM512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	oidMLKEM768    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	oidP224        = asn1.ObjectIdentifier{1, 3, 132, 0, 33}
	oidP256        = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384        = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidP521        = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

// parsePrivateKey is ParsePrivateKey's body, run inside a Scrub window.
//
// Container detection, in order: the OpenSSH magic; a DER SEQUENCE whose
// length field spans exactly the input (so a text file that happens to
// start with '0', which is 0x30, is not mistaken for DER); and otherwise a
// PEM block anywhere in the input, as encoding/pem finds it — tools do write
// text before the block.
func parsePrivateKey(data []byte, o options) (Signer, error) {
	switch {
	case bytes.HasPrefix(data, opensshMagic):
		blob, err := copyToBuffer(data, o.buf)
		if err != nil {
			return nil, err
		}
		return parseOpenSSH(blob, o)
	case looksLikeDER(data):
		blob, err := copyToBuffer(data, o.buf)
		if err != nil {
			return nil, err
		}
		return parseDER(blob, o)
	case bytes.Contains(data, pemBegin):
		typ, body, err := pemBlock(data)
		if err != nil {
			return nil, err
		}
		blob, err := decodePEMBody(body, o.buf)
		if err != nil {
			return nil, err
		}
		switch string(typ) { // comparison only: no string is allocated
		case "OPENSSH PRIVATE KEY":
			return parseOpenSSH(blob, o)
		case pkcs8PEMType:
			return parsePKCS8(blob, o)
		case "EC PRIVATE KEY":
			return parseSEC1(blob, o)
		case "RSA PRIVATE KEY":
			return rsaFromDER(blob, o)
		case encryptedPKCS8PEMType:
			err := blob.WithBytesErr(encryptedPKCS8Error)
			_ = blob.Destroy()
			return nil, err
		default:
			_ = blob.Destroy()
			return nil, fmt.Errorf("%w: PEM block type %s", ErrUnsupportedKey, labelForError(typ))
		}
	default:
		return nil, fmt.Errorf("%w: not PEM, OpenSSH, or DER", errMalformed)
	}
}

// looksLikeDER reports whether data is exactly one DER SEQUENCE: tag 0x30
// followed by a length field that accounts for the rest of the input. This
// is the shape of every bare-DER private key. A public key or certificate in
// DER has it too; derKind tells those apart.
func looksLikeDER(data []byte) bool {
	if len(data) < 2 || data[0] != 0x30 {
		return false
	}
	var seq cryptobyte.String
	in := cryptobyte.String(data)
	return in.ReadASN1Element(&seq, cbasn1.SEQUENCE) && in.Empty()
}

// maxQuotedLabel is the longest label an error will quote. Every label a
// well-formed file names — "OPENSSH PRIVATE KEY", "ecdsa-sha2-nistp521",
// "chacha20-poly1305@openssh.com" — fits; nothing legitimate is longer.
const maxQuotedLabel = 32

// labelForError renders a label the file names — a PEM block type, an
// OpenSSH key type, cipher or KDF name — for an error message. Every such
// field is attacker-controlled and, in the SSH wire encoding, up to 4 GiB
// long, and the error is what a caller logs, so what is repeated is
// bounded: a label of at most maxQuotedLabel bytes, all printable ASCII
// (0x20..0x7e), is quoted as %q would quote it; a longer one that is all
// printable is quoted to that length with the total noted; and a label with
// any other byte in it is described by its length alone, so no control
// character reaches a terminal or a log parser. Every site that names a
// label in an error goes through here — it is the promise in
// ParsePrivateKey's doc that errors carry nothing else from the input.
func labelForError(label []byte) string {
	for _, b := range label {
		if b < 0x20 || b > 0x7e {
			return fmt.Sprintf("<%d-byte non-printable label>", len(label))
		}
	}
	if len(label) <= maxQuotedLabel {
		return strconv.Quote(string(label))
	}
	return fmt.Sprintf("%s... (%d bytes)", strconv.Quote(string(label[:maxQuotedLabel])), len(label))
}

// maxOIDArcs and maxOIDText bound what oidForError will print. Every
// identifier this package could be asked about is far inside both (the
// longest in use here has nine arcs and twenty-three characters).
const (
	maxOIDArcs = 16
	maxOIDText = 64
)

// oidForError renders an object identifier read from a key file for an
// error message. It is labelForError's counterpart for the other piece of
// file-chosen text an error names: an identifier is digits and dots, so
// there is no escaping to do, but it has no length limit of its own — a file
// can carry one with a hundred thousand arcs — so one past the bounds above
// is described by its size instead of printed. Every site that names an
// identifier from the input goes through here.
func oidForError(oid asn1.ObjectIdentifier) string {
	if len(oid) <= maxOIDArcs {
		if s := oid.String(); len(s) <= maxOIDText {
			return s
		}
	}
	return fmt.Sprintf("<object identifier of %d arcs>", len(oid))
}

// pemBlock finds the first PEM block in data and returns its type and its
// base64 body, aliasing data (line breaks included). It is a locator, not
// encoding/pem: it never decodes, because the decode has to land in locked
// memory (decodePEMBody). Encryption headers are detected here.
func pemBlock(data []byte) (typ, body []byte, err error) {
	i := bytes.Index(data, pemBegin)
	if i < 0 {
		return nil, nil, fmt.Errorf("%w: no PEM block", errMalformed)
	}
	rest := data[i+len(pemBegin):]
	j := bytes.Index(rest, pemDashes)
	if j < 0 {
		return nil, nil, fmt.Errorf("%w: unterminated PEM header", errMalformed)
	}
	typ = rest[:j] // the block label, aliasing data; compared, never copied
	rest = rest[j+len(pemDashes):]
	rest, ok := nextLine(rest)
	if !ok {
		return nil, nil, fmt.Errorf("%w: truncated PEM block", errMalformed)
	}

	// RFC 1421 headers: "Name: value" lines, terminated by a blank line. A
	// base64 line never contains ':', so the first line without one is the
	// body. Only two headers are meaningful — both mean encryption.
	encrypted := false
	headers := 0
	for {
		line, after, ok := splitLine(rest)
		if !ok {
			return nil, nil, fmt.Errorf("%w: truncated PEM block", errMalformed)
		}
		if k := bytes.IndexByte(line, ':'); k >= 0 {
			name := bytes.TrimSpace(line[:k])
			if bytes.EqualFold(name, []byte("Proc-Type")) || bytes.EqualFold(name, []byte("DEK-Info")) {
				encrypted = true
			}
			headers++
			rest = after
			continue
		}
		if headers > 0 && len(bytes.TrimSpace(line)) == 0 {
			rest = after // the blank line closing the header block
		}
		break
	}
	if encrypted {
		// Proc-Type / DEK-Info is the legacy form, and it is refused as a
		// policy rather than as a gap; see ErrRetiredAlgorithm.
		return nil, nil, fmt.Errorf("%w: %w", ErrEncryptedKey, errLegacyPEM)
	}
	if headers > 0 {
		return nil, nil, fmt.Errorf("%w: PEM headers", ErrUnsupportedKey)
	}

	e := bytes.Index(rest, pemEnd)
	if e < 0 {
		return nil, nil, fmt.Errorf("%w: no PEM footer", errMalformed)
	}
	body = rest[:e]
	footer := rest[e+len(pemEnd):]
	if !bytes.HasPrefix(footer, typ) || !bytes.HasPrefix(footer[len(typ):], pemDashes) {
		return nil, nil, fmt.Errorf("%w: PEM footer does not match header", errMalformed)
	}
	return typ, body, nil
}

// splitLine returns the first line of b (without its terminator) and what
// follows. ok is false when b has no line terminator at all.
func splitLine(b []byte) (line, after []byte, ok bool) {
	k := bytes.IndexByte(b, '\n')
	if k < 0 {
		return nil, nil, false
	}
	return bytes.TrimRight(b[:k], "\r"), b[k+1:], true
}

// nextLine skips the remainder of the current line.
func nextLine(b []byte) ([]byte, bool) {
	_, after, ok := splitLine(b)
	return after, ok
}

// decodePEMBody base64-decodes a PEM body straight into a new SecureBuffer,
// sized to the encoding's upper bound and truncated to the decoded length.
// The standard decoder skips line breaks, so the body is passed as it sits
// in the file. On any failure the buffer is destroyed (which wipes whatever
// partial output the decoder produced).
func decodePEMBody(body []byte, b bufferOptions) (*secmem.SecureBuffer, error) {
	body = bytes.TrimSpace(body)
	n := base64.StdEncoding.DecodedLen(len(body))
	if n == 0 {
		return nil, fmt.Errorf("%w: empty PEM body", errMalformed)
	}
	blob, err := b.newEmptyBuffer(n)
	if err != nil {
		return nil, fmt.Errorf("allocate key buffer: %w", err)
	}
	var m int
	err = blob.WithBytesErr(func(dst []byte) error {
		var derr error
		m, derr = base64.StdEncoding.Decode(dst, body)
		return derr
	})
	if err == nil && m == 0 {
		err = fmt.Errorf("%w: empty PEM body", errMalformed)
	}
	if err == nil {
		err = blob.Truncate(m)
	}
	if err != nil {
		_ = blob.Destroy()
		if errors.Is(err, errMalformed) {
			return nil, err
		}
		// A base64 CorruptInputError names an offset, not content; it is
		// safe to surface but callers match on errMalformed, so wrap that.
		return nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	return blob, nil
}

// copyToBuffer copies raw key bytes into a new SecureBuffer. The source is
// the caller's and is left alone (see ParsePrivateKey).
func copyToBuffer(data []byte, b bufferOptions) (*secmem.SecureBuffer, error) {
	blob, err := b.newEmptyBuffer(len(data))
	if err != nil {
		return nil, fmt.Errorf("allocate key buffer: %w", err)
	}
	if _, err := blob.CopyIn(data, 0); err != nil {
		_ = blob.Destroy()
		return nil, err
	}
	return blob, nil
}

// parseDER dispatches on the kind of bare DER in blob.
func parseDER(blob *secmem.SecureBuffer, o options) (Signer, error) {
	kind, err := derKind(blob)
	if err != nil {
		_ = blob.Destroy()
		return nil, err
	}
	switch kind {
	case cbasn1.OCTET_STRING:
		return parseSEC1(blob, o)
	case cbasn1.INTEGER:
		return rsaFromDER(blob, o)
	default:
		return parsePKCS8(blob, o)
	}
}

// derKind tells the three bare-DER shapes apart by the element that follows
// the version integer — SEQUENCE (AlgorithmIdentifier) for PKCS#8, OCTET
// STRING (the scalar) for SEC 1, INTEGER (the modulus) for PKCS#1 — and
// returns its tag, or an error for anything else. The version alone cannot:
// PKCS#8 v2 and SEC 1 both use 1.
func derKind(blob *secmem.SecureBuffer) (cbasn1.Tag, error) {
	var next cbasn1.Tag
	err := blob.WithBytesErr(func(der []byte) error {
		in := cryptobyte.String(der)
		var seq cryptobyte.String
		if !in.ReadASN1(&seq, cbasn1.SEQUENCE) {
			return errMalformed
		}
		if seq.PeekASN1Tag(cbasn1.SEQUENCE) {
			// A SEQUENCE where every unencrypted structure has its
			// version. If the whole thing has EncryptedPrivateKeyInfo's
			// shape it is named as the PEM form of the same file is;
			// otherwise it is not a private key at all — a public key
			// and a certificate both start this way — and saying
			// "passphrase-protected" would send the caller looking for a
			// passphrase.
			if !isEncryptedPrivateKeyInfo(der) {
				return fmt.Errorf("%w: DER structure is not a private key", ErrUnsupportedKey)
			}
			return encryptedPKCS8Error(der)
		}
		var version int64
		if !seq.ReadASN1Integer(&version) {
			return errMalformed
		}
		var elem cryptobyte.String
		if !seq.ReadAnyASN1Element(&elem, &next) {
			return errMalformed
		}
		switch next {
		case cbasn1.SEQUENCE, cbasn1.OCTET_STRING, cbasn1.INTEGER:
			return nil
		}
		return fmt.Errorf("%w: unrecognised DER structure", errMalformed)
	})
	return next, err
}

// isEncryptedPrivateKeyInfo reports whether der has the shape of RFC 5958's
// EncryptedPrivateKeyInfo: an AlgorithmIdentifier (a SEQUENCE that opens
// with an OBJECT IDENTIFIER), then an OCTET STRING, and nothing after it.
// Which algorithm it names is encryptedPKCS8Error's question.
func isEncryptedPrivateKeyInfo(der []byte) bool {
	in := cryptobyte.String(der)
	var seq, alg, oid, data cryptobyte.String
	return in.ReadASN1(&seq, cbasn1.SEQUENCE) && seq.ReadASN1(&alg, cbasn1.SEQUENCE) &&
		alg.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) && seq.ReadASN1(&data, cbasn1.OCTET_STRING) && seq.Empty()
}

// rsaFromDER hands a PKCS#1 or PKCS#8 RSA DER buffer to NewRSASigner, which
// takes ownership; the DER is the durable form an RSASigner keeps. Every
// container's RSA route ends here, so the constructor's size rule
// (rsabounds.go) is the same for all of them.
func rsaFromDER(blob *secmem.SecureBuffer, o options) (Signer, error) {
	s, err := newRSASigner(blob, o)
	if err != nil {
		_ = blob.Destroy()
		return nil, err
	}
	return s, nil
}

// rsaFromPKCS8 is rsaFromDER for a PrivateKeyInfo that readPKCS8 has accepted.
// It also checks the v2 public key, if the file has one, against the signer's.
func rsaFromPKCS8(blob *secmem.SecureBuffer, o options) (Signer, error) {
	s, err := newRSASigner(blob, o)
	if err != nil {
		_ = blob.Destroy()
		return nil, err
	}
	err = blob.WithBytesErr(func(der []byte) error {
		f, err := readPKCS8(der)
		if err != nil {
			return err
		}
		if f.pub != nil && !bytes.Equal(f.pub, x509.MarshalPKCS1PublicKey(s.pub)) {
			return fmt.Errorf("%w: public key does not match private key", errMalformed)
		}
		return nil
	})
	if err != nil {
		_ = s.Destroy()
		return nil, err
	}
	return s, nil
}

// pkcs8Info is what readPKCS8 takes from a PrivateKeyInfo. Every slice aliases
// the structure and lives only as long as its borrow.
type pkcs8Info struct {
	oid    asn1.ObjectIdentifier
	params cryptobyte.String // what follows the OID in the AlgorithmIdentifier
	priv   cryptobyte.String // the contents of the privateKey field
	pub    []byte            // the v2 public key, or nil
}

// readPKCS8 reads the outer structure of a PKCS#8 PrivateKeyInfo (RFC 5208, v2
// per RFC 5958) in place. The key inside is for the caller to read.
func readPKCS8(der []byte) (pkcs8Info, error) {
	var f pkcs8Info
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !in.Empty() {
		return f, errMalformed
	}
	var version int64
	if !seq.ReadASN1Integer(&version) || version < 0 || version > 1 {
		return f, errMalformed
	}
	if !seq.ReadASN1(&f.params, cbasn1.SEQUENCE) || !f.params.ReadASN1ObjectIdentifier(&f.oid) {
		return f, errMalformed
	}
	if !seq.ReadASN1(&f.priv, cbasn1.OCTET_STRING) {
		return f, errMalformed
	}
	// attributes [0] IMPLICIT Attributes OPTIONAL — skipped.
	if !seq.SkipOptionalASN1(cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return f, errMalformed
	}
	// publicKey [1] IMPLICIT BIT STRING OPTIONAL (v2 only).
	var pubBits cryptobyte.String
	var havePub bool
	if !seq.ReadOptionalASN1(&pubBits, &havePub, cbasn1.Tag(1).ContextSpecific()) {
		return f, errMalformed
	}
	if havePub {
		if version != 1 {
			return f, errMalformed
		}
		var padBits uint8
		if !pubBits.ReadUint8(&padBits) || padBits != 0 {
			return f, errMalformed
		}
		f.pub = pubBits
	}
	if !seq.Empty() {
		// attributes and publicKey are OPTIONAL: a damaged tag reads
		// as "absent" and would otherwise leave the element unread.
		return f, errMalformed
	}
	return f, nil
}

// parsePKCS8 builds the signer in a PKCS#8 PrivateKeyInfo. RSA keys keep the
// whole buffer (NewRSASigner wants the DER); EC, Ed25519 and ML-DSA keys have
// their scalar or seed copied into a fresh buffer and the structure is then
// destroyed.
func parsePKCS8(blob *secmem.SecureBuffer, o options) (Signer, error) {
	var (
		s     Signer
		isRSA bool
	)
	err := blob.WithBytesErr(func(der []byte) error {
		f, err := readPKCS8(der)
		if err != nil {
			return err
		}
		switch {
		case f.oid.Equal(oidRSA):
			isRSA = true
			return nil
		case f.oid.Equal(oidECPublicKey):
			var curveOID asn1.ObjectIdentifier
			if !f.params.ReadASN1ObjectIdentifier(&curveOID) {
				return fmt.Errorf("%w: EC key without a named curve", ErrUnsupportedKey)
			}
			if !f.params.Empty() {
				return errMalformed
			}
			curve := curveFromOID(curveOID)
			if curve == nil {
				return unsupportedCurve(curveOID)
			}
			s, err = ecdsaFromSEC1(f.priv, curve, f.pub, o)
			return err
		case f.oid.Equal(oidEd25519):
			// CurvePrivateKey ::= OCTET STRING — the seed, wrapped once more.
			// RFC 8410: parameters MUST be absent.
			var seed cryptobyte.String
			if !f.params.Empty() || !f.priv.ReadASN1(&seed, cbasn1.OCTET_STRING) || !f.priv.Empty() {
				return errMalformed
			}
			s, err = ed25519FromSeed(seed, f.pub, o)
			return err
		case f.oid.Equal(oidMLDSA44), f.oid.Equal(oidMLDSA65), f.oid.Equal(oidMLDSA87):
			if !f.params.Empty() { // RFC 9881: parameters MUST be absent
				return errMalformed
			}
			s, err = mldsaFromPKCS8(f, o)
			return err
		case f.oid.Equal(oidX25519):
			return fmt.Errorf("%w: X25519 is an agreement key, not a signer (use ParseX25519Key)", ErrUnsupportedKey)
		case f.oid.Equal(oidMLKEM512), f.oid.Equal(oidMLKEM768), f.oid.Equal(oidMLKEM1024):
			return fmt.Errorf("%w: ML-KEM is a decapsulation key, not a signer (use ParseDecapsulationKey)", ErrUnsupportedKey)
		default:
			return fmt.Errorf("%w: PKCS#8 algorithm %s", ErrUnsupportedKey, oidForError(f.oid))
		}
	})
	if err != nil {
		_ = blob.Destroy()
		return nil, err
	}
	if isRSA {
		return rsaFromPKCS8(blob, o)
	}
	_ = blob.Destroy()
	return s, nil
}

// parseSEC1 reads a bare SEC 1 ECPrivateKey; the curve must be named in its
// parameters field.
func parseSEC1(blob *secmem.SecureBuffer, o options) (Signer, error) {
	var s Signer
	err := blob.WithBytesErr(func(der []byte) error {
		var err error
		s, err = ecdsaFromSEC1(der, nil, nil, o)
		return err
	})
	_ = blob.Destroy()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ecdsaFromSEC1 parses an ECPrivateKey (RFC 5915) from der. curve is the
// curve named by an enclosing PKCS#8 AlgorithmIdentifier, or nil when the
// structure stands alone and must name its own; when both name one they must
// agree. outerPub is the PKCS#8 v2 public key, if any; it and the SEC 1
// publicKey field are both checked against the derived public key.
func ecdsaFromSEC1(der []byte, curve elliptic.Curve, outerPub []byte, o options) (Signer, error) {
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	var version int64
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !in.Empty() || !seq.ReadASN1Integer(&version) || version != 1 {
		return nil, errMalformed
	}
	var d cryptobyte.String
	if !seq.ReadASN1(&d, cbasn1.OCTET_STRING) {
		return nil, errMalformed
	}
	var params cryptobyte.String
	var haveParams bool
	if !seq.ReadOptionalASN1(&params, &haveParams, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return nil, errMalformed
	}
	if haveParams {
		var curveOID asn1.ObjectIdentifier
		if !params.ReadASN1ObjectIdentifier(&curveOID) {
			return nil, fmt.Errorf("%w: EC parameters are not a named curve", ErrUnsupportedKey)
		}
		if !params.Empty() {
			return nil, errMalformed
		}
		named := curveFromOID(curveOID)
		if named == nil {
			return nil, unsupportedCurve(curveOID)
		}
		if curve != nil && curve != named {
			return nil, fmt.Errorf("%w: curve in PKCS#8 header disagrees with SEC 1 parameters", errMalformed)
		}
		curve = named
	}
	if curve == nil {
		return nil, fmt.Errorf("%w: EC key names no curve", ErrUnsupportedKey)
	}
	var pubWrap cryptobyte.String
	var havePub bool
	if !seq.ReadOptionalASN1(&pubWrap, &havePub, cbasn1.Tag(1).ContextSpecific().Constructed()) {
		return nil, errMalformed
	}
	var innerPub []byte
	if havePub && (!pubWrap.ReadASN1BitStringAsBytes(&innerPub) || !pubWrap.Empty()) {
		return nil, errMalformed
	}
	// Both trailing fields are OPTIONAL, so a damaged tag reads as "absent"
	// and leaves the element behind; without this check such a file would
	// open with its public-key cross-check silently skipped.
	if !seq.Empty() {
		return nil, errMalformed
	}
	s, err := ecdsaFromScalar(d, curve, innerPub, o)
	if err != nil {
		return nil, err
	}
	if outerPub != nil && !ecdsaPubMatches(s, outerPub) {
		_ = s.Destroy()
		return nil, fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	return s, nil
}

// ecdsaFromScalar copies a big-endian scalar into a fresh buffer, left-padded
// to the curve's fixed width (files may carry it with leading zeros or, in
// OpenSSH mpint form, a sign byte), builds the signer — NewECDSASigner
// validates the range and derives the public key — and, when pub is given,
// checks it against the derived one.
func ecdsaFromScalar(d []byte, curve elliptic.Curve, pub []byte, o options) (*ECDSASigner, error) {
	for len(d) > 0 && d[0] == 0 {
		d = d[1:]
	}
	size := scalarSize(curve)
	if len(d) == 0 || len(d) > size {
		return nil, fmt.Errorf("%w: scalar out of range", errMalformed)
	}
	out, err := o.buf.newEmptyBuffer(size)
	if err != nil {
		return nil, fmt.Errorf("allocate scalar buffer: %w", err)
	}
	if _, err := out.CopyIn(d, size-len(d)); err != nil {
		_ = out.Destroy()
		return nil, err
	}
	s, err := newECDSASigner(curve, out, o)
	if err != nil {
		_ = out.Destroy()
		return nil, err
	}
	if pub != nil && !ecdsaPubMatches(s, pub) {
		_ = s.Destroy()
		return nil, fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	return s, nil
}

// ecdsaPubMatches compares an encoded public point from the file with the
// signer's derived one. Uncompressed points compare byte for byte; a
// compressed point (rare in files, legal in SEC 1) is checked by x
// coordinate and y parity, without decoding it.
func ecdsaPubMatches(s *ECDSASigner, pub []byte) bool {
	derived := s.pubBytes // 0x04 || X || Y
	if len(pub) == 0 {
		return false
	}
	switch pub[0] {
	case 0x04:
		return bytes.Equal(pub, derived)
	case 0x02, 0x03:
		size := scalarSize(s.curve)
		if len(pub) != 1+size || len(derived) != 1+2*size {
			return false
		}
		yParity := derived[len(derived)-1] & 1
		return bytes.Equal(pub[1:], derived[1:1+size]) && pub[0]-0x02 == yParity
	default:
		return false
	}
}

// ed25519FromSeed copies a 32-byte seed into a fresh buffer and builds the
// signer, checking the file's public key (if any) against the derived one.
func ed25519FromSeed(seed, pub []byte, o options) (*Ed25519Signer, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("%w: got %d, want 32", ErrBadSeedLength, len(seed))
	}
	out, err := o.buf.newEmptyBuffer(len(seed))
	if err != nil {
		return nil, fmt.Errorf("allocate seed buffer: %w", err)
	}
	if _, err := out.CopyIn(seed, 0); err != nil {
		_ = out.Destroy()
		return nil, err
	}
	s, err := newEd25519Signer(out, o)
	if err != nil {
		_ = out.Destroy()
		return nil, err
	}
	if pub != nil && !bytes.Equal(pub, s.pubKey) {
		_ = s.Destroy()
		return nil, fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	return s, nil
}

// curveFromOID maps the three named-curve OIDs this package signs with; nil
// for anything else.
func curveFromOID(oid asn1.ObjectIdentifier) elliptic.Curve {
	switch {
	case oid.Equal(oidP256):
		return elliptic.P256()
	case oid.Equal(oidP384):
		return elliptic.P384()
	case oid.Equal(oidP521):
		return elliptic.P521()
	}
	return nil
}

// unsupportedCurve is the refusal for a named curve curveFromOID does not
// map. P-224 is refused by decision, so it says so.
func unsupportedCurve(oid asn1.ObjectIdentifier) error {
	if oid.Equal(oidP224) {
		return fmt.Errorf("%w: EC curve P-224 (%w); generate a new key", ErrUnsupportedKey, ErrRetiredAlgorithm)
	}
	return fmt.Errorf("%w: EC curve %s", ErrUnsupportedKey, oidForError(oid))
}
