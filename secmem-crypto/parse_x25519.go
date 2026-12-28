package secmemcrypto

import (
	"bytes"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// ParseX25519Key parses an unencrypted X25519 private key and returns it held in
// a [secmem.SecureBuffer]. The caller owns the result and must call Destroy. It
// is [ParsePrivateKey] for keys that agree on a secret instead of signing, and
// the same holds here of what it puts on the heap (nothing secret), of its
// errors and of data, which is neither wiped nor retained.
//
// The file is PKCS#8 (RFC 8410), as PEM ("PRIVATE KEY") or bare DER, which is
// what openssl and [crypto/x509.MarshalPKCS8PrivateKey] write. A public key in
// the file is checked against the scalar's, and a mismatch is an error. Every
// other kind of key is [ErrUnsupportedKey].
//
// A passphrase-protected file is an error wrapping [ErrEncryptedKey]; see
// [ParseX25519KeyWithPassphrase]. In FIPS 140-3 mode every file is refused with
// [ErrFIPSMode] unless opts include [AllowOutsideFIPSModule].
//
// Suite: not CNSA, as for [X25519Key].
func ParseX25519Key(data []byte, opts ...Option) (*X25519Key, error) {
	return x25519Files.parse(data, resolveOptions(opts))
}

// ParseX25519KeyWithPassphrase is [ParseX25519Key] for a passphrase-protected
// PKCS#8 file ("ENCRYPTED PRIVATE KEY"). The protection schemes, their caps, the
// memory a scrypt file needs and the single error for everything that fails
// after the derivation are [ParsePrivateKeyWithPassphrase]'s, except that the
// refusal of a file that decrypts to another kind of key says so. A file that is
// not protected is [ErrNotEncrypted].
//
// Any 32 bytes are a valid scalar. So, as with an Ed25519 file, damage confined
// to the scalar of a file without a public key leaves one that opens as another
// key.
//
// Suite: not CNSA, as for [X25519Key].
func ParseX25519KeyWithPassphrase(data, passphrase []byte, opts ...Option) (*X25519Key, error) {
	return x25519Files.parseWithPassphrase(data, passphrase, resolveOptions(opts))
}

var (
	errNotX25519 = fmt.Errorf("%w: not an X25519 key (ParsePrivateKey opens signing keys, ParseDecapsulationKey ML-KEM keys)", ErrUnsupportedKey)

	errPBES2NotX25519 = fmt.Errorf("%w: the encrypted PKCS#8 file does not hold an X25519 key", ErrUnsupportedKey)
)

var x25519Files = pkcs8Files[*X25519Key]{
	op:           "secmemcrypto: parse x25519 key",
	notThis:      errNotX25519,
	notThisPBES2: errPBES2NotX25519,
	build:        x25519FromPKCS8,
}

// x25519FromPKCS8 builds the key f holds.
func x25519FromPKCS8(f pkcs8Info, o options) (*X25519Key, error) {
	if !f.oid.Equal(oidX25519) {
		return nil, errNotX25519
	}
	// RFC 8410: parameters MUST be absent, and CurvePrivateKey is an OCTET
	// STRING inside the privateKey field's own.
	var scalar cryptobyte.String
	if !f.params.Empty() || !f.priv.ReadASN1(&scalar, cbasn1.OCTET_STRING) || !f.priv.Empty() {
		return nil, errMalformed
	}
	if err := checkX25519Scalar(scalar); err != nil {
		return nil, err
	}
	buf, err := copyToBuffer(scalar, o.buf)
	if err != nil {
		return nil, err
	}
	k, err := newX25519Key(buf, o)
	if err != nil {
		_ = buf.Destroy()
		return nil, err
	}
	if f.pub != nil && !bytes.Equal(f.pub, k.pub[:]) {
		_ = k.Destroy()
		return nil, fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	return k, nil
}
