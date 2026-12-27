// parse_pkcs8files.go is what the parsers of keys that do not sign share:
// ParseDecapsulationKey and ParseX25519Key. Such a key comes only in a PKCS#8
// file, plain or under PBES2, so every other container is refused by name.

package secmemcrypto

import (
	"bytes"
	"errors"
	"fmt"

	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"
)

// pkcs8Files opens the PKCS#8 files of one kind of key, T.
type pkcs8Files[T any] struct {
	op string // starts every error
	// notThis is the error for another kind of key, and notThisPBES2 the one
	// for a file that decrypts to one, or to this kind in a form the package
	// does not take. The second is fixed text: see errPBES2Unsupported.
	notThis, notThisPBES2 error
	// build makes the key. What f aliases is wiped when it returns.
	build func(f pkcs8Info, o options) (T, error)
}

// parse opens an unencrypted file.
func (p *pkcs8Files[T]) parse(data []byte, o options) (T, error) {
	return p.open(data, o, func() (T, error) {
		var none T
		blob, err := p.container(data, o)
		if err != nil {
			return none, err
		}
		return p.fromBuffer(blob, o)
	})
}

// parseWithPassphrase opens an encrypted one.
func (p *pkcs8Files[T]) parseWithPassphrase(data, passphrase []byte, o options) (T, error) {
	return p.open(data, o, func() (T, error) {
		var none T
		if len(passphrase) == 0 {
			return none, errors.New("empty passphrase")
		}
		blob, err := p.encryptedContainer(data, o)
		if err != nil {
			return none, err
		}
		plain, err := decryptPKCS8(blob, passphrase, o)
		if err != nil {
			return none, err
		}
		k, err := p.fromBuffer(plain, o)
		if errors.Is(err, ErrUnsupportedKey) {
			return none, p.notThisPBES2
		}
		if err != nil {
			return none, errPBES2Decrypt
		}
		return k, nil
	})
}

// open runs fn in a Scrub window, past the checks both entry points begin with.
func (p *pkcs8Files[T]) open(data []byte, o options, fn func() (T, error)) (T, error) {
	var k, none T
	if err := o.checkFIPS(p.op); err != nil {
		return none, err
	}
	if len(data) == 0 {
		return none, errors.New(p.op + ": empty input")
	}
	err := secmem.ScrubErr(func() error {
		var err error
		k, err = fn()
		return err
	})
	if err != nil {
		return none, fmt.Errorf("%s: %w", p.op, err)
	}
	return k, nil
}

// container puts the PrivateKeyInfo in data into a buffer. Containers are
// recognised as parsePrivateKey does, and the ones that cannot hold a T are
// refused before anything in them is decoded.
func (p *pkcs8Files[T]) container(data []byte, o options) (*secmem.SecureBuffer, error) {
	switch {
	case bytes.HasPrefix(data, opensshMagic):
		return nil, p.notThis
	case looksLikeDER(data):
		blob, err := copyToBuffer(data, o.buf)
		if err != nil {
			return nil, err
		}
		kind, err := derKind(blob)
		if err == nil && kind != cbasn1.SEQUENCE {
			err = p.notThis // SEC 1 or PKCS#1
		}
		if err != nil {
			_ = blob.Destroy()
			return nil, err
		}
		return blob, nil
	case bytes.Contains(data, pemBegin):
		typ, body, err := pemBlock(data)
		if err != nil {
			return nil, err
		}
		if err := p.checkPEMType(typ); err != nil {
			return nil, err
		}
		blob, err := decodePEMBody(body, o.buf)
		if err != nil {
			return nil, err
		}
		if string(typ) == encryptedPKCS8PEMType {
			err := blob.WithBytesErr(encryptedPKCS8Error)
			_ = blob.Destroy()
			return nil, err
		}
		return blob, nil
	default:
		return nil, fmt.Errorf("%w: not PEM or DER", errMalformed)
	}
}

// encryptedContainer is container for an EncryptedPrivateKeyInfo.
func (p *pkcs8Files[T]) encryptedContainer(data []byte, o options) (*secmem.SecureBuffer, error) {
	switch {
	case bytes.HasPrefix(data, opensshMagic):
		return nil, p.notThis
	case looksLikeDER(data):
		if err := derIsEncrypted(data); err != nil {
			return nil, err
		}
		return copyToBuffer(data, o.buf)
	case bytes.Contains(data, pemBegin):
		typ, body, err := pemBlock(data)
		if errors.Is(err, ErrEncryptedKey) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedKey, errLegacyPEM)
		}
		if err != nil {
			return nil, err
		}
		if err := p.checkPEMType(typ); err != nil {
			return nil, err
		}
		if string(typ) == pkcs8PEMType {
			return nil, ErrNotEncrypted
		}
		return decodePEMBody(body, o.buf)
	default:
		return nil, fmt.Errorf("%w: not PEM or DER", errMalformed)
	}
}

// checkPEMType returns nil for the two PEM types of PKCS#8.
func (p *pkcs8Files[T]) checkPEMType(typ []byte) error {
	switch string(typ) { // comparison only: no string is allocated
	case pkcs8PEMType, encryptedPKCS8PEMType:
		return nil
	case opensshPEMType, "EC PRIVATE KEY", "RSA PRIVATE KEY":
		return p.notThis
	default:
		return fmt.Errorf("%w: PEM block type %s", ErrUnsupportedKey, labelForError(typ))
	}
}

// fromBuffer reads a PrivateKeyInfo in place and builds its key. blob is
// destroyed on every path.
func (p *pkcs8Files[T]) fromBuffer(blob *secmem.SecureBuffer, o options) (T, error) {
	var k, none T
	err := blob.WithBytesErr(func(der []byte) error {
		f, err := readPKCS8(der)
		if err != nil {
			return err
		}
		k, err = p.build(f, o)
		return err
	})
	_ = blob.Destroy()
	if err != nil {
		return none, err
	}
	return k, nil
}
