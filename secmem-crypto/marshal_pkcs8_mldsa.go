//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"

	"github.com/deadpoets/secmem"
)

// mldsaPKCS8 is how RFC 9881 stores a key of these parameters as its seed.
func mldsaPKCS8(params mldsa.Parameters) pkcs8Seed {
	switch params {
	case mldsa.MLDSA44():
		return pkcs8Seed{oidMLDSA44, seedOnlyTag}
	case mldsa.MLDSA65():
		return pkcs8Seed{oidMLDSA65, seedOnlyTag}
	default: // NewMLDSASigner accepts no fourth
		return pkcs8Seed{oidMLDSA87, seedOnlyTag}
	}
}

// MarshalPKCS8PrivateKey renders s as an unencrypted PKCS#8 private-key PEM file
// (RFC 9881) holding the seed alone, as [crypto/x509.MarshalPKCS8PrivateKey]
// does. [ParsePrivateKey], crypto/x509 and openssl 3.5 and later read it. The
// rest is as for [Ed25519Signer.MarshalPKCS8PrivateKey].
func (s *MLDSASigner) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(s.seedBuf, s.buf, mldsaPKCS8(s.params))
}

// MarshalPKCS8PrivateKeyWithPassphrase is [MLDSASigner.MarshalPKCS8PrivateKey]
// encrypted under passphrase, as
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase] does it.
func (s *MLDSASigner) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(s.seedBuf, s.buf, mldsaPKCS8(s.params), passphrase)
}
