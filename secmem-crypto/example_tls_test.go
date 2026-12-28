package secmemcrypto_test

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

// clientCertificate does what tls.X509KeyPair does, for a private key that is
// already in locked memory. chainPEM is the certificate file, leaf first. It is
// not secret.
func clientCertificate(chainPEM []byte, key *secmemcrypto.Ed25519Signer) (tls.Certificate, error) {
	var cert tls.Certificate
	for {
		var block *pem.Block
		block, chainPEM = pem.Decode(chainPEM)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, block.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, errors.New("no certificate in the file")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	// Without this check a wrong key file shows only as a failed handshake.
	if !key.Equal(leaf.PublicKey) {
		return tls.Certificate{}, errors.New("the private key does not belong to the certificate")
	}
	cert.Leaf = leaf
	cert.PrivateKey = key
	return cert, nil
}

// A client certificate for a database or a service that asks for one. Read the
// key file with ParsePrivateKey, as in its example, and not with
// tls.X509KeyPair, which puts the key on the heap for as long as the
// configuration lives. It returns a Signer, so assert the type first:
// signer.(*secmemcrypto.Ed25519Signer).
//
// The configuration can be used for any number of connections at the same time.
// Destroy the key when none of them is needed any more. If you cannot tell when
// that is, see "Who releases the key" in the Signer documentation.
func ExampleEd25519Signer_tlsClient() {
	key, err := secmemcrypto.GenerateEd25519Signer() // or ParsePrivateKey
	if err != nil {
		fmt.Println(err)
		return
	}
	defer key.Destroy()

	cert, err := clientCertificate(chainFor(key), key)
	if err != nil {
		fmt.Println(err)
		return
	}
	config := &tls.Config{
		ServerName:   "db.example.com",
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	fmt.Println(config.Certificates[0].Leaf.Subject.CommonName)

	// A key that belongs to another certificate is refused.
	other, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		fmt.Println(err)
		return
	}
	defer other.Destroy()
	_, err = clientCertificate(chainFor(key), other)
	fmt.Println(err)
	// Output:
	// service-a
	// the private key does not belong to the certificate
}

// chainFor stands in for the certificate file: a self-signed certificate.
func chainFor(key *secmemcrypto.Ed25519Signer) []byte {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "service-a"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
