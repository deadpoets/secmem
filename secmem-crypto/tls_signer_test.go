package secmemcrypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// The table "As a TLS key" in the Signer documentation: each key type signs as a
// client and as a server, in the TLS versions named there, and Public returns
// the type named there. mldsa_tls_test.go has the ML-DSA rows.

// tlsCertificate returns a self-signed certificate for the key and a pool that
// trusts it.
func tlsCertificate(t *testing.T, key Signer) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secmem test"},
		DNSNames:              []string{"secmem.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// tlsHandshake runs one handshake of the version in which both sides present
// cert and each verifies the other's.
func tlsHandshake(cert tls.Certificate, pool *x509.CertPool, version uint16) error {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(30 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)

	srv := tls.Server(server, &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   version, MaxVersion: version,
	})
	cli := tls.Client(client, &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   "secmem.test",
		MinVersion:   version, MaxVersion: version,
	})
	// One byte after the handshake: in TLS 1.3 the client is done before the
	// server has checked the client's signature.
	srvErr := make(chan error, 1)
	go func() {
		err := srv.Handshake()
		if err == nil {
			if n := len(srv.ConnectionState().VerifiedChains); n == 0 {
				err = errors.New("the server did not verify the client's certificate")
			}
		}
		if err == nil {
			_, err = srv.Write([]byte{1})
		} else {
			_ = server.Close() // release the client
		}
		srvErr <- err
	}()
	_, cliErr := cli.Read(make([]byte, 1))
	if cliErr != nil {
		_ = client.Close()
	}
	return errors.Join(cliErr, <-srvErr)
}

func testTLSKey(t *testing.T, key Signer, versions ...uint16) {
	t.Helper()
	cert, pool := tlsCertificate(t, key)
	for _, v := range versions {
		if err := tlsHandshake(cert, pool, v); err != nil {
			t.Errorf("%s handshake: %v", tls.VersionName(v), err)
		}
	}
	// One key, several handshakes at once.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := tlsHandshake(cert, pool, tls.VersionTLS13); err != nil {
				t.Errorf("concurrent handshake: %v", err)
			}
		})
	}
	wg.Wait()
	// The control: the private key is what the handshake needed.
	if err := key.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if err := tlsHandshake(cert, pool, tls.VersionTLS13); err == nil {
		t.Error("a handshake succeeded after the key was destroyed")
	}
}

func TestTLSKey_Ed25519(t *testing.T) {
	key, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer key.Destroy()
	if _, ok := key.Public().(ed25519.PublicKey); !ok {
		t.Errorf("Public() is %T", key.Public())
	}
	testTLSKey(t, key, tls.VersionTLS12, tls.VersionTLS13)
}

func TestTLSKey_ECDSA(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			key, err := GenerateECDSASigner(curve, AllowHeapTransients()) // a throwaway test key
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer key.Destroy()
			if _, ok := key.Public().(*ecdsa.PublicKey); !ok {
				t.Errorf("Public() is %T", key.Public())
			}
			testTLSKey(t, key, tls.VersionTLS12, tls.VersionTLS13)
		})
	}
}

func TestTLSKey_RSA(t *testing.T) {
	for _, bits := range []int{2048, 3072} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			key, err := GenerateRSASigner(bits, AllowHeapTransients()) // a throwaway test key
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer key.Destroy()
			if _, ok := key.Public().(*rsa.PublicKey); !ok {
				t.Errorf("Public() is %T", key.Public())
			}
			testTLSKey(t, key, tls.VersionTLS12, tls.VersionTLS13)
		})
	}
}
