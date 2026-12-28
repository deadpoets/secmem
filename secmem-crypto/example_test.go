package secmemcrypto_test

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"time"

	"golang.org/x/crypto/ssh"

	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"

	"github.com/deadpoets/secmem"
)

// An Ed25519Signer drops into any crypto.Signer consumer (TLS, x509, SSH,
// JWT/JOSE), with the seed kept in locked, off-heap memory for its lifetime.
func ExampleEd25519Signer() {
	signer, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	msg := []byte("sign me")
	sig, err := signer.Sign(nil, msg, crypto.Hash(0))
	if err != nil {
		panic(err)
	}

	pub := signer.Public().(ed25519.PublicKey)
	fmt.Println(ed25519.Verify(pub, msg, sig))
	// Output: true
}

// GenerateEd25519Signer traps the seed in protected memory. To persist a
// generated key (write it to a keyring, seal it to disk), read it out
// through WithSeed — the one deliberate egress point.
func ExampleEd25519Signer_WithSeed() {
	signer, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	// Persist the seed somewhere durable (shown here as a local copy the
	// caller is now responsible for protecting and wiping).
	stored := make([]byte, ed25519.SeedSize)
	if err := signer.WithSeed(func(seed []byte) error {
		copy(stored, seed) //nolint:secmem-lint // deliberate egress (see comment above)
		return nil
	}); err != nil {
		panic(err)
	}

	// Later: reload into a fresh SecureBuffer and reconstruct the signer.
	buf, err := secmem.NewBuffer(stored) // NewBuffer wipes `stored` after copying
	if err != nil {
		panic(err)
	}
	restored, err := secmemcrypto.NewEd25519Signer(buf)
	if err != nil {
		panic(err)
	}
	defer restored.Destroy()

	fmt.Println(restored.Equal(signer.Public()))
	// Output: true
}

// OpenInto decrypts an AEAD ciphertext straight into a SecureBuffer, so the
// plaintext secret never exists as a heap []byte the garbage collector would
// hold onto. Size the output buffer to exactly the plaintext length.
//
// The key here is an ordinary slice, to keep the example short. Hold a real one
// in a SecureBuffer and get the AEAD from WithAESGCM, which wipes the key
// schedule that aes.NewCipher leaves on the heap.
func ExampleOpenInto() {
	// A key and an encrypted secret you loaded from disk or the network.
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(err)
	}
	secret := []byte("api-token-value")
	ciphertext := gcm.Seal(nil, nonce, secret, nil)

	// Decrypt directly into protected memory.
	out, err := secmem.NewEmptyBuffer(len(ciphertext) - gcm.Overhead())
	if err != nil {
		panic(err)
	}
	defer out.Destroy()
	if err := secmemcrypto.OpenInto(out, gcm, nonce, ciphertext, nil); err != nil {
		panic(err) // authentication failure leaves out zeroed
	}

	_ = out.WithBytesErr(func(plaintext []byte) error {
		fmt.Printf("recovered %d bytes\n", len(plaintext))
		return nil
	})
	// Output: recovered 15 bytes
}

// X25519Key does X25519 Diffie-Hellman with the private scalar held off-heap
// and used in place; the agreed shared secret is computed straight into a
// fresh SecureBuffer.
func ExampleX25519Key() {
	alice, err := secmemcrypto.GenerateX25519Key()
	if err != nil {
		panic(err)
	}
	defer alice.Destroy()
	bob, err := secmemcrypto.GenerateX25519Key()
	if err != nil {
		panic(err)
	}
	defer bob.Destroy()

	alicePub, err := alice.PublicKey()
	if err != nil {
		panic(err)
	}
	bobPub, err := bob.PublicKey()
	if err != nil {
		panic(err)
	}

	// Each side computes the same shared secret from its own private key and
	// the peer's public key.
	aShared, err := alice.SharedSecret(bobPub)
	if err != nil {
		panic(err)
	}
	defer aShared.Destroy()
	bShared, err := bob.SharedSecret(alicePub)
	if err != nil {
		panic(err)
	}
	defer bShared.Destroy()

	// The two shared secrets agree — compared in constant time, borrowing
	// bob's copy to check against alice's.
	agree := false
	_ = bShared.WithBytesErr(func(b []byte) error {
		eq, err := aShared.ConstantTimeEqual(b)
		agree = eq
		return err
	})
	fmt.Println(agree)
	// Output: true
}

// An ECDSASigner drops into any crypto.Signer consumer with the P-256
// scalar held off-heap between operations — see the type's honesty caveat
// for what happens during one. Unlike Ed25519, ECDSA signs a digest.
//
// AllowHeapTransients is passed so the example runs on every build. Without
// it, a build lacking GOEXPERIMENT=runtimesecret refuses with
// ErrHeapTransients, because each signature leaves unwiped copies of the
// scalar on the heap there.
func ExampleECDSASigner() {
	signer, err := secmemcrypto.GenerateECDSASigner(elliptic.P256(), secmemcrypto.AllowHeapTransients())
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	digest := sha256.Sum256([]byte("sign me"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		panic(err)
	}

	pub := signer.Public().(*ecdsa.PublicKey)
	fmt.Println(ecdsa.VerifyASN1(pub, digest[:], sig))
	// Output: true
}

// AsSSH adapts any of this package's signers (or any crypto.Signer) for
// golang.org/x/crypto/ssh. For RSA keys it also makes the legacy ssh-rsa
// (SHA-1) algorithm unreachable.
func ExampleAsSSH() {
	signer, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	sshSigner, err := secmemcrypto.AsSSH(signer)
	if err != nil {
		panic(err)
	}
	fmt.Println(sshSigner.PublicKey().Type())
	// Output: ssh-ed25519
}

// Because ECDSASigner satisfies crypto.Signer, it plugs directly into
// crypto/x509 certificate generation and crypto/tls.Certificate, and the
// durable copy of the scalar stays in locked memory.
//
// Read the residual before copying this into a server. A TLS listener signs
// on every handshake, which is the continuous-signing profile: on a build
// without GOEXPERIMENT=runtimesecret each signature leaves unwiped copies of
// the scalar on the heap, so the key is effectively always there. The
// example passes AllowHeapTransients only so it runs on every build; a
// server should build with the experiment, or accept that residual knowingly.
func ExampleECDSASigner_tlsCertificate() {
	signer, err := secmemcrypto.GenerateECDSASigner(elliptic.P256(), secmemcrypto.AllowHeapTransients())
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.invalid"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		panic(err)
	}

	// Exactly what tls.Config.Certificates expects — signer stays behind
	// the crypto.Signer interface for every handshake the listener serves.
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  signer,
	}

	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		panic(err)
	}
	fmt.Println(parsed.Subject.CommonName)
	// Output: example.invalid
}

// AsSSH's target usage: an SSH server's host key. AddHostKey is the line a
// server adds at startup; the host key's private data stays behind the
// signer for as long as the server runs.
func ExampleAsSSH_hostKey() {
	signer, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		panic(err)
	}
	defer signer.Destroy()

	sshSigner, err := secmemcrypto.AsSSH(signer)
	if err != nil {
		panic(err)
	}

	config := &ssh.ServerConfig{NoClientAuth: true} // demo only
	config.AddHostKey(sshSigner)

	fmt.Println(ssh.FingerprintSHA256(sshSigner.PublicKey()) != "")
	// Output: true
}

// A login service keeps a fixed number of locked Argon2 workspaces and
// derives into them; the pool size caps concurrent derivations and locked
// memory, and a lock budget that cannot hold it fails here, at startup.
func ExampleArgon2Pool() {
	if _, err := secmem.EnsureMemlockLimit(256 << 20); err != nil {
		panic(err) // raise the budget once, before the first allocation
	}

	// The passphrase lives in a buffer and is borrowed around the call.
	// It is created first on purpose: Derive borrows a workspace and key
	// itself, and an outer borrow must come first in ascending
	// SecureBuffer.LockOrder, i.e. its buffer must be the oldest.
	passphrase, err := secmem.NewBuffer([]byte("correct horse battery staple"))
	if err != nil {
		panic(err)
	}
	defer passphrase.Destroy()

	pool, err := secmemcrypto.NewArgon2Pool(2, secmemcrypto.Argon2Memory, secmemcrypto.Argon2Threads)
	if err != nil {
		panic(err)
	}
	defer pool.Destroy()

	key, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		panic(err)
	}
	defer key.Destroy()

	params := secmemcrypto.Argon2Params{
		Time: secmemcrypto.Argon2Time, Memory: secmemcrypto.Argon2Memory, Threads: secmemcrypto.Argon2Threads,
	}
	if err := passphrase.WithBytesErr(func(p []byte) error {
		return pool.Derive(p, []byte("16-byte-salt-xxx"), params, key)
	}); err != nil {
		panic(err)
	}
	// key now holds the tag, in locked memory; the pool's working state is
	// zero again and locked for the next call.
}
