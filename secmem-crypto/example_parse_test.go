package secmemcrypto_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

// ExampleParsePrivateKey loads an OpenSSH private-key file the way a
// hardened program should: the file bytes go into a SecureBuffer, the key is
// parsed from inside that buffer's borrow (the seed never lands on the
// heap), and the signer is handed to x/crypto/ssh through AsSSH. An Ed25519
// key needs no option on any build; an RSA or EC key file would need
// AllowHeapTransients on a build without GOEXPERIMENT=runtimesecret.
func ExampleParsePrivateKey() {
	// Stand-in for the file on disk: an ssh-keygen-style OpenSSH key.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Println(err)
		return
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		fmt.Println(err)
		return
	}
	file := pem.EncodeToMemory(block)

	// Read the file into locked memory rather than os.ReadFile's heap slice.
	buf, err := secmem.NewEmptyBuffer(len(file))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer buf.Destroy()
	if _, err := buf.ReadFrom(bytes.NewReader(file)); err != nil {
		fmt.Println(err)
		return
	}

	var signer secmemcrypto.Signer
	if err := buf.WithBytesErr(func(b []byte) error {
		var perr error
		signer, perr = secmemcrypto.ParsePrivateKey(b)
		return perr
	}); err != nil {
		fmt.Println(err)
		return
	}
	defer signer.Destroy()

	sshSigner, err := secmemcrypto.AsSSH(signer)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(sshSigner.PublicKey().Type())
	// Output: ssh-ed25519
}

// ExampleParsePrivateKeyWithPassphrase writes a passphrase-protected key
// file and reads it back: the format ssh-keygen produces for every key type
// when a passphrase is given. The passphrase and the file both come from
// SecureBuffers. The one secret on the heap, on either side, is the AES key
// schedule, wiped before each call returns.
func ExampleParsePrivateKeyWithPassphrase() {
	signer, err := secmemcrypto.GenerateEd25519Signer()
	if err != nil {
		fmt.Println(err)
		return
	}
	defer signer.Destroy()

	passphrase, err := secmem.NewBuffer([]byte("correct horse battery staple"))
	if err != nil {
		fmt.Println(err)
		return
	}
	defer passphrase.Destroy()

	// Stand-in for the file on disk.
	var file *secmem.SecureBuffer
	if err := passphrase.WithBytesErr(func(p []byte) error {
		var merr error
		file, merr = signer.MarshalOpenSSHPrivateKeyWithPassphrase("laptop", p)
		return merr
	}); err != nil {
		fmt.Println(err)
		return
	}
	defer file.Destroy()

	var loaded secmemcrypto.Signer
	if err := file.WithBytesErr(func(f []byte) error {
		return passphrase.WithBytesErr(func(p []byte) error {
			var perr error
			loaded, perr = secmemcrypto.ParsePrivateKeyWithPassphrase(f, p)
			return perr
		})
	}); err != nil {
		fmt.Println(err)
		return
	}
	defer loaded.Destroy()

	fmt.Println(loaded.Public().(ed25519.PublicKey).Equal(signer.Public()))
	// Output: true
}

// ExampleSigner keeps a key that is seldom used sealed between signatures. The
// mutex is held from Unseal to Seal, so that no goroutine seals the key while
// another is about to use it.
func ExampleSigner() {
	key, err := secmemcrypto.GenerateEd25519Signer() // or ParsePrivateKey
	if err != nil {
		fmt.Println(err)
		return
	}
	defer key.Destroy() // works on a sealed key

	var mu sync.Mutex
	sign := func(msg []byte) (sig []byte, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err := key.Unseal(); err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, key.Seal()) }()
		return key.Sign(nil, msg, crypto.Hash(0))
	}

	if err := key.Seal(); err != nil {
		fmt.Println(err)
		return
	}
	_, err = key.Sign(nil, []byte("hello"), crypto.Hash(0))
	fmt.Println(errors.Is(err, secmem.ErrSealed))

	sig, err := sign([]byte("hello"))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(ed25519.Verify(key.Public().(ed25519.PublicKey), []byte("hello"), sig))
	// Output:
	// true
	// true
}
