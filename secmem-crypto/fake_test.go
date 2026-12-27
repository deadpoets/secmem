package secmemcrypto_test

// fake_test.go is in the external test package because what it shows is that
// a caller can fake Signer and DecapsulationKey, which have an unexported
// method.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

var errFake = errors.New("the fake's own error")

// fakeSigner defines what its test needs and leaves the interface nil.
type fakeSigner struct {
	secmemcrypto.Signer
	pub ed25519.PublicKey
}

func (f fakeSigner) Public() crypto.PublicKey { return f.pub }

func (f fakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errFake
}

// fakeDecapsulationKey defines the one method its test needs.
type fakeDecapsulationKey struct {
	secmemcrypto.DecapsulationKey
}

func (fakeDecapsulationKey) EncapsulationKeyBytes() ([]byte, error) { return []byte("ek"), nil }

// failingKey changes one method of the key inside it and passes on the rest.
type failingKey struct {
	secmemcrypto.DecapsulationKey
}

func (failingKey) Decapsulate([]byte) (*secmem.SecureBuffer, error) { return nil, errFake }

func TestFakeSigner(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{7}, ed25519.PublicKeySize))
	var s secmemcrypto.Signer = fakeSigner{pub: pub}

	if got, ok := s.Public().(ed25519.PublicKey); !ok || !pub.Equal(got) {
		t.Errorf("Public = %v, want the fake's key", s.Public())
	}
	if _, err := s.Sign(nil, []byte("message"), crypto.Hash(0)); !errors.Is(err, errFake) {
		t.Errorf("Sign = %v, want the fake's error", err)
	}
	// A method the fake does not define dereferences nil. That is not called
	// here: recovering a hardware fault can crash the process on Windows
	// (golang/go#81238).
}

func TestFakeDecapsulationKey(t *testing.T) {
	var k secmemcrypto.DecapsulationKey = failingKey{fakeDecapsulationKey{}}

	if _, err := k.Decapsulate(nil); !errors.Is(err, errFake) {
		t.Errorf("Decapsulate = %v, want the fake's error", err)
	}
	if ek, err := k.EncapsulationKeyBytes(); err != nil || string(ek) != "ek" {
		t.Errorf("EncapsulationKeyBytes = %q, %v, want the inner key's", ek, err)
	}
}
