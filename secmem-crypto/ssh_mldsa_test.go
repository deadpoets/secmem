//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestAsSSH_MLDSA: an ML-DSA signer works through AsSSH under the algorithm names
// its documentation gives.
func TestAsSSH_MLDSA(t *testing.T) {
	mldsaBudget()
	for params, algo := range map[mldsa.Parameters]string{
		mldsa.MLDSA44(): ssh.KeyAlgoMLDSA44,
		mldsa.MLDSA65(): ssh.KeyAlgoMLDSA65,
		mldsa.MLDSA87(): ssh.KeyAlgoMLDSA87,
	} {
		signer, err := GenerateMLDSASigner(params)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("GenerateMLDSASigner: %v", err)
		}
		defer func() { _ = signer.Destroy() }()
		sshSigner, err := AsSSH(signer)
		if err != nil {
			t.Fatalf("AsSSH: %v", err)
		}
		msg := []byte("session data")
		sig, err := sshSigner.Sign(rand.Reader, msg)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if sig.Format != algo || sshSigner.PublicKey().Type() != algo {
			t.Errorf("algorithm = %s, key type = %s, want %s", sig.Format, sshSigner.PublicKey().Type(), algo)
		}
		if err := sshSigner.PublicKey().Verify(msg, sig); err != nil {
			t.Errorf("%s: Verify: %v", algo, err)
		}
	}
}
