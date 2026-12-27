package secmemcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/deadpoets/secmem"
)

// TestMarshalOpenSSHPrivateKey_RoundTrip is the real proof: marshal a
// generated signer to OpenSSH PEM, parse that PEM back with the exact
// function ssh-keygen/authorized_keys tooling would use, and confirm the
// reconstructed key signs and verifies identically to the original.
func TestMarshalOpenSSHPrivateKey_RoundTrip(t *testing.T) {
	t.Parallel()
	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateEd25519Signer: %v", err)
	}
	defer signer.Destroy()

	buf, err := signer.MarshalOpenSSHPrivateKey("test-comment")
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("MarshalOpenSSHPrivateKey: %v", err)
	}
	defer buf.Destroy()

	var pemBytes []byte
	if err := buf.WithBytesErr(func(b []byte) error {
		pemBytes = append([]byte(nil), b...) //nolint:secmem-lint // test reads the PEM out to parse it with x/crypto/ssh, which needs a plain []byte
		return nil
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WithBytesErr: %v", err)
	}

	if !bytes.HasPrefix(pemBytes, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) { // gitleaks:allow — PEM header literal to assert output shape, not a real key
		t.Fatalf("output does not look like an OpenSSH PEM block: %q", pemBytes[:min(60, len(pemBytes))])
	}

	parsed, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("ssh.ParsePrivateKey on marshaled output: %v", err)
	}

	sshSigner, err := AsSSH(signer)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("AsSSH: %v", err)
	}
	if !bytes.Equal(parsed.PublicKey().Marshal(), sshSigner.PublicKey().Marshal()) {
		t.Error("public key from parsed OpenSSH PEM does not match the original signer's public key")
	}

	data := []byte("round-trip signing data")
	sig, err := parsed.Sign(rand.Reader, data)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Sign with the reconstructed key: %v", err)
	}
	if err := sshSigner.PublicKey().Verify(data, sig); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("original public key does not verify a signature from the reconstructed key: %v", err)
	}
}

// opensshComment reads the comment out of the private block of an OpenSSH key
// file, where both forms keep it, after decrypting the block if passphrase is
// set.
func opensshComment(t *testing.T, file []byte, passphrase string) string {
	t.Helper()
	block, _ := pem.Decode(file)
	if block == nil {
		t.Fatal("not a PEM file")
	}
	h, err := readOpenSSHHeader(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := bytes.Clone(h.privBlock)
	if passphrase != "" {
		salt, rounds, ok := kdfOptsIn(h)
		if !ok {
			t.Fatal("bad KDF options")
		}
		kiv, err := secmem.NewEmptyBuffer(32 + 16)
		if err != nil {
			t.Skipf("NewEmptyBuffer: %v", err)
		}
		defer kiv.Destroy()
		if err := BcryptPBKDFInto([]byte(passphrase), salt, int(rounds), kiv); err != nil {
			t.Fatal(err)
		}
		k := readOut(t, kiv)
		aesBlock, err := aes.NewCipher(k[:32])
		if err != nil {
			t.Fatal(err)
		}
		cipher.NewCTR(aesBlock, k[32:]).XORKeyStream(priv, priv)
	}
	var inner struct {
		Check1, Check2        uint32
		KeyType               string
		PublicKey, SeedAndKey []byte
		Comment               string
		Padding               []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(priv, &inner); err != nil {
		t.Fatal(err)
	}
	if inner.Check1 != inner.Check2 {
		t.Fatal("the check integers differ: the block was not decrypted")
	}
	return inner.Comment
}

// TestMarshalOpenSSHPrivateKey_CommentRoundTrips: the comment argument is the
// comment in the file, in both forms, and the one ssh-keygen shows where it is
// installed. The files themselves cannot be compared: each has random check
// integers, so two of them differ whatever their comments are.
func TestMarshalOpenSSHPrivateKey_CommentRoundTrips(t *testing.T) {
	t.Parallel()
	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateEd25519Signer: %v", err)
	}
	defer signer.Destroy()

	for _, comment := range []string{"", "x", "user@host, a comment with spaces", strings.Repeat("long ", 60) + "end"} {
		for _, passphrase := range []string{"", testPassphrase} {
			var buf *secmem.SecureBuffer
			if passphrase == "" {
				buf, err = signer.MarshalOpenSSHPrivateKey(comment)
			} else {
				buf, err = signer.MarshalOpenSSHPrivateKeyWithPassphraseParams(comment, []byte(passphrase), OpenSSHPassphraseParams{Rounds: 1})
			}
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("marshal: %v", err)
			}
			file := bufferBytes(t, buf)
			_ = buf.Destroy()
			if got := opensshComment(t, file, passphrase); got != comment {
				t.Errorf("passphrase %q: the file's comment is %q, want %q", passphrase, got, comment)
			}
			if _, err := exec.LookPath("ssh-keygen"); err != nil {
				continue
			}
			if got := sshKeygenComment(t, file, passphrase); got != comment {
				t.Errorf("passphrase %q: ssh-keygen shows the comment %q, want %q", passphrase, got, comment)
			}
		}
	}
}

// TestMarshalOpenSSHPrivateKey_NilAndDestroyed mirrors the nil/destroyed
// coverage every other egress method in this package carries.
func TestMarshalOpenSSHPrivateKey_NilAndDestroyed(t *testing.T) {
	t.Parallel()
	var nilSigner *Ed25519Signer
	if _, err := nilSigner.MarshalOpenSSHPrivateKey("x"); !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("nil signer error = %v, want wrap of ErrDestroyed", err)
	}

	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateEd25519Signer: %v", err)
	}
	if err := signer.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := signer.MarshalOpenSSHPrivateKey("x"); !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("destroyed signer error = %v, want wrap of ErrDestroyed", err)
	}
}

// TestMarshalOpenSSHPrivateKey_EmptyComment proves an empty comment (a
// legitimate, common case — many keys carry none) still produces a valid,
// parseable key rather than erroring.
func TestMarshalOpenSSHPrivateKey_EmptyComment(t *testing.T) {
	t.Parallel()
	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateEd25519Signer: %v", err)
	}
	defer signer.Destroy()

	buf, err := signer.MarshalOpenSSHPrivateKey("")
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("MarshalOpenSSHPrivateKey with empty comment: %v", err)
	}
	defer buf.Destroy()

	var pemBytes []byte
	_ = buf.WithBytesErr(func(b []byte) error { pemBytes = append([]byte(nil), b...); return nil }) //nolint:secmem-lint // test reads the PEM out to parse it with x/crypto/ssh
	if _, err := ssh.ParsePrivateKey(pemBytes); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("ParsePrivateKey on empty-comment output: %v", err)
	}
}

// TestMarshalOpenSSHPrivateKey_OwnershipIndependent proves the returned
// buffer survives Destroying the source signer — it is a fresh, independent
// copy, not a view into the signer's own seed buffer.
func TestMarshalOpenSSHPrivateKey_OwnershipIndependent(t *testing.T) {
	t.Parallel()
	signer, err := GenerateEd25519Signer()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateEd25519Signer: %v", err)
	}
	buf, err := signer.MarshalOpenSSHPrivateKey("x")
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("MarshalOpenSSHPrivateKey: %v", err)
	}
	defer buf.Destroy()

	if err := signer.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy signer: %v", err)
	}

	var pemBytes []byte
	if err := buf.WithBytesErr(func(b []byte) error { pemBytes = append([]byte(nil), b...); return nil }); err != nil { //nolint:secmem-lint // test reads the content out to check its prefix
		skipIfLockRefused(t, err)
		t.Fatalf("buffer unusable after source signer Destroy: %v", err)
	}
	if !strings.HasPrefix(string(pemBytes), "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Error("buffer content corrupted after source signer Destroy")
	}
}
