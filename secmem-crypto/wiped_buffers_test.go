package secmemcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
)

const wipedBuffersChildEnv = "SECMEMCRYPTO_TEST_WIPED_BUFFERS_CHILD"

// wipedBufferOps are the uses of a caller's buffer that ask first whether it is
// gone. A buffer of 32 bytes suits them all, but for those in wipedBufferSizes.
// wiped_buffers_mldsa_test.go adds NewMLDSASigner.
var wipedBufferOps = map[string]func(b *secmem.SecureBuffer) error{
	"OpenInto": func(b *secmem.SecureBuffer) error {
		aead, sealed := wipedTestAEAD()
		return OpenInto(b, aead, make([]byte, aead.NonceSize()), sealed, nil)
	},
	"SealFrom": func(b *secmem.SecureBuffer) error {
		aead, _ := wipedTestAEAD()
		_, err := SealFrom(nil, aead, make([]byte, aead.NonceSize()), b, nil)
		return err
	},
	"WithAESGCM": func(b *secmem.SecureBuffer) error { return WithAESGCM(b, func(cipher.AEAD) error { return nil }) },
	"Argon2IDKeyInto": func(b *secmem.SecureBuffer) error {
		return Argon2IDKeyInto([]byte("p"), []byte("saltsalt"), 1, 64, 1, b)
	},
	"BcryptPBKDFInto": func(b *secmem.SecureBuffer) error { return BcryptPBKDFInto([]byte("p"), []byte("salt"), 1, b) },
	"HMACInto":        func(b *secmem.SecureBuffer) error { return HMACInto(sha256.New, []byte("k"), []byte("m"), b) },
	"HKDFInto":        func(b *secmem.SecureBuffer) error { return HKDFInto(sha256.New, []byte("k"), nil, nil, b) },
	"NewEd25519Signer": func(b *secmem.SecureBuffer) error {
		_, err := NewEd25519Signer(b)
		return err
	},
	"NewECDSASigner": func(b *secmem.SecureBuffer) error {
		_, err := NewECDSASigner(elliptic.P256(), b, AllowHeapTransients())
		return err
	},
	"NewRSASigner": func(b *secmem.SecureBuffer) error {
		_, err := NewRSASigner(b, AllowHeapTransients())
		return err
	},
	"NewX25519Key": func(b *secmem.SecureBuffer) error {
		_, err := NewX25519Key(b)
		return err
	},
	"NewMLKEM768Key": func(b *secmem.SecureBuffer) error {
		_, err := NewMLKEM768Key(b)
		return err
	},
	"NewMLKEM1024Key": func(b *secmem.SecureBuffer) error {
		_, err := NewMLKEM1024Key(b)
		return err
	},
}

var wipedBufferSizes = map[string]int{"NewMLKEM768Key": 64, "NewMLKEM1024Key": 64}

// wipedKeyOps are the uses of a key whose buffer was wiped, for which the key
// asks the same question.
func wipedKeyOps(t *testing.T) map[string]func() error {
	t.Helper()
	x, err := GenerateX25519Key()
	if err != nil {
		t.Skipf("GenerateX25519Key: %v", err)
	}
	kem, err := GenerateMLKEM768Key()
	if err != nil {
		t.Skipf("GenerateMLKEM768Key: %v", err)
	}
	ed, err := GenerateEd25519Signer()
	if err != nil {
		t.Skipf("GenerateEd25519Signer: %v", err)
	}
	gone := func(b *secmem.SecureBuffer, err error) error {
		if b != nil {
			_ = b.Destroy()
			return errors.New("produced a buffer from a wiped key")
		}
		return err
	}
	return map[string]func() error{
		"X25519Key.SharedSecret":  func() error { return gone(x.SharedSecret([32]byte{9})) },
		"MLKEM768Key.Decapsulate": func() error { return gone(kem.Decapsulate(make([]byte, 1088))) },
		"MarshalPKCS8PrivateKey":  func() error { return gone(ed.MarshalPKCS8PrivateKey()) },
		"MarshalPKCS8PrivateKeyWithPassphrase": func() error {
			return gone(ed.MarshalPKCS8PrivateKeyWithPassphrase([]byte("p")))
		},
	}
}

func wipedTestAEAD() (cipher.AEAD, []byte) {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead, aead.Seal(nil, make([]byte, aead.NonceSize()), make([]byte, 32), nil)
}

// TestWipedBufferSaysWiped: every function that asks IsDestroyed before it uses
// a buffer still says ErrWiped for one that WipeAllSecrets wiped, and
// ErrDestroyed alone for one that was destroyed. Core v0.8 answers false for a
// wiped buffer and later cores answer true; the error is the same with both.
//
// In a child process, because WipeAllSecrets reaches the fixtures of every other
// test.
func TestWipedBufferSaysWiped(t *testing.T) {
	if os.Getenv(wipedBuffersChildEnv) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWipedBufferSaysWiped$", "-test.v")
		cmd.Env = append(os.Environ(), wipedBuffersChildEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "--- SKIP") {
			t.Skipf("child skipped:\n%s", out)
		}
		return
	}
	_, _ = secmem.EnsureMemlockLimit(8 << 20)

	newBuf := func(size int) *secmem.SecureBuffer {
		b, err := secmem.NewEmptyBuffer(size)
		if err != nil {
			t.Skipf("NewEmptyBuffer: %v", err)
		}
		if err := b.WithBytesErr(func(p []byte) error { _, err := rand.Read(p); return err }); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("fill: %v", err)
		}
		return b
	}
	wiped, destroyed := map[int]*secmem.SecureBuffer{}, map[int]*secmem.SecureBuffer{}
	for _, size := range []int{32, 64} {
		wiped[size], destroyed[size] = newBuf(size), newBuf(size)
		if err := destroyed[size].Destroy(); err != nil {
			t.Fatalf("Destroy: %v", err)
		}
	}
	keyOps := wipedKeyOps(t)
	if err := secmem.WipeAllSecrets(); err != nil {
		t.Fatalf("WipeAllSecrets: %v", err)
	}

	for name, op := range wipedBufferOps {
		size := wipedBufferSizes[name]
		if size == 0 {
			size = 32
		}
		if err := op(wiped[size]); !errors.Is(err, secmem.ErrWiped) {
			t.Errorf("%s with a wiped buffer: %v, want ErrWiped", name, err)
		}
		if err := op(destroyed[size]); !errors.Is(err, secmem.ErrDestroyed) || errors.Is(err, secmem.ErrWiped) {
			t.Errorf("%s with a destroyed buffer: %v, want ErrDestroyed and not ErrWiped", name, err)
		}
	}
	for name, op := range keyOps {
		if err := op(); !errors.Is(err, secmem.ErrWiped) {
			t.Errorf("%s of a wiped key: %v, want ErrWiped", name, err)
		}
	}
	for size, b := range wiped {
		if err := b.Destroy(); err != nil {
			t.Errorf("Destroy of the wiped %d-byte buffer: %v", size, err)
		}
	}
}
