package secmemcrypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/deadpoets/secmem"
)

func wantRetiredKey(t *testing.T, what string, s Signer, err error) {
	t.Helper()
	if err == nil {
		_ = s.Destroy()
		t.Errorf("%s: accepted", what)
		return
	}
	if !errors.Is(err, ErrUnsupportedKey) || !errors.Is(err, ErrRetiredAlgorithm) {
		skipIfLockRefused(t, err)
		t.Errorf("%s: %v, want ErrUnsupportedKey and ErrRetiredAlgorithm", what, err)
	}
}

// TestWeakKeys_RSA: a key under 2048 bits is refused by every route to an
// RSASigner, even with AllowHeapTransients, and one of 2048 is not. 2040 is
// the near miss.
func TestWeakKeys_RSA(t *testing.T) {
	t.Parallel()
	allow := AllowHeapTransients()
	for _, bits := range []int{512, 1024, 2047} {
		s, err := GenerateRSASigner(bits, allow)
		wantRetiredKey(t, "GenerateRSASigner", s, err)
	}
	for _, bits := range []int{1024, 2040} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		buf, err := secmem.NewBuffer(x509.MarshalPKCS1PrivateKey(key))
		if err != nil {
			skipIfLockRefused(t, err)
			t.Skipf("NewBuffer: %v", err)
		}
		s, err := NewRSASigner(buf, allow)
		wantRetiredKey(t, "NewRSASigner", s, err)
		if buf.IsDestroyed() {
			t.Error("a refused NewRSASigner took ownership of the buffer")
		}
		_ = buf.Destroy()
		weakKeyFiles(t, key, allow)
	}
	s, err := GenerateRSASigner(rsaMinModulusBits, allow)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateRSASigner(%d): %v", rsaMinModulusBits, err)
	}
	_ = s.Destroy()
}

func TestWeakKeys_P224(t *testing.T) {
	t.Parallel()
	allow := AllowHeapTransients()
	if s, err := GenerateECDSASigner(elliptic.P224(), allow); !errors.Is(err, ErrUnsupportedCurve) {
		_ = s.Destroy()
		t.Errorf("GenerateECDSASigner(P-224) = %v, want ErrUnsupportedCurve", err)
	}
	buf, err := secmem.NewBuffer([]byte{27: 1})
	if err != nil {
		skipIfLockRefused(t, err)
		t.Skipf("NewBuffer: %v", err)
	}
	defer buf.Destroy()
	if s, err := NewECDSASigner(elliptic.P224(), buf, allow); !errors.Is(err, ErrUnsupportedCurve) {
		_ = s.Destroy()
		t.Errorf("NewECDSASigner(P-224) = %v, want ErrUnsupportedCurve", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weakKeyFiles(t, key, allow)
}

// weakKeyFiles parses key from every container it has a form in, plain and
// encrypted.
func weakKeyFiles(t *testing.T, key crypto.PrivateKey, allow Option) {
	t.Helper()
	files := map[string][]byte{}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files["PKCS#8"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	switch k := key.(type) {
	case *rsa.PrivateKey:
		files["PKCS#1"] = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
		plain, err := ssh.MarshalPrivateKey(k, "")
		if err != nil {
			t.Fatal(err)
		}
		files["OpenSSH"] = pem.EncodeToMemory(plain)
		enc, err := ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(testPassphrase))
		if err != nil {
			t.Fatal(err)
		}
		// Refused from the cleartext public half, so the passphrase does not
		// matter and the answer is not the wrong-passphrase one.
		s, err := ParsePrivateKeyWithPassphrase(pem.EncodeToMemory(enc), []byte("wrong"), allow)
		wantRetiredKey(t, "encrypted OpenSSH", s, err)
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		files["SEC 1"] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	}
	for name, data := range files {
		s, err := ParsePrivateKey(data, allow)
		wantRetiredKey(t, "ParsePrivateKey "+name, s, err)
	}
	// Behind PBES2 the kind of key is learned only by decrypting, and every
	// key without a signer gets one fixed answer (errPBES2Unsupported).
	s, err := ParsePrivateKeyWithPassphrase(encryptPKCS8(t, p8, pbes2Spec{}), []byte(testPassphrase), allow)
	if err == nil {
		_ = s.Destroy()
		t.Error("encrypted PKCS#8: accepted")
	} else if !errors.Is(err, ErrUnsupportedKey) {
		skipIfLockRefused(t, err)
		t.Errorf("encrypted PKCS#8: %v, want ErrUnsupportedKey", err)
	}
}
