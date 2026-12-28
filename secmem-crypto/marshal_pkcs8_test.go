package secmemcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	xscrypt "golang.org/x/crypto/scrypt"

	"github.com/deadpoets/secmem"
)

// pkcs8Exporter is what every key with a PKCS#8 export has.
type pkcs8Exporter interface {
	MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error)
	MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error)
	MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error)
	Destroy() error
}

var (
	_ pkcs8Exporter = (*Ed25519Signer)(nil)
	_ pkcs8Exporter = (*MLKEM768Key)(nil)
	_ pkcs8Exporter = (*MLKEM1024Key)(nil)
	_ pkcs8Exporter = (*X25519Key)(nil)
)

// pkcs8ExportCase is a key type and a file that another program wrote for a key
// of it, in the form this package exports.
type pkcs8ExportCase struct {
	name string
	file []byte // PEM
	open func(data []byte, passphrase []byte) (pkcs8Exporter, error)
	// marshal is what MarshalPKCS8PrivateKeyWithPassphrase calls, with its
	// choices given.
	marshal func(k pkcs8Exporter, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error)
}

// extraPKCS8Exports adds ML-DSA's cases, where Go has it.
var extraPKCS8Exports func(t testing.TB) []pkcs8ExportCase

func pkcs8ExportCases(t testing.TB) []pkcs8ExportCase {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(fipsBytes(32)))
	if err != nil {
		t.Fatal(err)
	}
	openKEM := func(data, passphrase []byte) (pkcs8Exporter, error) {
		var k DecapsulationKey
		var err error
		if passphrase == nil {
			k, err = ParseDecapsulationKey(data)
		} else {
			k, err = ParseDecapsulationKeyWithPassphrase(data, passphrase)
		}
		if err != nil {
			return nil, err
		}
		return k.(pkcs8Exporter), nil
	}
	file768, _ := mlkemFixture(t, "mlkem768-seed")
	file1024, _ := mlkemFixture(t, "mlkem1024-seed")
	cases := []pkcs8ExportCase{
		{
			"Ed25519", pem.EncodeToMemory(&pem.Block{Type: pkcs8PEMType, Bytes: der}), openSignerForExport,
			func(k pkcs8Exporter, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error) {
				s := k.(*Ed25519Signer)
				return marshalPBES2(s.seedBuf, s.buf, ed25519PKCS8, passphrase, f)
			},
		},
		{
			"ML-KEM-768", file768, openKEM,
			func(k pkcs8Exporter, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error) {
				d := k.(*MLKEM768Key)
				return marshalPBES2(d.seedBuf, d.buf, mlkem768PKCS8, passphrase, f)
			},
		},
		{
			"ML-KEM-1024", file1024, openKEM,
			func(k pkcs8Exporter, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error) {
				d := k.(*MLKEM1024Key)
				return marshalPBES2(d.seedBuf, d.buf, mlkem1024PKCS8, passphrase, f)
			},
		},
	}
	fileX25519, _ := seedKeyFixture(t, "pkcs8-x25519", "x25519")
	cases = append(cases, pkcs8ExportCase{
		"X25519", fileX25519,
		func(data, passphrase []byte) (pkcs8Exporter, error) {
			if passphrase == nil {
				return ParseX25519Key(data)
			}
			return ParseX25519KeyWithPassphrase(data, passphrase)
		},
		func(k pkcs8Exporter, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error) {
			x := k.(*X25519Key)
			return marshalPBES2(x.scalarBuf, x.buf, x25519PKCS8, passphrase, f)
		},
	})
	if extraPKCS8Exports != nil {
		cases = append(cases, extraPKCS8Exports(t)...)
	}
	return cases
}

func openSignerForExport(data, passphrase []byte) (pkcs8Exporter, error) {
	var s Signer
	var err error
	if passphrase == nil {
		s, err = ParsePrivateKey(data)
	} else {
		s, err = ParsePrivateKeyWithPassphrase(data, passphrase)
	}
	if err != nil {
		return nil, err
	}
	return s.(pkcs8Exporter), nil
}

// mustOpen opens the case's file and destroys the key with the test.
func (c pkcs8ExportCase) mustOpen(t *testing.T, data, passphrase []byte) pkcs8Exporter {
	t.Helper()
	k, err := c.open(data, passphrase)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Destroy() })
	return k
}

// exportedFile reads an exported file out and destroys the buffer.
func exportedFile(t *testing.T, buf *secmem.SecureBuffer, err error) []byte {
	t.Helper()
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer buf.Destroy()
	var out []byte
	if err := buf.WithBytesErr(func(p []byte) error {
		out = bytes.Clone(p) //secmem:allow a throwaway test key, compared with the reference file
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func exportedSeed(t *testing.T, k pkcs8Exporter) []byte {
	t.Helper()
	var out []byte
	var borrow func(func([]byte) error) error
	switch k := k.(type) {
	case *X25519Key:
		borrow = k.WithScalar
	case interface {
		WithSeed(func([]byte) error) error
	}:
		borrow = k.WithSeed
	}
	if err := borrow(func(p []byte) error {
		out = bytes.Clone(p) //secmem:allow as above
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// The structures of RFC 8018, for encoding/asn1 to read what was written with
// other code.
type (
	pbes2Outer struct {
		Algorithm struct {
			ID     asn1.ObjectIdentifier
			Params struct {
				KDF struct {
					ID     asn1.ObjectIdentifier
					Params asn1.RawValue
				}
				Scheme struct {
					ID asn1.ObjectIdentifier
					IV []byte
				}
			}
		}
		Data []byte
	}
	pbkdf2Params struct {
		Salt []byte
		Iter int
		PRF  pkix.AlgorithmIdentifier
	}
	scryptParams struct {
		Salt    []byte
		N, R, P int
	}
)

// foreignFile is what decryptWithStdlib found in a file.
type foreignFile struct {
	salt, iv, plain []byte // plain has its padding
	cost            string // of the KDF
}

// decryptWithStdlib opens an exported encrypted file with nothing of this
// package's.
func decryptWithStdlib(t *testing.T, file []byte, passphrase string) foreignFile {
	t.Helper()
	block, rest := pem.Decode(file)
	if block == nil || len(rest) != 0 || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("not one ENCRYPTED PRIVATE KEY block")
	}
	unmarshal := func(der []byte, v any) {
		t.Helper()
		if rest, err := asn1.Unmarshal(der, v); err != nil || len(rest) != 0 {
			t.Fatalf("not a PBES2 file: %v", err)
		}
	}
	wantOID := func(got asn1.ObjectIdentifier, want string) {
		t.Helper()
		if got.String() != want {
			t.Fatalf("algorithm %s, want %s", got, want)
		}
	}
	var f pbes2Outer
	unmarshal(block.Bytes, &f)
	params := f.Algorithm.Params
	wantOID(f.Algorithm.ID, "1.2.840.113549.1.5.13")
	wantOID(params.Scheme.ID, "2.16.840.1.101.3.4.1.42")

	out := foreignFile{iv: params.Scheme.IV}
	var key []byte
	var err error
	if params.KDF.ID.String() == "1.3.6.1.4.1.11591.4.11" {
		var p scryptParams
		unmarshal(params.KDF.Params.FullBytes, &p)
		out.salt, out.cost = p.Salt, fmt.Sprintf("scrypt N=%d r=%d p=%d", p.N, p.R, p.P)
		key, err = xscrypt.Key([]byte(passphrase), p.Salt, p.N, p.R, p.P, 32)
	} else {
		wantOID(params.KDF.ID, "1.2.840.113549.1.5.12")
		var p pbkdf2Params
		unmarshal(params.KDF.Params.FullBytes, &p)
		h, name := sha256.New, "pbkdf2"
		if p.PRF.Algorithm.String() == "1.2.840.113549.2.11" {
			h, name = sha512.New, "pbkdf2-sha512"
		} else {
			wantOID(p.PRF.Algorithm, "1.2.840.113549.2.9")
		}
		if !bytes.Equal(p.PRF.Parameters.FullBytes, []byte{5, 0}) {
			t.Error("the PRF's parameters are not NULL")
		}
		out.salt, out.cost = p.Salt, fmt.Sprintf("%s %d", name, p.Iter)
		key, err = pbkdf2.Key(h, passphrase, p.Salt, p.Iter, 32)
	}
	if err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Data) == 0 || len(f.Data)%16 != 0 || len(out.iv) != 16 || len(out.salt) != 16 {
		t.Fatal("the ciphertext, the IV or the salt has the wrong length")
	}
	out.plain = make([]byte, len(f.Data))
	cipher.NewCBCDecrypter(blk, out.iv).CryptBlocks(out.plain, f.Data)
	return out
}

// TestMarshalPKCS8PrivateKey: the export of a key read from a file Go or
// openssl wrote is that file, byte for byte.
func TestMarshalPKCS8PrivateKey(t *testing.T) {
	for _, c := range pkcs8ExportCases(t) {
		t.Run(c.name, func(t *testing.T) {
			k := c.mustOpen(t, c.file, nil)
			buf, err := k.MarshalPKCS8PrivateKey()
			got := exportedFile(t, buf, err)
			// Line endings and wrapping are pem's; the fixtures are openssl's
			// base64 with the armour put back.
			want, _ := pem.Decode(c.file)
			if !bytes.Equal(got, pem.EncodeToMemory(want)) {
				t.Fatalf("got:\n%s\nwant:\n%s", got, pem.EncodeToMemory(want))
			}
		})
	}
}

// TestMarshalPKCS8PrivateKeyWithPassphrase checks the encrypted files as
// another program reads them: decrypted by the standard library each is the
// unencrypted export with PKCS#7 padding, the cost is the documented one, and
// no two share a salt or an IV.
func TestMarshalPKCS8PrivateKeyWithPassphrase(t *testing.T) {
	_, _ = secmem.EnsureMemlockLimit(256 << 20) // scrypt's 16 MiB, in parallel
	pass := []byte(testPassphrase)
	for _, c := range pkcs8ExportCases(t) {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			k := c.mustOpen(t, c.file, nil)
			seed := exportedSeed(t, k)
			block, _ := pem.Decode(c.file)
			pad := 16 - len(block.Bytes)%16
			plain := append(bytes.Clone(block.Bytes), bytes.Repeat([]byte{byte(pad)}, pad)...)
			used := map[string]bool{string(make([]byte, 16)): true} // as if never filled
			for _, call := range []struct {
				cost    string
				marshal func() (*secmem.SecureBuffer, error)
			}{
				{"pbkdf2 600000", func() (*secmem.SecureBuffer, error) { return k.MarshalPKCS8PrivateKeyWithPassphrase(pass) }},
				{"pbkdf2 600000", func() (*secmem.SecureBuffer, error) {
					return k.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, PKCS8PassphraseParams{KDF: PKCS8PBKDF2})
				}},
				{"pbkdf2-sha512 220000", func() (*secmem.SecureBuffer, error) {
					return k.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, PKCS8PassphraseParams{KDF: PKCS8PBKDF2SHA512})
				}},
				{"scrypt N=16384 r=8 p=5", func() (*secmem.SecureBuffer, error) {
					return k.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, PKCS8PassphraseParams{KDF: PKCS8Scrypt})
				}},
			} {
				buf, err := call.marshal()
				file := exportedFile(t, buf, err)
				f := decryptWithStdlib(t, file, testPassphrase)
				if !bytes.Equal(f.plain, plain) {
					t.Fatal("the file does not decrypt to the unencrypted export and its padding")
				}
				if f.cost != call.cost {
					t.Errorf("%s, want %s", f.cost, call.cost)
				}
				for _, v := range [][]byte{f.salt, f.iv} {
					if used[string(v)] {
						t.Error("a salt or an IV was used before, or never filled")
					}
					used[string(v)] = true
				}
				if !bytes.Equal(exportedSeed(t, c.mustOpen(t, file, pass)), seed) {
					t.Fatal("the file opens as another key")
				}
			}
		})
	}
}

// TestMarshalPBES2_MatchesOpenSSL writes the key in a file of openssl's again,
// with the salt and IV openssl drew, and gets openssl's file, byte for byte. The
// files have the costs PKCS8PBKDF2 and PKCS8PBKDF2SHA512 name.
func TestMarshalPBES2_MatchesOpenSSL(t *testing.T) {
	for name, kdf := range map[string]PKCS8KDF{
		"ed25519-iter600k":                   PKCS8PBKDF2,
		"ed25519-aes256-cbc-sha512-iter220k": PKCS8PBKDF2SHA512,
	} {
		t.Run(name, func(t *testing.T) {
			file, raw, _ := pkcs8Fixture(t, name)
			theirs, err := readPBES2(raw)
			if err != nil {
				t.Fatal(err)
			}
			f, err := pbes2Export(PKCS8PassphraseParams{KDF: kdf}, theirs.salt, theirs.iv)
			if err != nil {
				t.Fatal(err)
			}
			if f.iter != theirs.iter || f.prf != theirs.prf || f.keyLen != theirs.keyLen {
				t.Fatalf("openssl's file has hash %d and %d iterations, KDF %d means %d and %d", theirs.prf, theirs.iter, kdf, f.prf, f.iter)
			}
			s, err := ParsePrivateKeyWithPassphrase(file, []byte(testPassphrase))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer s.Destroy()
			out, err := marshalPBES2(s.(*Ed25519Signer).seedBuf, nil, ed25519PKCS8, []byte(testPassphrase), f)
			if got := exportedFile(t, out, err); !bytes.Equal(got, file) {
				t.Errorf("got:\n%s\nopenssl wrote:\n%s", got, file)
			}
		})
	}
}

// TestPBES2Template_UnknownPRF: a PRF the template has no identifier for is an
// error, not a file that names another one.
func TestPBES2Template_UnknownPRF(t *testing.T) {
	if der, err := pbes2Template(pbes2File{prf: hashSHA384, iter: 1, salt: fipsBytes(16), iv: fipsBytes(16)}, 16); err == nil {
		t.Errorf("wrote %x", der)
	}
}

// TestMarshalPKCS8PrivateKey_Refusals: no key, no file, and no unencrypted file
// for a caller whose passphrase came out empty.
func TestMarshalPKCS8PrivateKey_Refusals(t *testing.T) {
	pass := []byte(testPassphrase)
	both := func(t *testing.T, k pkcs8Exporter, want error) {
		t.Helper()
		for i, call := range []func() (*secmem.SecureBuffer, error){
			k.MarshalPKCS8PrivateKey,
			func() (*secmem.SecureBuffer, error) { return k.MarshalPKCS8PrivateKeyWithPassphrase(pass) },
			func() (*secmem.SecureBuffer, error) {
				return k.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, PKCS8PassphraseParams{KDF: PKCS8Scrypt})
			},
		} {
			if buf, err := call(); buf != nil || !errors.Is(err, want) {
				t.Errorf("call %d: got %v, %v, want %v", i, buf, err, want)
			}
		}
	}
	for _, k := range []pkcs8Exporter{
		(*Ed25519Signer)(nil), new(Ed25519Signer), (*MLKEM768Key)(nil), new(MLKEM768Key), (*MLKEM1024Key)(nil), new(MLKEM1024Key),
		(*X25519Key)(nil), new(X25519Key),
	} {
		both(t, k, secmem.ErrDestroyed)
	}
	for _, c := range pkcs8ExportCases(t) {
		t.Run(c.name, func(t *testing.T) {
			k := c.mustOpen(t, c.file, nil)
			for _, empty := range [][]byte{nil, {}} {
				if buf, err := k.MarshalPKCS8PrivateKeyWithPassphrase(empty); buf != nil || err == nil || !strings.Contains(err.Error(), "empty passphrase") {
					t.Errorf("empty passphrase: %v, %v", buf, err)
				}
			}
			for _, kdf := range []PKCS8KDF{0, -1, PKCS8PBKDF2SHA512 + 1} {
				if buf, err := k.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, PKCS8PassphraseParams{KDF: kdf}); buf != nil || err == nil || !strings.Contains(err.Error(), "KDF") {
					t.Errorf("KDF %d: %v, %v", kdf, buf, err)
				}
			}
			_ = k.Destroy()
			both(t, k, secmem.ErrDestroyed)
		})
	}

	seedBuf := mustBuffer(t, fipsBytes(64))
	k, err := NewMLKEM768Key(seedBuf)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer k.Destroy()
	if err := seedBuf.Seal(); err != nil {
		t.Skipf("Seal: %v", err)
	}
	both(t, k, secmem.ErrSealed)
}

// TestMarshalPKCS8PrivateKey_FailuresReleaseBuffers: when the KDF's workspace
// cannot be locked the call fails with that error and keeps nothing.
func TestMarshalPKCS8PrivateKey_FailuresReleaseBuffers(t *testing.T) {
	c := pkcs8ExportCases(t)[0]
	k := c.mustOpen(t, c.file, nil)
	boom := errors.New("no memory to lock")
	orig := newScratchBuffer
	defer func() { newScratchBuffer = orig }()
	newScratchBuffer = func(bufferOptions, int) (*secmem.SecureBuffer, error) { return nil, boom }
	releasesBuffers(t, func() {
		for _, kdf := range []PKCS8KDF{PKCS8PBKDF2, PKCS8Scrypt, PKCS8PBKDF2SHA512} {
			if buf, err := k.MarshalPKCS8PrivateKeyWithPassphraseParams([]byte(testPassphrase), PKCS8PassphraseParams{KDF: kdf}); buf != nil || !errors.Is(err, boom) {
				t.Fatalf("got %v, %v", buf, err)
			}
		}
	})
}

// TestCBCEncrypt_MatchesCryptoCipher checks the in-place encryption against the
// standard library's.
func TestCBCEncrypt_MatchesCryptoCipher(t *testing.T) {
	blk, err := aes.NewCipher(fipsBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	iv := fipsBytes(16)
	for _, n := range []int{0, 16, 32, 48, 1024} {
		text := bytes.Repeat([]byte("a block of text."), n/16)
		want := make([]byte, n)
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(want, text)
		cbcEncrypt(blk, iv, text)
		if !bytes.Equal(text, want) || !slices.Equal(iv, fipsBytes(16)) {
			t.Fatalf("%d bytes: differs from cipher.NewCBCEncrypter, or changed the IV", n)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("cbcEncrypt accepted a partial block")
		}
	}()
	cbcEncrypt(blk, iv, make([]byte, 17))
}

// TestMarshalPKCS8PrivateKey_TruncatedBuffer: a caller who kept the buffer a
// constructor took can still Truncate it. No file is written then: it would be
// well-formed around a key nothing opens.
func TestMarshalPKCS8PrivateKey_TruncatedBuffer(t *testing.T) {
	pass := []byte(testPassphrase)
	for name, tc := range map[string]struct {
		size int
		open func(buf *secmem.SecureBuffer) (pkcs8Exporter, error)
		want error
	}{
		"Ed25519":    {32, func(b *secmem.SecureBuffer) (pkcs8Exporter, error) { return NewEd25519Signer(b) }, ErrBadSeedLength},
		"X25519":     {32, func(b *secmem.SecureBuffer) (pkcs8Exporter, error) { return NewX25519Key(b) }, ErrBadScalarLength},
		"ML-KEM-768": {64, func(b *secmem.SecureBuffer) (pkcs8Exporter, error) { return NewMLKEM768Key(b) }, ErrBadSeedLength},
	} {
		t.Run(name, func(t *testing.T) {
			buf, err := secmem.NewBuffer(fipsBytes(tc.size))
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			k, err := tc.open(buf)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer k.Destroy()
			if err := buf.Truncate(tc.size - 1); err != nil {
				t.Fatal(err)
			}
			if out, err := k.MarshalPKCS8PrivateKey(); out != nil || !errors.Is(err, tc.want) {
				t.Errorf("unencrypted: %v, %v", out, err)
			}
			if out, err := k.MarshalPKCS8PrivateKeyWithPassphrase(pass); out != nil || !errors.Is(err, tc.want) {
				t.Errorf("encrypted: %v, %v", out, err)
			}
		})
	}
}
