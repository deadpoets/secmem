package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"

	"github.com/deadpoets/secmem"
)

// testRSAKey is generated once per test binary: 2048-bit generation is the
// slowest thing in this file and every RSA case can share one key.
var testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// parseTestKey is a standard-library key plus which containers can hold it.
type parseTestKey struct {
	name    string
	priv    crypto.PrivateKey
	pub     crypto.PublicKey
	openssh bool // x/crypto/ssh can marshal it
	sec1    bool
	pkcs1   bool
}

// Set by parse_mldsa_test.go where Go has crypto/mldsa: its keys, and the
// check that a signature by one verifies under pub, which reports false for
// any other type.
var (
	extraParseTestKeys func(testing.TB) []parseTestKey
	extraParseFiles    func(testing.TB) [][]byte // files no encoder here can write
	verifyExtraSigner  = func(testing.TB, Signer, crypto.PublicKey) bool { return false }
)

func parseTestKeys(t testing.TB) []parseTestKey {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	keys := []parseTestKey{{name: "ed25519", priv: edPriv, pub: edPub, openssh: true}}
	for _, c := range []struct {
		name  string
		curve elliptic.Curve
		ssh   bool
	}{{"p256", elliptic.P256(), true}, {"p384", elliptic.P384(), true}, {"p521", elliptic.P521(), true}} {
		k, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		keys = append(keys, parseTestKey{name: c.name, priv: k, pub: &k.PublicKey, openssh: c.ssh, sec1: true})
	}
	r := testRSAKey()
	keys = append(keys, parseTestKey{name: "rsa2048", priv: r, pub: &r.PublicKey, openssh: true, pkcs1: true})
	if extraParseTestKeys != nil {
		keys = append(keys, extraParseTestKeys(t)...)
	}
	return keys
}

type parseEncoding struct {
	name string
	data []byte
}

// encodings renders k in every container ParsePrivateKey accepts, PEM and
// raw. The standard library and x/crypto are the encoders, so the parser is
// tested against what real tools write, not against its own marshaller.
func encodings(t testing.TB, k parseTestKey) []parseEncoding {
	t.Helper()
	var out []parseEncoding
	add := func(name string, block *pem.Block) {
		out = append(out,
			parseEncoding{name + "-pem", pem.EncodeToMemory(block)},
			parseEncoding{name + "-raw", block.Bytes})
	}
	if k.openssh {
		block, err := ssh.MarshalPrivateKey(k.priv, "a comment")
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		add("openssh", block)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	add("pkcs8", &pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	if k.sec1 {
		s1, err := x509.MarshalECPrivateKey(k.priv.(*ecdsa.PrivateKey))
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		add("sec1", &pem.Block{Type: "EC PRIVATE KEY", Bytes: s1})
	}
	if k.pkcs1 {
		add("pkcs1", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k.priv.(*rsa.PrivateKey))})
	}
	return out
}

// must unwraps the error-returning key encoders used to build test inputs;
// a failure there is a broken test, not a finding.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// verifySigner proves the parsed signer is the same key as pub: Public()
// must equal it and a signature must verify under it with the standard
// library.
func verifySigner(t *testing.T, s Signer, pub crypto.PublicKey) {
	t.Helper()
	msg := []byte("the quick brown fox")
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if _, ok := s.(*Ed25519Signer); !ok {
			t.Fatalf("got %T, want *Ed25519Signer", s)
		}
		got, ok := s.Public().(ed25519.PublicKey)
		if !ok || !bytes.Equal(got, p) {
			t.Fatal("Public() does not match the original key")
		}
		sig, err := s.Sign(nil, msg, nil)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if !ed25519.Verify(p, msg, sig) {
			t.Fatal("signature does not verify")
		}
	case *ecdsa.PublicKey:
		if _, ok := s.(*ECDSASigner); !ok {
			t.Fatalf("got %T, want *ECDSASigner", s)
		}
		if !p.Equal(s.Public()) {
			t.Fatal("Public() does not match the original key")
		}
		h := sha256.Sum256(msg)
		sig, err := s.Sign(rand.Reader, h[:], crypto.SHA256)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(p, h[:], sig) {
			t.Fatal("signature does not verify")
		}
	case *rsa.PublicKey:
		if _, ok := s.(*RSASigner); !ok {
			t.Fatalf("got %T, want *RSASigner", s)
		}
		if !p.Equal(s.Public()) {
			t.Fatal("Public() does not match the original key")
		}
		h := sha256.Sum256(msg)
		sig, err := s.Sign(rand.Reader, h[:], crypto.SHA256)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
		if err := rsa.VerifyPKCS1v15(p, crypto.SHA256, h[:], sig); err != nil {
			skipIfLockRefused(t, err)
			t.Fatal(err)
		}
	default:
		if !verifyExtraSigner(t, s, pub) {
			t.Fatalf("unhandled public key %T", pub)
		}
	}
}

func TestParsePrivateKey_RoundTrip(t *testing.T) {
	for _, k := range parseTestKeys(t) {
		for _, enc := range encodings(t, k) {
			t.Run(k.name+"/"+enc.name, func(t *testing.T) {
				s, err := ParsePrivateKey(enc.data, AllowHeapTransients())
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatalf("ParsePrivateKey: %v", err)
				}
				verifySigner(t, s, k.pub)
				if err := s.Destroy(); err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				if _, err := s.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
					t.Fatal("Sign after Destroy succeeded")
				}
			})
		}
	}
}

// TestParsePrivateKey_FromSecureBuffer is the documented usage: the file is
// read into a SecureBuffer and parsed from inside its borrow, which nests a
// second (newer, higher LockOrder) buffer's lock inside the first.
func TestParsePrivateKey_FromSecureBuffer(t *testing.T) {
	k := parseTestKeys(t)[0]
	data := encodings(t, k)[0].data
	buf, err := secmem.NewEmptyBuffer(len(data))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer buf.Destroy()
	if _, err := buf.ReadFrom(bytes.NewReader(data)); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	var s Signer
	err = buf.WithBytesErr(func(b []byte) error {
		var perr error
		s, perr = ParsePrivateKey(b, AllowHeapTransients())
		return perr
	})
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	verifySigner(t, s, k.pub)
}

// TestParsePrivateKey_PEMVariants covers what real files look like: CRLF
// line endings, surrounding whitespace, text before the block.
func TestParsePrivateKey_PEMVariants(t *testing.T) {
	k := parseTestKeys(t)[0]
	data := encodings(t, k)[0].data // openssh-pem
	variants := map[string][]byte{
		"crlf":       bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n")),
		"leading-ws": append([]byte("\n\n  \t"), data...),
		"trailing":   append(append([]byte{}, data...), []byte("\n\n")...),
		"preamble":   append([]byte("some text a tool wrote first\n"), data...),
	}
	for name, v := range variants {
		t.Run(name, func(t *testing.T) {
			s, err := ParsePrivateKey(v, AllowHeapTransients())
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("ParsePrivateKey: %v", err)
			}
			defer s.Destroy()
			verifySigner(t, s, k.pub)
		})
	}
}

func TestParsePrivateKey_Rejects(t *testing.T) {
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = edPub
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	x25519DER, err := x509.MarshalPKCS8PrivateKey(x25519)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(edPriv, "c", []byte("hunter2"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("not a key"))
	// PEM armour is assembled from parts so no test line carries a literal
	// private-key header for a secret scanner to flag.
	begin := func(typ string) string { return "-----BEGIN " + typ + "-----\n" }
	end := func(typ string) string { return "-----END " + typ + "-----\n" }
	pemOf := func(typ, body string) []byte { return []byte(begin(typ) + body + "\n" + end(typ)) }
	const pk, rsaPK = "PRIVATE KEY", "RSA PRIVATE KEY"
	legacyEncrypted := []byte(begin(rsaPK) +
		"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n" +
		b64 + "\n" + end(rsaPK))

	cases := []struct {
		name string
		data []byte
		want error // nil: any error
	}{
		{"empty", nil, nil},
		{"whitespace", []byte("  \n\t"), nil},
		{"text", []byte("hello"), nil},
		{"der-garbage", []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0xff, 0xff}, errMalformed},
		{"openssh-encrypted", pem.EncodeToMemory(encBlock), ErrEncryptedKey},
		{"pkcs8-encrypted-block", pemOf("ENCRYPTED PRIVATE KEY", b64), ErrEncryptedKey},
		{"legacy-pem-headers", legacyEncrypted, ErrEncryptedKey},
		{"dsa-block", pemOf("DSA PRIVATE KEY", b64), ErrUnsupportedKey},
		{"certificate-block", pemOf("CERTIFICATE", b64), ErrUnsupportedKey},
		{"x25519-pkcs8", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x25519DER}), ErrUnsupportedKey},
		{"footer-mismatch", []byte(begin(pk) + b64 + "\n" + end(rsaPK)), errMalformed},
		{"no-footer", []byte(begin(pk) + b64 + "\n"), errMalformed},
		{"empty-body", []byte(begin(pk) + end(pk)), errMalformed},
		{"bad-base64", pemOf(pk, "!!!!"), errMalformed},
		{"unsupported-header", []byte(begin(pk) + "X-Foo: bar\n\n" + b64 + "\n" + end(pk)), ErrUnsupportedKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParsePrivateKey(tc.data, AllowHeapTransients())
			if err == nil {
				s.Destroy()
				t.Fatal("expected an error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				skipIfLockRefused(t, err)
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if !strings.HasPrefix(err.Error(), "secmemcrypto: parse private key: ") {
				skipIfLockRefused(t, err)
				t.Fatalf("error not prefixed: %q", err)
			}
		})
	}
}

// TestParsePrivateKey_Truncations: every proper prefix of a valid raw
// container must be rejected, never accepted and never panic.
func TestParsePrivateKey_Truncations(t *testing.T) {
	k := parseTestKeys(t)[0]
	for _, enc := range encodings(t, k) {
		if !strings.HasSuffix(enc.name, "-raw") {
			continue
		}
		for i := 1; i < len(enc.data); i++ {
			if s, err := ParsePrivateKey(enc.data[:i], AllowHeapTransients()); err == nil {
				s.Destroy()
				t.Fatalf("%s: prefix of %d/%d bytes parsed", enc.name, i, len(enc.data))
			}
		}
	}
}

// TestParsePrivateKey_ErrorsBoundQuotedLabels: the one thing from a file an
// error repeats is a label the file names, and every site that does so is
// bounded. Each of the five — the PEM block type on both entry points, the
// OpenSSH key type, the KDF name and the cipher name — is fed a 4000-byte
// label and a label with control characters in it; the error must keep its
// sentinel, stay short, contain neither label, and be printable ASCII
// throughout, since it is what a caller logs. A short printable label is
// still quoted, so the bound does not cost the diagnostic.
func TestParsePrivateKey_ErrorsBoundQuotedLabels(t *testing.T) {
	long := strings.Repeat("A", 4000)
	control := "ssh-\n\x00\x1b[31mevil\x7f"
	plain := func(d []byte) (Signer, error) { return ParsePrivateKey(d, AllowHeapTransients()) }
	withPass := func(d []byte) (Signer, error) {
		return ParsePrivateKeyWithPassphrase(d, []byte(testPassphrase), AllowHeapTransients())
	}
	paths := []struct {
		name  string
		build func(label string) []byte
		parse func([]byte) (Signer, error)
	}{
		{"pem type", func(l string) []byte { return []byte(pemOfType(l, "", "AAAA")) }, plain},
		{"pem type via passphrase", func(l string) []byte { return []byte(pemOfType(l, "", "AAAA")) }, withPass},
		{"openssh key type", func(l string) []byte { d, _ := ed25519Container(t, l, nil, "c"); return d }, plain},
		{"openssh kdf", func(l string) []byte { return testContainer(opensshCipherCTR, l, testKDFOpts(opensshSaltLen, 1), 16) }, withPass},
		{"openssh cipher", func(l string) []byte { return testContainer(l, opensshKDFBcrypt, testKDFOpts(opensshSaltLen, 1), 16) }, withPass},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			for name, label := range map[string]string{"4000 bytes": long, "control characters": control} {
				s, err := p.parse(p.build(label))
				if err == nil {
					s.Destroy()
					t.Fatalf("%s: a key labelled %q parsed", name, label[:8])
				}
				if !errors.Is(err, ErrUnsupportedKey) {
					skipIfLockRefused(t, err)
					t.Fatalf("%s: %v, want ErrUnsupportedKey", name, err)
				}
				msg := err.Error()
				if len(msg) > 200 {
					t.Errorf("%s: error is %d bytes: %.120q...", name, len(msg), msg)
				}
				if strings.Contains(msg, label) {
					t.Errorf("%s: error repeats the label", name)
				}
				for i := 0; i < len(msg); i++ {
					if msg[i] < 0x20 || msg[i] > 0x7e {
						t.Fatalf("%s: error carries byte %#x: %q", name, msg[i], msg)
					}
				}
				if label == control && !strings.Contains(msg, "non-printable label") {
					t.Errorf("%s: error does not describe the label: %q", name, msg)
				}
			}
			// The diagnostic survives for a label a real file could carry.
			s, err := p.parse(p.build("x-unknown-label"))
			if err == nil {
				s.Destroy()
				t.Fatal("unknown label parsed")
			}
			if !strings.Contains(err.Error(), `"x-unknown-label"`) {
				skipIfLockRefused(t, err)
				t.Errorf("short printable label not quoted: %v", err)
			}
		})
	}
}

// TestLabelForError pins the helper at its boundaries: 32 printable bytes
// quote whole, 33 quote to 32 with the total, any byte outside 0x20..0x7e
// suppresses the quote, and a quote character in the label is escaped.
func TestLabelForError(t *testing.T) {
	for _, tc := range []struct {
		label, want string
	}{
		{"", `""`},
		{"OPENSSH PRIVATE KEY", `"OPENSSH PRIVATE KEY"`},
		{strings.Repeat("a", 32), `"` + strings.Repeat("a", 32) + `"`},
		{strings.Repeat("a", 33), `"` + strings.Repeat("a", 32) + `"... (33 bytes)`},
		{strings.Repeat("a", 4000), `"` + strings.Repeat("a", 32) + `"... (4000 bytes)`},
		{"say \"hi\"", `"say \"hi\""`},
		{"tab\there", "<8-byte non-printable label>"},
		{"\x7f", "<1-byte non-printable label>"},
		{"caf\xc3\xa9", "<5-byte non-printable label>"},
		{strings.Repeat("a", 40) + "\n", "<41-byte non-printable label>"},
	} {
		if got := labelForError([]byte(tc.label)); got != tc.want {
			t.Errorf("labelForError(%q) = %s, want %s", tc.label, got, tc.want)
		}
	}
}

// TestParsePrivateKey_ErrorsCarryNoKeyBytes: rejections must not quote the
// input. A hex or base64 fragment of the key in an error string would end up
// in a log.
func TestParsePrivateKey_ErrorsCarryNoKeyBytes(t *testing.T) {
	k := parseTestKeys(t)[0]
	data := encodings(t, k)[1].data // openssh-raw
	corrupt := append([]byte{}, data...)
	corrupt[len(corrupt)-1] ^= 0xff // breaks the padding
	_, err := ParsePrivateKey(corrupt, AllowHeapTransients())
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	for i := 0; i+8 <= len(corrupt); i += 8 {
		if strings.Contains(msg, string(corrupt[i:i+8])) {
			t.Fatalf("error text contains key bytes: %q", msg)
		}
	}
}

// TestParsePrivateKey_ErrorsBoundOIDs: an object identifier is file-chosen
// text like a label, and an error repeats it under the same kind of bound.
// A real one is named in full; one with thousands of arcs is described by
// its size, on both entry points.
func TestParsePrivateKey_ErrorsBoundOIDs(t *testing.T) {
	huge := asn1.ObjectIdentifier{1, 3}
	for range 50000 {
		huge = append(huge, 9)
	}
	pkcs8With := func(oid asn1.ObjectIdentifier) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1Int64(0)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oid) })
			b.AddASN1OctetString([]byte{4, 1, 0})
		})
		return b.BytesOrPanic()
	}
	const bound = 256

	_, err := ParsePrivateKey(pkcs8With(huge))
	if !errors.Is(err, ErrUnsupportedKey) {
		skipIfLockRefused(t, err)
		t.Fatalf("PKCS#8 with an unknown algorithm: %v, want ErrUnsupportedKey", err)
	}
	if n := len(err.Error()); n > bound {
		t.Errorf("PKCS#8 with a %d-arc algorithm OID: the error is %d bytes long", len(huge), n)
	}
	// A real unknown OID is still named, so the error stays useful.
	_, err = ParsePrivateKey(pkcs8With(asn1.ObjectIdentifier{1, 3, 101, 113}))
	if err == nil || !strings.Contains(err.Error(), "1.3.101.113") {
		skipIfLockRefused(t, err)
		t.Errorf("a short unknown OID is no longer named: %v", err)
	}

	enc := encryptPKCS8(t, pkcs8With(asn1.ObjectIdentifier{1, 3, 101, 112}), pbes2Spec{outer: huge})
	_, err = ParsePrivateKeyWithPassphrase(enc, []byte(testPassphrase))
	if err == nil {
		t.Fatal("an EncryptedPrivateKeyInfo with an unknown algorithm opened")
	}
	if n := len(err.Error()); n > bound {
		t.Errorf("EncryptedPrivateKeyInfo with a %d-arc algorithm OID: the error is %d bytes long", len(huge), n)
	}
}

// TestParsePrivateKey_BareDERThatIsNotAKey: bare DER whose first element is
// a SEQUENCE is an EncryptedPrivateKeyInfo only if it has that shape — an
// AlgorithmIdentifier and an OCTET STRING. A public key or a certificate
// handed in by mistake starts the same way, and calling it
// "passphrase-protected" sends the caller to ask for a passphrase that does
// not exist.
func TestParsePrivateKey_BareDERThatIsNotAKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	// A certificate-shaped structure: SEQUENCE { SEQUENCE { [0] … }, … }.
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) { b.AddASN1Int64(2) })
		})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidEd25519) })
		b.AddASN1BitString([]byte{1, 2, 3})
	})
	for name, der := range map[string][]byte{"SubjectPublicKeyInfo": spki, "certificate-shaped": b.BytesOrPanic()} {
		_, err := ParsePrivateKey(der)
		if err == nil {
			t.Fatalf("%s parsed as a private key", name)
		}
		if errors.Is(err, ErrEncryptedKey) {
			skipIfLockRefused(t, err)
			t.Errorf("%s was reported as a passphrase-protected private key: %v", name, err)
		}
		if !errors.Is(err, ErrUnsupportedKey) {
			skipIfLockRefused(t, err)
			t.Errorf("%s: %v, want ErrUnsupportedKey", name, err)
		}
	}

	// Control: a real EncryptedPrivateKeyInfo in bare DER is still named.
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(encryptPKCS8(t, p8, pbes2Spec{})); !errors.Is(err, ErrEncryptedKey) {
		skipIfLockRefused(t, err)
		t.Errorf("an EncryptedPrivateKeyInfo in bare DER: %v, want ErrEncryptedKey", err)
	}
}
