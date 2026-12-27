package secmemcrypto

import (
	"encoding/asn1"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// What the tests of PKCS#8 key files share, mostly for the two built around a
// seed: ML-DSA's (RFC 9881) and ML-KEM's (RFC 9935).

// seedKeyFixture loads a file openssl wrote as PEM and as raw DER.
func seedKeyFixture(t testing.TB, dir, name string) (pemBytes, raw []byte) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", dir, name+".b64"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
	if err != nil {
		t.Fatal(err)
	}
	typ := pkcs8PEMType
	if strings.HasSuffix(name, "-encrypted") {
		typ = encryptedPKCS8PEMType
	}
	return pemArmour(typ, body), raw
}

// pkcs8Around assembles a PKCS#8 file around priv, the contents of the
// privateKey field, with pub as its v2 public key unless it is nil.
func pkcs8Around(oid asn1.ObjectIdentifier, priv, pub []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if pub == nil {
			b.AddASN1Int64(0)
		} else {
			b.AddASN1Int64(1)
		}
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oid) })
		b.AddASN1OctetString(priv)
		if pub != nil {
			b.AddASN1(cbasn1.Tag(1).ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddUint8(0)
				b.AddBytes(pub)
			})
		}
	})
	return b.BytesOrPanic()
}

// splitBothForm returns the seed and the expanded key of a file that has both.
func splitBothForm(t testing.TB, raw []byte) (seed, expanded []byte) {
	t.Helper()
	in := cryptobyte.String(raw)
	var seq, alg, priv, both, s, e cryptobyte.String
	var version int64
	if !in.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1Integer(&version) || !seq.ReadASN1(&alg, cbasn1.SEQUENCE) ||
		!seq.ReadASN1(&priv, cbasn1.OCTET_STRING) || !priv.ReadASN1(&both, cbasn1.SEQUENCE) ||
		!both.ReadASN1(&s, cbasn1.OCTET_STRING) || !both.ReadASN1(&e, cbasn1.OCTET_STRING) {
		t.Fatal("the fixture does not hold a seed and an expanded key")
	}
	return s, e
}

// bothForm and seedForm are two of the forms a privateKey field may take.
func bothForm(seed, expanded []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1OctetString(seed)
		b.AddASN1OctetString(expanded)
	})
	return b.BytesOrPanic()
}

func seedForm(seed []byte) []byte { return append([]byte{0x80, byte(len(seed))}, seed...) }

// releasesBuffers fails if the process has more memory locked after 20 runs of
// fn than before. Only Linux says how much that is.
func releasesBuffers(t *testing.T, fn func()) {
	t.Helper()
	if runtime.GOOS != "linux" {
		fn()
		return
	}
	locked := func() string {
		t.Helper()
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(string(status), "VmLck:")
		if !ok {
			t.Fatal("/proc/self/status has no VmLck line")
		}
		line, _, _ := strings.Cut(rest, "\n")
		return strings.TrimSpace(line)
	}
	fn() // whatever is set up once
	before := locked()
	for range 20 {
		fn()
	}
	if after := locked(); after != before {
		t.Errorf("%s locked after 20 more calls, %s before", after, before)
	}
}
