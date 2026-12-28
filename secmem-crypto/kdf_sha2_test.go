package secmemcrypto

import (
	"bytes"
	stdhkdf "crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"testing"

	"github.com/deadpoets/secmem"
)

// rfc4231 is RFC 4231 section 4, test cases 1 to 7, for the two hashes with a
// function of their own here besides SHA-256. Case 5's output is cut to 128 bits.
var rfc4231 = []struct{ name, key, data, sha384, sha512 string }{
	{"1", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "4869205468657265",
		"afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
		"87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"},
	{"2", "4a656665", "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
		"af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
		"164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"},
	{"3", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		"88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
		"fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"},
	{"4", "0102030405060708090a0b0c0d0e0f10111213141516171819", "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
		"3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
		"b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd"},
	{"5", "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "546573742057697468205472756e636174696f6e",
		"3abf34c3503b2a23a46efc619baef897",
		"415fad6271580a531d4179bc891d87a6"},
	{"6", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374", // gitleaks:allow — the RFC's test message, which contains the word "Key"
		"4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952", // gitleaks:allow — a published digest
		"80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"},
	{"7", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
		"6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
		"e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58"},
}

// hkdfSHA2Vectors is the inputs of RFC 5869's SHA-256 test cases with outputs
// from Go's crypto/hkdf: the RFC has none for these hashes. openssl kdf (3.5.5)
// computes the same.
var hkdfSHA2Vectors = []struct{ name, secret, salt, info, sha384, sha512 string }{
	{"1", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
		"9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5",
		"832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"},
	{"2", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf", "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		"484ca052b8cc724fd1c4ec64d57b4e818c7e25a8e0f4569ed72a6a05fe0649eebf69f8d5c832856bf4e4fbc17967d54975324a94987f7f41835817d8994fdbd6f4c09c5500dca24a56222fea53d8967a8b2e",
		"ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93"},
	{"3", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
		"c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c",
		"f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac"},
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHMACSHA384And512Into_RFC4231(t *testing.T) {
	t.Parallel()
	for _, v := range rfc4231 {
		key, data := unhex(t, v.key), unhex(t, v.data)
		for _, h := range []struct {
			name string
			mac  func(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error
			size int
			want string
		}{
			{"SHA-384", HMACSHA384Into, sha512.Size384, v.sha384},
			{"SHA-512", HMACSHA512Into, sha512.Size, v.sha512},
		} {
			out := mustEmpty(t, h.size)
			if err := h.mac(key, data, out); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("case %s, %s: %v", v.name, h.name, err)
			}
			want := unhex(t, h.want)
			if got := readBuf(t, out); !bytes.Equal(got[:len(want)], want) {
				t.Errorf("case %s, %s: %x, want %x", v.name, h.name, got, want)
			}
		}
	}
}

func TestHKDFSHA384And512Into_Vectors(t *testing.T) {
	t.Parallel()
	for _, v := range hkdfSHA2Vectors {
		secret, salt, info := unhex(t, v.secret), unhex(t, v.salt), unhex(t, v.info)
		for _, h := range []struct {
			name   string
			derive func(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error
			hash   func() hash.Hash
			want   string
		}{
			{"SHA-384", HKDFSHA384Into, sha512.New384, v.sha384},
			{"SHA-512", HKDFSHA512Into, sha512.New, v.sha512},
		} {
			want := unhex(t, h.want)
			std, err := stdhkdf.Key(h.hash, secret, salt, string(info), len(want))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(std, want) {
				t.Errorf("case %s, %s: crypto/hkdf gives %x, the vector is %x", v.name, h.name, std, want)
			}
			out := mustEmpty(t, len(want))
			if err := h.derive(secret, salt, info, out); err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("case %s, %s: %v", v.name, h.name, err)
			}
			if got := readBuf(t, out); !bytes.Equal(got, want) {
				t.Errorf("case %s, %s: %x, want %x", v.name, h.name, got, want)
			}
		}
	}
}

// TestSHA384And512Into_Limits: the documented output lengths, one past each, and
// buffers that cannot be written to.
func TestSHA384And512Into_Limits(t *testing.T) {
	t.Parallel()
	gone := mustEmpty(t, 48)
	if err := gone.Destroy(); err != nil {
		t.Fatal(err)
	}
	k := []byte("k")
	for _, h := range []struct {
		name          string
		macLen, hkMax int
		mac           func(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error
		derive        func(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error
	}{
		{"SHA-384", 48, 12240, HMACSHA384Into, HKDFSHA384Into},
		{"SHA-512", 64, 16320, HMACSHA512Into, HKDFSHA512Into},
	} {
		for _, n := range []int{h.macLen - 1, h.macLen, h.macLen + 1} {
			err := h.mac(k, nil, mustEmpty(t, n))
			skipIfLockRefused(t, err)
			if (err == nil) != (n == h.macLen) {
				t.Errorf("%s: HMAC into %d bytes: %v", h.name, n, err)
			}
		}
		for _, n := range []int{h.hkMax, h.hkMax + 1} {
			err := h.derive(k, nil, nil, mustEmpty(t, n))
			skipIfLockRefused(t, err)
			if (err == nil) != (n == h.hkMax) {
				t.Errorf("%s: HKDF into %d bytes: %v", h.name, n, err)
			}
		}
		if h.mac(k, nil, nil) == nil || h.derive(k, nil, nil, nil) == nil {
			t.Errorf("%s: a nil output buffer was accepted", h.name)
		}
		if err := h.derive(k, nil, nil, gone); !errors.Is(err, secmem.ErrDestroyed) {
			t.Errorf("%s: HKDF into a destroyed buffer: %v", h.name, err)
		}
		if err := h.mac(k, nil, gone); !errors.Is(err, secmem.ErrDestroyed) {
			t.Errorf("%s: HMAC into a destroyed buffer: %v", h.name, err)
		}
	}
}

// mustEmpty is a zeroed buffer that lives as long as the test.
func mustEmpty(t *testing.T, n int) *secmem.SecureBuffer {
	t.Helper()
	b, err := secmem.NewEmptyBuffer(n)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Destroy() })
	return b
}
