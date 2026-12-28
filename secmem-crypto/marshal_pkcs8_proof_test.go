//go:build !race && !asan

package secmemcrypto

import (
	"maps"
	"testing"
)

// TestX25519KeyFiles_AllocateNoSecret and TestDecapsulationKeyFiles_AllocateNoSecret are
// TestParsePrivateKeyWithPassphrase_AllocatesOnlyTheAESBlock for the keys that do not sign.
func TestDecapsulationKeyFiles_AllocateNoSecret(t *testing.T) {
	files := maps.Clone(passphrasePathFiles)
	files["parse_mlkem.go"], files["parse_pkcs8files.go"] = true, true
	for _, name := range []string{"mlkem768-both", "mlkem768-seed", "mlkem1024-both", "mlkem1024-both-encrypted"} {
		pemBytes, raw := mlkemFixture(t, name)
		for form, data := range map[string][]byte{"pem": pemBytes, "raw": raw} {
			t.Run(name+"/"+form, func(t *testing.T) {
				proveNoOwnedAllocations(t, files, passphrasePathAllowed, func() {
					k, err := parseDecapsulation(name, data)
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					_ = k.Destroy()
				})
			})
		}
	}
}

func TestX25519KeyFiles_AllocateNoSecret(t *testing.T) {
	files := maps.Clone(passphrasePathFiles)
	files["parse_x25519.go"], files["parse_pkcs8files.go"] = true, true
	for _, name := range x25519Fixtures {
		pemBytes, raw := seedKeyFixture(t, "pkcs8-x25519", name)
		for form, data := range map[string][]byte{"pem": pemBytes, "raw": raw} {
			t.Run(name+"/"+form, func(t *testing.T) {
				proveNoOwnedAllocations(t, files, passphrasePathAllowed, func() {
					k, err := parseX25519(name, data)
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					_ = k.Destroy()
				})
			})
		}
	}
}

// TestMarshalPKCS8PrivateKey_AllocatesNoSecret is the same proof for the
// exports. pkcs8_template.go is not among the files: what it builds is public,
// and marshal_pkcs8.go puts the seed into locked memory only.
func TestMarshalPKCS8PrivateKey_AllocatesNoSecret(t *testing.T) {
	files := maps.Clone(passphrasePathFiles)
	files["marshal_pkcs8.go"], files["marshal_pkcs8_mldsa.go"] = true, true
	cheap := map[string]pbes2File{
		"pbkdf2":        {prf: hashSHA256, iter: 1000},
		"pbkdf2-sha512": {prf: hashSHA512, iter: 1000},
		"scrypt":        {scrypt: true, n: 1024, r: 8, p: 1},
	}
	for _, c := range pkcs8ExportCases(t) {
		k := c.mustOpen(t, c.file, nil)
		t.Run(c.name, func(t *testing.T) {
			proveNoOwnedAllocations(t, files, withoutAESAllowance(passphrasePathAllowed), func() {
				buf, err := k.MarshalPKCS8PrivateKey()
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				buf.Destroy()
			})
		})
		for kdf, f := range cheap {
			f.keyLen, f.salt, f.iv = 32, fipsBytes(pkcs8SaltLen), fipsBytes(16)
			t.Run(c.name+"/"+kdf, func(t *testing.T) {
				proveNoOwnedAllocations(t, files, passphrasePathAllowed, func() {
					buf, err := c.marshal(k, []byte(testPassphrase), f)
					if err != nil {
						skipIfLockRefused(t, err)
						t.Fatal(err)
					}
					buf.Destroy()
				})
			})
		}
	}
}
