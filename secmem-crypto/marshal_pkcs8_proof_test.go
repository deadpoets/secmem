//go:build !race && !asan

package secmemcrypto

import (
	"maps"
	"testing"
)

// TestDecapsulationKeyFiles_AllocateNoSecret is
// TestParsePrivateKeyWithPassphrase_AllocatesOnlyTheAESBlock for ML-KEM files.
func TestDecapsulationKeyFiles_AllocateNoSecret(t *testing.T) {
	files := maps.Clone(passphrasePathFiles)
	files["parse_mlkem.go"] = true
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

// TestMarshalPKCS8PrivateKey_AllocatesNoSecret is the same proof for the
// exports. pkcs8_template.go is not among the files: what it builds is public,
// and marshal_pkcs8.go puts the seed into locked memory only.
func TestMarshalPKCS8PrivateKey_AllocatesNoSecret(t *testing.T) {
	files := maps.Clone(passphrasePathFiles)
	files["marshal_pkcs8.go"], files["marshal_pkcs8_mldsa.go"] = true, true
	salt, iv := fipsBytes(pkcs8SaltLen), fipsBytes(16)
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
		t.Run(c.name+"/encrypted", func(t *testing.T) {
			proveNoOwnedAllocations(t, files, passphrasePathAllowed, func() {
				buf, err := c.marshal(k, []byte(testPassphrase), salt, iv, 1000)
				if err != nil {
					skipIfLockRefused(t, err)
					t.Fatal(err)
				}
				buf.Destroy()
			})
		})
	}
}
