//go:build go1.27 && !race && !asan

package secmemcrypto

import (
	"runtime"
	"testing"
)

// TestParsePrivateKey_MLDSABothAllocatesNoSecret is
// TestParsePrivateKey_ParserAllocatesNoSecret for the form the standard
// library cannot write: the seed with the expanded key.
func TestParsePrivateKey_MLDSABothAllocatesNoSecret(t *testing.T) {
	old := runtime.MemProfileRate
	runtime.MemProfileRate = 1
	t.Cleanup(func() { runtime.MemProfileRate = old })
	for _, name := range []string{"mldsa44-both", "mldsa65-both", "mldsa87-both"} {
		t.Run(name, func(t *testing.T) {
			pemBytes, raw := mldsaFixture(t, name)
			proveParserAllocatesNoSecret(t, pemBytes)
			proveParserAllocatesNoSecret(t, raw)
		})
	}
}
