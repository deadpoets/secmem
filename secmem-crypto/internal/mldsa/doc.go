// Package mldsa is ML-DSA key expansion (FIPS 204, ML-DSA.KeyGen_internal)
// from the Go standard library's crypto/internal/fips140/mldsa, writing the
// expanded key into memory the caller owns. It does not sign.
//
// # Why a copy
//
// crypto/mldsa.NewPrivateKey expands the seed into a heap object of its own,
// about 88 KiB holding the seed and every secret vector, then copies that
// object into the one it returns and drops it. Nothing outside the standard
// library can reach the first copy to wipe it, so on a build without
// GOEXPERIMENT=runtimesecret the whole key stayed in freed heap memory until
// the allocator reused it. ExpandInto writes to the destination directly and
// allocates nothing.
//
// Only key expansion is copied. Signing, where the side-channel and
// fault-handling care lies, stays the standard library's own code, run on the
// key this package lays out.
//
// # What changed relative to upstream
//
//   - ExpandInto and expandInto replace newPrivateKey: the key is the
//     caller's, not a new heap object. The computation is unchanged.
//   - SHAKE comes from crypto/sha3 through the shim in sha3.go, since
//     crypto/internal/fips140/sha3 is not importable. It is the same code.
//   - Everything signing and verification need is left out.
//
// expanded.go is not from the standard library: it compares a key with FIPS
// 204's private key encoding, for files that carry it beside the seed.
//
// PrivateKey must match the standard library's type in memory, because the
// caller hands the result to the standard library's Sign. secmem-crypto
// checks that in every process that builds a key, by expanding a fixed public
// seed both ways and comparing every byte, and refuses to build keys if they
// differ.
//
// The code was copied from go1.27; upstream_identity_test.go fails when a Go
// release changes a function copied verbatim, and forks.json records the
// versions. The copy is not a distribution of Go and does not use the Go name
// or the Go Authors' names to endorse this project.
package mldsa
