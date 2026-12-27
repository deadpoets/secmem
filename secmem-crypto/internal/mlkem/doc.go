// Package mlkem is ML-KEM-768 and ML-KEM-1024 key expansion and decapsulation
// (FIPS 203, ML-KEM.KeyGen_internal and ML-KEM.Decaps_internal) from the Go
// standard library's crypto/internal/fips140/mlkem, keeping every secret in
// memory the caller can wipe. It does not encapsulate.
//
// # Why a copy
//
// crypto/mlkem recovers the encapsulated message during decapsulation and
// returns it from an unexported function as a heap slice. With the public
// key it gives that ciphertext's shared key. Nothing outside the standard
// library can reach the slice to wipe it, so on a build without
// GOEXPERIMENT=runtimesecret it stayed in freed heap memory until the
// allocator reused it. Here it is on the stack, and nothing in this package
// allocates, in a build with inlining on (the default; see docs/protection.md).
//
// # What changed relative to upstream
//
//   - pkeDecrypt appends the message to a slice its caller passes, and
//     kemDecaps passes one backed by a local array. Upstream appends to nil.
//   - kemDecaps writes the shared key to an array the caller passes,
//     instead of returning a new slice.
//   - kemKeyGen encodes the public key into a local array to hash it,
//     instead of allocating one.
//   - DecapsulationKey does not keep d, the half of the seed only upstream's
//     Bytes method reads.
//   - The FIPS module's bookkeeping is gone: service indicators, the power-on
//     self-test, the pairwise consistency test upstream runs on a generated key
//     in FIPS mode, and the hook that lets a test see the rejection outcome.
//   - SHA-3 and SHAKE come from crypto/sha3 through the shims in shims.go,
//     since crypto/internal/fips140/sha3 is not importable. It is the same
//     code.
//   - Encapsulation and parsing of encoded keys are left out. expanded.go, which is
//     not from upstream, compares a key with its FIPS 203 encoding instead.
//
// The same changes are made to both parameter sets: mlkem768.go, and
// mlkem1024.go, where upstream generates each name with a 1024 suffix.
//
// The computation is unchanged. secmem-crypto's
// TestMLKEM_MatchesStandardLibrary compares it with the standard
// library's, implicit rejection included.
//
// The code was copied from go1.27, where it is identical to go1.26's;
// upstream_identity_test.go fails when a Go release changes a function copied
// verbatim or one listed above as modified, and also when a modified function
// here differs from upstream's by anything but the substitutions it lists.
// forks.json records the versions. The copy is not a
// distribution of Go and does not use the Go name or the Go Authors' names to
// endorse this project.
package mlkem
