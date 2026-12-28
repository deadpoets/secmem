# Changelog: secmem-crypto

What changed in each release of `github.com/deadpoets/secmem/secmem-crypto`. The core
module it depends on has [its own changelog](https://github.com/deadpoets/secmem/blob/main/CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version is `0.x`, minor versions can break the API; breaking changes are
called out.

Dates are the day the release was tagged, in US Eastern time. Released entries are
not rewritten: a statement later found wrong has a line marked *Correction* below
it, with the date of the correction.

## Security fixes

The defects that could expose a secret, leave one unwiped, or act on the wrong
one. Take the newest release rather than the one in "Fixed in". "Before 0.10.0"
means every earlier release. Each range was checked on
2026-12-27 by reading or searching the code at the first and the last affected
tag and at the fixing one; most were not reproduced by running the old release. A
*legacy build* is one without `GOEXPERIMENT=runtimesecret`.

To see which version your program uses: `go list -m github.com/deadpoets/secmem/secmem-crypto`.

| Affected | Fixed in | What was wrong | Advisory |
|---|---|---|---|
| 0.1.0 to 0.13.0 | 0.14.0 | `Ed25519Signer.Sign` read the message twice. If another goroutine or process changed it in between, the signature, together with one over the original message, gave away the private key | |
| 0.6.0 to 0.13.0 | 0.14.0 | `ParsePrivateKey` opened an RSA PKCS#8 v2 file whose public half belongs to another key. The signer used the right public key | |
| 0.12.0 and before | 0.13.0 | `GenerateDicewarePassphrase` left the random bytes that chose each word on the heap, in builds without `GOEXPERIMENT=runtimesecret` | |
| 0.7.0 to 0.12.0 | 0.13.0 | `HMACInto` and `HKDFInto` could compute a wrong value, without an error, when given a hash constructor whose digest has input already absorbed. `sha256.New` and the like are not affected | |
| before 0.12.0 | 0.12.0 | Legacy builds: the core's [`Scrub` defect](https://github.com/deadpoets/secmem/blob/main/CHANGELOG.md#security-fixes), for every key type. A program that also requires core 0.8.3 has that part fixed. `Encapsulate` had the same defect on its own, and needs 0.12.0 | [GHSA-hrq3-3h3x-4236](https://github.com/deadpoets/secmem/security/advisories/GHSA-hrq3-3h3x-4236) |
| 0.8.0 to 0.9.0 | 0.10.0 | An error from a tampered PBES2 key file could contain bytes of the private key | [GHSA-wj7v-8x84-p8pp](https://github.com/deadpoets/secmem/security/advisories/GHSA-wj7v-8x84-p8pp) |
| before 0.10.0 | 0.10.0 | `RSASigner` built from PKCS#8 left a copy of the whole key on the heap for every signature | |
| 0.5.0 to 0.9.0 | 0.10.0 | `Argon2Workspace` put the password in ordinary heap memory for inputs over 4096 bytes, and wiped it afterwards | |
| 0.6.0 to 0.7.0 | 0.8.0 | An EC key file with a damaged public key field opened without the check against the private key | |
| before 0.7.0 | 0.7.0 | `MLKEM768Key` left its seed on the heap after every use | |
| before 0.7.0 | 0.7.0 | `Encapsulate` left the encryption randomness on the heap; with the public ciphertext it gives the shared key | |
| before 0.6.0 | 0.6.0 | `MarshalOpenSSHPrivateKey` left parts of the private key in heap memory | |
| before 0.4.0 | 0.4.0 | `HKDFInto` computed its key-equivalent intermediate value outside the `Scrub` window | |
| before 0.4.0 | 0.4.0 | `OpenInto` reported success, with the plaintext on the heap and the buffer unwritten, when an AEAD did not write in place | |

## [Unreleased]

### Changed

- **`ParsePrivateKey` refuses content it used to skip.** Parameters on an Ed25519
  key, which RFC 8410 forbids and Go and openssl refuse too, and anything after the
  curve in a PKCS#8 header or inside the two optional fields of a SEC 1 key, which
  openssl refuses. openssl, ssh-keygen and Go write none of this. Old Java software
  may have written Ed25519 keys with a NULL parameter; Go and openssl do not open
  those either. RSA parameters are still not looked at in an unencrypted file.
- **A key prints as `[REDACTED]`** through `fmt` and `log/slog`, by pointer and by
  value. The fields that showed before held no key bytes. `fmt` answers `%T` and `%p`
  itself.
- **The refusal of an ECDSA or RSA key first says to use an Ed25519 or ML-DSA key**,
  then names the build setting, then an HSM or KMS, and `AllowHeapTransients` last.
- **An error names the package once.** Errors that wrapped another of this module's
  errors repeated `secmemcrypto: `, up to three times. `errors.Is` and `errors.As`
  work as before; code that compares the text needs a change.

- **`HMACInto` and its forms named after a hash call the message `message`.** The
  parameter was called `info`, which is a word of HKDF. Calls do not change.

### Added

- **Every key type has `Capabilities`**, and so do the `Signer` and `DecapsulationKey`
  interfaces: which protections the memory that holds the key got, as
  `SecureBuffer.Capabilities` reports for a buffer. An `MLDSASigner` has two buffers
  and reports the weaker value of each field. It never waits for an operation in
  progress, and works on a sealed or destroyed key.
- **`HKDFSHA384Into`, `HKDFSHA512Into`, `HMACSHA384Into` and `HMACSHA512Into`**,
  beside the SHA-256 forms. They run in place, as `HKDFInto` and `HMACInto` over those
  hashes already did.
- **`PKCS8PBKDF2SHA512`**, a `PKCS8KDF` for the `Marshal…WithPassphraseParams`
  methods: PBKDF2-HMAC-SHA-512 at 220,000 iterations, OWASP's figure for that hash.
  The default is still PBKDF2-HMAC-SHA-256 at 600,000.

### Fixed

- **`Ed25519Signer.Sign` reads the message once.** It read the caller's slice twice,
  as `crypto/ed25519` does. If the message changed in between (a data race in the
  program, or memory another process can write), the signature together with an
  ordinary one over the original message gave away the private key. The message is
  now signed from one private copy, which is wiped before `Sign` returns.
- **The public key in an RSA PKCS#8 v2 file is checked.** `ParsePrivateKey` promises
  this for every file that carries one, and an RSA file with another key's public
  half opened. The signer always used the right public key. `NewRSASigner` does not
  look at the field, as before.
- **`Derive` on a nil or zero-value `Argon2Workspace` or `Argon2Pool` returns an error
  matching `ErrDestroyed`.** A zero-value pool waited for ever, and a nil one
  panicked.
- **`Destroy` on a nil or zero-value `Argon2Workspace` or `Argon2Pool` does nothing**,
  as on the other types. A nil one panicked, so `defer pool.Destroy()` before the
  error check hid the error, and a zero-value workspace blocked for ever.
- **`GenerateRSASigner` releases its buffer when it cannot wipe the standard library's
  copy of the key.** The key stayed in locked memory until the garbage collector
  found it. This needs a Go release whose RSA key layout the module does not know.

- **A buffer or key that `WipeAllSecrets` wiped still gives an error matching
  `secmem.ErrWiped`** with the core from v1.0.0-rc.7 on, where `IsDestroyed` is true
  for it. Without this change some calls would only match `secmem.ErrDestroyed`.

### Documentation

- `AsSSH` says that it takes ML-DSA keys, and under which algorithm names. It already
  did.
- **Every helper names its suite.** The documentation of each exported key type and
  function that uses an algorithm has a line starting with `Suite:`, which says
  whether the algorithm is in CNSA 2.0. The list and the reasons are in
  [docs/cnsa.md](https://github.com/deadpoets/secmem/blob/main/docs/cnsa.md).
  Nothing is removed, and Ed25519 and X25519 stay supported.
- **Two statements were wrong.** `GOFIPS140=certified` does not include ML-DSA with
  Go 1.27; ask for `GOFIPS140=v1.26.0`. And NIST IR 8547 does not name X25519.
- `Signer` says which key types work as a `crypto/tls` certificate key, on which Go
  versions, and what `Public` returns. The new example `ExampleEd25519Signer_tlsClient`
  builds the `tls.Certificate`, and a test runs a TLS 1.3 handshake for each type.
- The key types say who frees a key that a long-lived `tls.Config` holds.
- The README says which core each release requires and which one CI tests it with.

## [secmem-crypto/v0.13.0] - 2026-12-27

### Changed

- **Requires core v0.8.4**, up from v0.8.3, for its fix to `ReadFrom` and
  `NewBufferFromReader`: they accepted a key file cut short by a dropped
  connection.

- **Every key type has `Seal` and `Unseal`**, and so do the
  `Signer` and `DecapsulationKey` interfaces. Until now only `MLDSASigner` had
  them, so a key returned by `ParsePrivateKey` could not be sealed while idle.
  `Seal` waits for operations in progress; the public half keeps working; any
  other use returns an error wrapping `secmem.ErrSealed`. Sealing is for idle
  keys: a `Seal` and `Unseal` pair costs more than an Ed25519 signature.
- **Only this module can implement `Signer` and
  `DecapsulationKey`.** Both have an unexported method now, so a later minor
  release can add methods to them. **Breaking** for a type outside this module
  that implements one, such as a test fake: embed the interface in the struct
  and define the methods the test needs. The `Signer` documentation shows how.
- **`X25519Key` computes its public key once, at
  construction.** `PublicKey` no longer borrows the scalar, so it works while
  the key is sealed and after `Destroy`, as `Public` does on the signers. It
  returns an error only for a nil or zero-value key. Building a key costs about
  36 µs more, and `NewX25519Key` now refuses a sealed buffer with `ErrSealed`
  where it used to accept one. Unseal the buffer first.
- **`X25519Key.ConstantTimeEqual` returns `(bool, error)`**.
  It returned false for a destroyed or sealed key, which reads as "different
  key". **Breaking**: take the second result and check it.
- **Encrypted OpenSSH files are written with 24 bcrypt rounds**
  (`OpenSSHKDFRounds`), up from 16. This is what ssh-keygen has written since
  OpenSSH 9.4. Existing files still open, here and in OpenSSH, which reads
  the count from the file. Writing or opening one takes half as long again
  (about 80 to 120 ms on a 2025 desktop). To keep 16, pass
  `OpenSSHPassphraseParams{Rounds: 16}`.
- **The documentation says which constants may change in a
  minor release.** They are the costs written into key files
  (`OpenSSHKDFRounds`, `PKCS8KDFIterations`) and the limits on reading them
  (`MaxOpenSSHKDFRounds`, `MaxPBKDF2Iterations`, `MaxScryptMemory`,
  `MaxScryptWork`). Use the constants, not their values. The Argon2 defaults
  never change, because a derived key depends on them.

### Added

- **`ParsePrivateKey` and `ParsePrivateKeyWithPassphrase` open
  ML-DSA keys** from PKCS#8 files (RFC 9881), in builds made with Go 1.27 or
  later, and return an `*MLDSASigner`. The file must hold the seed: alone, as Go
  writes it, or with the expanded key, as `openssl genpkey` does by default and
  `crypto/x509` refuses. The two are compared in locked memory, and a file whose
  halves are different keys is refused. A file with only the expanded key is
  `ErrUnsupportedKey`. A program that switches on the returned type may now see
  one it did not before.
- **`ParseDecapsulationKey` and
  `ParseDecapsulationKeyWithPassphrase` open ML-KEM-768 and ML-KEM-1024 keys**
  from PKCS#8 files (RFC 9935), which `crypto/x509` does not read. The rules are
  those for ML-DSA above: the seed must be there, and an expanded key beside it
  must match. They return the new `DecapsulationKey` interface, holding an
  `*MLKEM768Key` or `*MLKEM1024Key`. In FIPS 140-3 mode they are refused without
  `AllowOutsideFIPSModule`, as those types are.
- **`ParseX25519Key` and `ParseX25519KeyWithPassphrase` open
  X25519 keys** from PKCS#8 files (RFC 8410), as openssl and Go write them. In
  FIPS 140-3 mode they are refused without `AllowOutsideFIPSModule`.
- **`MarshalPKCS8PrivateKey` and
  `MarshalPKCS8PrivateKeyWithPassphrase`** on `Ed25519Signer`, `X25519Key`,
  `MLDSASigner`, `MLKEM768Key` and `MLKEM1024Key` write a PKCS#8 PEM file into a
  buffer, ML-DSA and ML-KEM keys as the seed alone. The passphrase form is PBES2
  with PBKDF2-HMAC-SHA-256 at 600 000 iterations (`PKCS8KDFIterations`) and
  AES-256-CBC, which openssl opens. There is still no export for RSA and ECDSA.
- **`MarshalPKCS8PrivateKeyWithPassphraseParams`** on the same
  types can protect the file with scrypt instead (`PKCS8Scrypt`: N=16384, r=8,
  p=5), so that every guess at the passphrase costs 16 MiB. openssl opens it with
  its default limits. Writing or opening one locks a little over 16 MiB; where
  that is refused the call fails and does not use PBKDF2.

### Removed

- **`WipeEd25519Scalar`.** It put a type of
  `filippo.io/edwards25519` in this module's API. **Breaking**: a caller can do
  the same with `s.Set(edwards25519.NewScalar())`.

### Fixed

- **`GenerateDicewarePassphrase` left the random bytes that
  chose each word on the heap**, two per word, in builds without
  `GOEXPERIMENT=runtimesecret`. `crypto/rand.Int` reads them into a slice of its
  own. They are now read into the locked buffer and wiped with its tail; the same
  random bytes still give the same passphrase. Affected: every earlier release.
- **`HMACInto` and `HKDFInto` could return the wrong value
  without an error** when the hash constructor returned a digest with input
  already absorbed, such as a restored midstate. The digest was checked only the
  first time its type was seen, so after one ordinary call the absorbed input
  was ignored. Affected: 0.7.0 to 0.12.0. It is now checked on every call (0.05
  to 0.25 µs) and such a digest goes through `crypto/hmac`: right answer on a
  runtimesecret build or with `AllowHeapTransients`, `ErrHeapTransients`
  otherwise. Callers passing `sha256.New` and the like are not affected. Others
  should recompute what they stored.

## [secmem-crypto/v0.12.0] - 2026-12-26

Post-quantum keys, and a fix every program on a build without
`GOEXPERIMENT=runtimesecret` should take. Minor, with breaking changes:
`Encapsulate` is renamed, weak RSA and ECDSA keys are refused, and code outside
Go's FIPS 140-3 module is refused in FIPS mode. Requires core v0.8.3, and builds
against v1.0.0-rc.5 as well.

### Added

- **`MLDSASigner`, an ML-DSA (FIPS 204) signer** for ML-DSA-44, -65 and -87
  (`GenerateMLDSASigner`, `NewMLDSASigner`), a `crypto.Signer` and
  `crypto.MessageSigner` that satisfies the package's `Signer`. The 32-byte seed
  is the stored form, lent by `WithSeed`. The expanded key is built directly in
  a second locked buffer and the standard library's own hedged `Sign` runs on it
  there; `Seal` and `Unseal` cover both buffers. It puts no key material on the
  heap, so it needs no `AllowHeapTransients`: key expansion is a copy of the
  standard library's (`internal/mldsa`, checked against it before the first key
  is built), because the original drops a heap copy nothing can wipe, and
  signing runs on a stack the collector does not move and wipes the 96 KiB below
  it. Deterministic signing is not offered. Go 1.27 or later only: the module's
  `go` directive stays at 1.26, where the type does not exist.
- **`MLKEM1024Key`, an ML-KEM-1024 (FIPS 203) decapsulation key**
  (`GenerateMLKEM1024Key`, `NewMLKEM1024Key`), and `Encapsulate1024` for the
  sender. It has `MLKEM768Key`'s methods and leaves nothing on the heap, so it
  needs no `AllowHeapTransients`. The standard library leaves each ciphertext's
  recovered message in a heap slice nothing can wipe, so decapsulation runs on a
  copy of its code that keeps the message on the stack (`internal/mlkem`, pinned
  to the original and compared with it). That copy is outside Go's FIPS 140-3
  module, so it is refused in FIPS mode (below); where a validated module must
  decapsulate, use `crypto/mlkem` in a `GOFIPS140` build.

### Changed

- **`Encapsulate` is now `Encapsulate768`** (breaking), so that neither
  parameter set is the unnamed default beside `Encapsulate1024`. Rename the
  call; nothing else about it changed.
- **What runs outside Go's FIPS 140-3 module is refused in FIPS mode** (breaking
  for a program run with `GODEBUG=fips140=on` or `only`, or built with
  `GOFIPS140`; nothing changes for any other). These return the new
  `ErrFIPSMode`: every constructor and generator of `Ed25519Signer`,
  `X25519Key`, `MLKEM768Key`, `MLKEM1024Key` and `MLDSASigner`;
  `ParsePrivateKey` for an Ed25519 file and `ParsePrivateKeyWithPassphrase` for
  any; `HMACInto`, `HKDFInto` and their SHA-256 forms; Argon2 and
  `BcryptPBKDFInto`. They ran silently before, and Go cannot report code outside
  the standard library. The new option `AllowOutsideFIPSModule` lifts the
  refusal where validation is not needed.
- **`Argon2Into`, `Argon2IntoContext`, `Argon2IDKeyInto` and `Argon2DeriveInto`
  take `...Option`**, for that option. Existing calls compile unchanged; a
  variable or interface holding the old function type does not.
- **`MLKEM768Key` leaves nothing on the heap either, and is no longer refused.**
  It runs on the same copy of the standard library's code as `MLKEM1024Key`, so
  the message each decapsulation recovers, which gives that ciphertext's shared
  key, stays on a stack that is wiped. `GenerateMLKEM768Key` and
  `NewMLKEM768Key` never return `ErrHeapTransients`; `AllowHeapTransients` is
  accepted and does nothing. Keys, ciphertexts and seeds are unchanged. **Its
  decapsulation is now outside Go's FIPS 140-3 module**, so it is refused in
  FIPS mode (above): a program that needs a validated module to decapsulate must
  move to `crypto/mlkem` in a `GOFIPS140` build. On Windows a decapsulation
  takes about 86 µs where it took 77, and makes under 2 KB of garbage where it
  made 9.
- **`golang.org/x/crypto` moves to v0.62.0.** Upstream did not change the forked
  packages between v0.59.0 and v0.62.0; `forks.json` records them unchanged
  through it.
- **RSA keys under 2048 bits and ECDSA on P-224 are refused** (breaking).
  Generating, wrapping or parsing one fails, with no option to allow it. The RSA
  constructors and the parsers return an error wrapping `ErrUnsupportedKey` and
  `ErrRetiredAlgorithm` (only the first for an encrypted PKCS#8 file); the ECDSA
  constructors return `ErrUnsupportedCurve`. An encrypted OpenSSH RSA file is
  refused from its cleartext public half, before the passphrase is used. Replace
  such a key; converting the file does not help.
- **Requires core v0.8.3** (was v0.8.1), for the `Scrub` fix below.

### Fixed

- **A garbage collection during an operation no longer leaves the key in freed
  stack memory on a legacy build.** It could move the goroutine to a smaller
  stack and free the old one unwiped, which left keys behind from Ed25519,
  X25519, HKDF, HMAC, Argon2 and key parsing. The fix is core v0.8.3's `Scrub`,
  which this release requires. `runtime/secret` builds were never affected.
- **`Encapsulate` (now `Encapsulate768`) could leave its message in freed memory
  on a legacy build**, in the same way. The message gives the shared key.
  Encapsulation now runs on a stack the collector does not move, as the ML-KEM
  keys and `MLDSASigner` do; on Windows it takes about 57 µs where it took 46.
  `runtime/secret` builds were never affected.

## [secmem-crypto/v0.11.0] - 2026-11-22

Argon2 derivations can be cancelled. Minor: exported API was added; nothing
existing changed. Still requires core v0.8.1, and builds against v1.0.0-rc.3
as well.

### Added

- **Argon2 that can be cancelled.**
  `Argon2Pool.DeriveContext`, `Argon2Workspace.DeriveContext` and
  `Argon2IntoContext` take a `context.Context`. A call waiting for a busy
  workspace or an empty pool returns as soon as the context ends, which is
  where a login queue spends its time once the client has gone. A derivation
  already running is abandoned at the next slice boundary, four per pass, so
  at most 1/(4·Time) of its work later; a slice in progress is never
  interrupted. On cancellation the error wraps the context's, the output
  buffer is untouched, and the workspace is wiped exactly as after a
  completed derivation. The existing functions are unchanged and derive the
  same bytes.

### Changed

- **`golang.org/x/sys` moves to v0.50.0.**
- **`golang.org/x/crypto` moves to v0.59.0.** Upstream did not change the
  forked packages between v0.58.0 and v0.59.0; `forks.json` records them
  unchanged through it.

## [secmem-crypto/v0.10.2] - 2026-11-14

Requires core v0.8.1, the first 0.8 release with the `memfd_secret` fix
above, so a build that takes this module can no longer resolve a core that
dies of `SIGBUS` on an over-budget allocation. No API or behaviour change of
its own. It builds against v1.0.0-rc.2 as well.

### Changed

- **Requires `github.com/deadpoets/secmem` v0.8.1** (was v0.8.0).
- **The module ships its own `LICENSE`.** A module zip holds only its own
  directory, so every earlier version was published without the licence text
  and pkg.go.dev could not treat it as redistributable. `NOTICE` gains the
  copyright line.
- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins.

## [secmem-crypto/v0.10.1] - 2026-10-22

Documentation corrections, and the toolchain and dependency moves. No API or
behaviour change. It still requires core v0.8.0, and builds against
v1.0.0-rc.1 as well.

### Changed

- **`go.mod` carries `toolchain go1.27.3`**, the release CI pins. A local
  `go` switches to it by itself; consumers ignore the line. CI moves to
  go1.27.3 and go1.26.10 (GO-2026-6809, `crypto/x509`, which this module
  reaches).
- **`secmem-crypto`: `golang.org/x/crypto` moves to v0.58.0.** It fixes nothing
  this module reaches; the forks' review against it is recorded in
  `forks.json`.
- **Documentation.** Every exported doc and the README were checked against
  the code: the KDF and AEAD helpers say what is on the heap and when it is
  wiped, the in-place writers state the ascending-`LockOrder` rule for nested
  borrows, `WithAESGCM` says its key stays borrowed while the callback runs,
  `ExampleArgon2Pool` keeps its passphrase in a `SecureBuffer`, and exported
  docs no longer name source files or unexported functions.

## [secmem-crypto/v0.10.0] - 2026-10-11

Fixes from the October stabilization review. The crypto half of the review's
two security findings is here: an error returned after decrypting a PBES2
file could be built from the decrypted plaintext, and a modified file opened
with the correct passphrase could have its key bytes printed in it; every
post-decryption refusal is now a fixed string (GHSA-wj7v-8x84-p8pp). The
Argon2 workspace no longer falls back to the heap for a long input, one RSA
size rule applies on every ingress route, and the reflective wipes refuse a
layout with a field they do not know. Minor, with incompatible signatures:
`BufferOptions` forwards core options to every buffer this module allocates,
and the eleven functions that allocate one gain a variadic `...Option`;
`ErrLowOrderPoint` is exported. The module requires core v0.8.0.

### Added

- **`secmem-crypto`: `ErrLowOrderPoint`**, wrapped by `X25519Key.SharedSecret`
  for a low-order peer key.

### Changed

- **`secmem-crypto`: requires core v0.8.0.** The floor rises with the release
  it ships beside; `examples/go.mod` carries the same line.

- **`secmem-crypto`: `BufferOptions` forwards core options to every buffer
  the module allocates, and every allocating function takes `...Option`.**
  Until now a platform that needs `secmem.WithInsecureFallback` could only
  get `ErrNoSecureMemory` from this module. `BufferOptions(opts
  ...secmem.Option)` reaches every `SecureBuffer` a call allocates, and a key
  keeps the options it was built with for the buffers its methods return
  later. Eleven functions gained a trailing `...Option`:
  `GenerateEd25519Signer`, `NewEd25519Signer`, `GenerateX25519Key`,
  `NewX25519Key`, `NewArgon2Workspace`, `NewArgon2Pool`, `Encapsulate`,
  `GenerateDicewarePassphrase`, `BcryptPBKDFInto`, `HMACSHA256Into` and
  `HKDFSHA256Into`. That is source-compatible for callers and a changed func
  type for anyone storing them as values. `X25519Key` is no longer comparable
  with `==`. Without the option the module is secure-memory-only, as before.

- **`secmem-crypto`: one RSA size rule on every route.** The modulus
  (16384-bit), prime (8192-bit) and public-exponent bounds applied only to
  OpenSSH files; a PKCS#1, PKCS#8 or encrypted PKCS#8 file with megabyte
  integers bought minutes of validation per parse. The lengths are now read
  from the DER in place inside `NewRSASigner`. `NewRSASigner` on such DER, a
  key with more than five primes, and `GenerateRSASigner` over 16384 bits are
  refused.

- **`secmem-crypto`: the package overview is `doc.go`**; file headers are no
  longer published as package documentation.

### Fixed

- **`secmem-crypto`: an error from a PBES2 file could be built from its
  decrypted plaintext.** After decryption, `ParsePrivateKeyWithPassphrase`
  passed the plain PKCS#8 parser's "unsupported algorithm" error through, and
  that error names the OID it read. AES-CBC is unauthenticated, so a modified
  file opened with the correct passphrase could make that OID span the key
  bytes and have them printed in the error. The two post-decryption refusals
  that are not the wrong-passphrase error (`ErrUnsupportedKey`,
  `ErrHeapTransients`) are now fixed strings; `errors.Is` is unchanged, the
  message text is not. The test that pinned the one-bit promise swept only
  ciphertext bytes; the new one sweeps the IV and a block splice.

- **`secmem-crypto`: `Argon2Workspace` no longer falls back to the heap for
  long inputs.** An H0 input over 4096 bytes (password + salt + Secret +
  Data) was assembled in a Go heap buffer holding the password and Secret,
  wiped afterwards but pageable and dumpable meanwhile, which is the exposure
  the type exists to remove. H0 is now hashed a block at a time through the
  forked BLAKE2b compression function with its state in the workspace, so no
  input is assembled and none has a length limit. Output is unchanged. The
  workspace is 3,904 bytes smaller.

- **`secmem-crypto`: `RSASigner` built from PKCS#8 DER no longer copies the
  whole private key to the heap per signature.** `x509.ParsePKCS8PrivateKey`
  copies the wrapped RSAPrivateKey into a fresh slice that nothing wipes,
  twice at construction and once per `Sign`. The signer now parses that
  element where it lies in its buffer.

- **`secmem-crypto`: the reflective wipes account for every field.** The AES,
  AES-GCM, ML-KEM and RSA wipes zeroed the secret fields they knew by name
  and ignored the rest, so a toolchain that renamed the GHASH table or moved
  the FIPS-form RSA key would have left it unwiped with no error. Each now
  refuses a layout with a field it does not know, before the key is expanded.

- **`secmem-crypto`: `NewRSASigner` refuses a PKCS#8 key of another type
  without parsing it.** It used to ask `crypto/x509` what the structure held,
  putting that key on the heap to be refused; an ML-DSA key on go1.27 was
  dropped unwiped.

- **`secmem-crypto`: `MLKEM768Key.Decapsulate` documented correctly.** Only a
  wrong-length ciphertext errors; a tampered one yields a different key (FIPS
  203 implicit rejection), so key confirmation is the protocol's job.

- **`secmem-crypto`: `WithAESGCM` waits for a Seal or Open in flight on
  another goroutine before wiping the schedule**, instead of letting it
  finish under zeroed round keys, and on a destroyed key returns an error
  wrapping `secmem.ErrDestroyed` rather than a key-size error.

- **`secmem-crypto`: the in-place HMAC panics on an undersized scratch
  region** rather than returning the MAC of a truncated message (an internal
  invariant; no caller was wrong), and `HMACInto`/`HKDFInto` no longer take a
  pre-seeded hash constructor for the plain hash on first sight.

- **`secmem-crypto`: `X25519Key.PublicKey` and `SharedSecret` return
  `ErrBadScalarLength`** instead of panicking when the buffer was truncated
  through a retained reference.

- **`secmem-crypto`: parser errors bound the object identifiers they
  repeat** (16 arcs or 64 characters, else described by size), and
  `ParsePrivateKey` no longer calls a bare-DER public key or certificate
  "passphrase-protected"; it returns `ErrUnsupportedKey`.

- **`secmem-crypto`: `MarshalOpenSSHPrivateKey` PEM-encodes inside a Scrub
  window**; without a passphrase that pass reads the seed in clear.

## [secmem-crypto/v0.9.0] - 2026-10-03

The passphrase ingress is complete: PKCS#8 files protected with scrypt open,
through a fork of the memory-hard step laid over locked memory with the
in-place PBKDF2 either side of it, bounded by two new caps on the memory and
the work a file may name. And the forks this module carries — Argon2,
BLAKE2b, bcrypt_pbkdf, Blowfish, scrypt, the X25519 ladder — are now watched
against their upstreams by a record, a test and a weekly workflow, rather
than only documented. Minor: `MaxScryptMemory` and `MaxScryptWork` are added.
The core floor is unchanged at v0.7.0.

### Added

- **`secmem-crypto`: `ParsePrivateKeyWithPassphrase` opens PKCS#8 files
  protected with scrypt.** `openssl pkcs8 -topk8 -scrypt` files — PBES2 with
  the scrypt KDF of RFC 7914, the one KDF the parser still refused — now
  open, under the same standard as the PBKDF2 ones: the passphrase, every
  intermediate and the derived key in locked memory only, all of it wiped
  before the call returns, and nothing on the heap but the AES Block.
  `x/crypto/scrypt` cannot do that — it allocates the array scrypt exists to
  fill (16 MiB at openssl's defaults) and its PBKDF2 state on the heap and
  clears nothing — so the memory-hard step is a fork, `internal/scrypt`
  (x/crypto v0.57.0; registered in `forks.json` and watched like the others),
  laid over a `SecureBuffer`, with this module's in-place PBKDF2 either side
  of it. p > 1 runs in sequence, as upstream does.

  A scrypt file names its own cost, so two caps are decided before anything
  is derived or locked, and both are new exported constants (a minor bump):
  **`MaxScryptMemory`** (64 MiB) bounds the working set, 128·r·(N + 2·p + 2)
  bytes, and **`MaxScryptWork`** (N·r·p ≤ 2²²) bounds the time, which the
  memory cap alone does not — p costs almost no memory: about 0.7 s for a
  file at the work cap, and a little over 2 s for the slowest parameters the
  two admit together. A file over either is `ErrUnsupportedKey`, not
  `ErrRetiredAlgorithm`. Parameters scrypt is not defined for (N not a power
  of two above 1, or not below 2^(128·r/8)) are malformed.

  **What a caller has to know:** the working set is locked for the parse, so
  opening such a file needs that much lock budget — 16 MiB for an openssl
  default file, which is over Windows' default quota. Raise it with
  `secmem.EnsureMemlockLimit`; without it the call fails with the platform's
  error, before the derivation, and not as a wrong passphrase. `ADOPTION.md`
  has the sizing.

  Pinned by RFC 7914's vectors for each piece and the whole, a differential
  against `x/crypto/scrypt`, five files a real openssl wrote (and the RFC's
  own 1 GiB example, refused), the heap proof, and a residue-scan scenario
  (`ParsePrivateKeyWithPassphrase/Ed25519-PKCS8-scrypt`).

- **`secmem-crypto`: the forks are now watched, not just documented.**
  This module carries copies of x/crypto's `argon2`, `blake2b`,
  `bcrypt_pbkdf` and `blowfish`, the standard library's X25519 ladder and the
  EFF wordlist. Each fork's `upstream_identity_test.go` already failed when
  upstream changed a part documented as verbatim — but only for the x/crypto
  version the module happens to resolve, and only for the verbatim parts.
  Nothing noticed an upstream release that changed the code around them, and
  nothing could: a fork is not in the dependency graph `govulncheck` reads,
  so an advisory against x/crypto's `argon2` would never have been reported
  against this module.

  `forks.json` now records every copy with the version it was taken from and
  the newest release upstream is unchanged through; `forks_test.go` keeps that
  record in step with the tree and with the prose in `NOTICE` and each fork's
  `doc.go`, offline, in every CI run — it found one claim already missing on
  its first run. `internal/forkcheck` answers the maintenance question by
  diffing upstream *against itself* between the fork point and its newest
  release, so the output is empty in the steady state rather than the
  permanent noise of a fork-versus-upstream diff, and it queries the advisory
  database for the forked import paths at the fork point. A weekly **Fork
  Watch** workflow runs it, reports to one tracking issue rather than failing
  a check — an upstream release is not something a pull request can fix — and
  carries a canary job that runs the toolchain-coupled tests on the newest Go
  release, release candidates included, so a stdlib change is advance warning
  instead of a surprise on the day the pin moves.
  `CONTRIBUTING.md`, "Maintaining the forks", is the procedure.

  As of this change every fork is current: x/crypto is unchanged in all four
  copied packages between v0.56.0 and v0.57.0, and the X25519 ladder is
  text-identical from go1.26 through go1.27.

### Fixed

- **`secmem-crypto` documentation: the X25519 copy never said which Go
  release it came from.** `internal/x25519/x25519.go` and `NOTICE` named
  go1.26; `doc.go` claimed text identity with "the toolchain's own"
  `crypto/ecdh` without naming a version, so after the go1.27 pin the three
  together no longer said anything checkable. All three now state the release
  the copy was taken from and the one it is still identical under, which is
  the form `forks_test.go` enforces.

## [secmem-crypto/v0.8.0] - 2026-10-02

*Correction, 2026-12-27:* this release was tagged on 2026-10-03.

Every passphrase-protected key file the roadmap named opens. OpenSSH files
under every cipher ssh-keygen writes — AES-128 and AES-192 in both modes and
`chacha20-poly1305@openssh.com` — and PKCS#8 `ENCRYPTED PRIVATE KEY` files
under PBES2, through a PBKDF2 written over the in-place HMAC, with the scrypt
KDF and the AES-GCM schemes refused as unimplemented and PBES1, the PKCS#12
PBEs and PBES2 over DES, 3DES or RC2 refused as retired. The SEC 1 and PKCS#8
readers reject an element left behind by a damaged OPTIONAL tag, which had
skipped the EC public-key cross-check. The Windows residue scan stops measuring
the runtime's preemption spill. Minor: `MaxPBKDF2Iterations` is added, and the
core floor rises to v0.7.0.

### Added

- **`secmem-crypto`: PKCS#8 `ENCRYPTED PRIVATE KEY` files open.**
  `ParsePrivateKeyWithPassphrase` reads EncryptedPrivateKeyInfo under PBES2
  — what `openssl pkcs8 -topk8`, `openssl genpkey` and most tooling that
  exports a key from a PKCS#12 write, and the last unclaimed item on the
  ingress roadmap: an Ed25519 key in such a file was unopenable, and the
  workaround was to convert it with openssl, which puts the plaintext key
  on a disk. PBKDF2 is written here over the in-place HMAC, because
  `crypto/pbkdf2.Key` takes the passphrase as a string (an unwipeable heap
  copy) and returns a heap slice: the padded keys, the running blocks and
  the hash inputs live in a locked scratch for the call, and an iteration
  is two one-shot hashes with no per-call wiping. SHA-1 joins the in-place
  hash set for it — HMAC-SHA1 is the PRF the format defaults to, and the
  field is absent from such a file — but only by identifier: a caller's
  `sha1.New` is still not taken for a one-shot, so `HMACInto` and
  `HKDFInto` are unchanged. Supported: PBKDF2 under HMAC-SHA1 through
  HMAC-SHA-512/256, up to the exported `MaxPBKDF2Iterations` (2 000 000: a
  little over three times current guidance, one to two seconds on one
  core, refused above with `ErrUnsupportedKey` before any derivation), and
  aes-128/192/256-cbc, keyed to the scheme's length with the round keys
  wiped by reflection as on the OpenSSH path. Every refusal that needs no
  passphrase — structure, algorithms, parameters, the cap, the salt's form,
  the ciphertext's length — is decided before the KDF; after it the answer
  is one bit wrapping `IncorrectPasswordError`, as for OpenSSH's AES modes.
  The RSA/EC heap-transients gate can only run after decryption here, since
  PKCS#8 puts the algorithm inside the ciphertext; it still runs before any
  signer is built. Refused as unimplemented: the scrypt KDF and the
  AES-GCM schemes (OpenSSL cannot write the latter). Refused as retired,
  with `ErrRetiredAlgorithm` and the converting command from both entry
  points: PBES1, the PKCS#12 PBEs (the default `openssl pkcs8` wrote before
  1.1.0) and PBES2 over DES, 3DES or RC2. Fixtures are real: fourteen
  `openssl` and `ssh-keygen -m PKCS8` files under every PRF, key size and
  key type, plus six refused ones; RFC 6070 and RFC 7914 vectors and a
  differential against `crypto/pbkdf2` pin the KDF; the no-heap proof, a
  residue scenario and the fuzzer cover the path. `ParsePrivateKey` now
  names a bare-DER EncryptedPrivateKeyInfo as `ErrEncryptedKey`, as it did
  the PEM form, rather than as malformed.

  *Correction, 2026-12-27:* after decryption the answer was not one bit in 0.8.0
    and 0.9.0. Two other errors could be returned, and one of them could contain
  key bytes. Fixed in 0.10.0 (GHSA-wj7v-8x84-p8pp).

  *Correction, 2026-12-27:* a file at the `MaxPBKDF2Iterations` cap takes one to
  five seconds, depending on the hash.

- **`secmem-crypto`: OpenSSH files encrypted with
  `chacha20-poly1305@openssh.com` open.** ssh-keygen writes this one on
  request (`-Z`), and it was refused. It is not the IETF AEAD of RFC 8439
  that `x/crypto/chacha20poly1305` implements (the standard library exports
  no ChaCha20): the key is 64
  bytes (two ChaCha20 keys, the second of which encrypts packet lengths and
  so goes unused by a key file), it is the original ChaCha20 with a 64-bit
  counter and a 64-bit nonce rather than the 96-bit-nonce variant, the
  Poly1305 key is the keystream at counter 0 with the payload encrypted from
  counter 1, and the authenticator follows the private block in the
  container rather than sitting inside it. The core is written out here
  because `x/crypto/chacha20` takes only the IETF and XChaCha nonces, and
  because its cipher — wherever the compiler places it — holds the key and a
  keystream buffer that nothing exported clears; these state words, the
  keystream block and the Poly1305 key are stack locals wiped before return,
  pinned at zero allocations, and x/crypto's Poly1305 copies of r and s are
  left to the Scrub window and watched by the residue scan. The core is
  checked against RFC 8439's vector and differentially against
  `x/crypto/chacha20` over random keys, nonces and counters at lengths on
  and around the first block boundaries and at random lengths, with the
  carry between the counter words pinned separately; the end-to-end proof is
  two `ssh-keygen` fixtures — one whose private block is a multiple of 16 and
  one whose block is 8 mod 16, which only the cipher's own 8-byte block
  admits — and the residue scan runs the first as its own scenario and finds
  nothing for. A wrong
  passphrase fails at the authenticator rather than at the format's check
  integers, and returns the same `x509.IncorrectPasswordError`. Shown to
  fail with the two keys swapped and with the payload counter left at 0.

- **`secmem-crypto`: OpenSSH files encrypted with AES-128 or AES-192 open.**
  `ParsePrivateKeyWithPassphrase` read only the aes256 ciphers, so a file
  written with `ssh-keygen -Z aes128-ctr` (or aes192, or their CBC forms) was
  refused as unsupported. The key length is part of the format rather than a
  local choice — OpenSSH derives exactly key||IV from bcrypt_pbkdf, so a
  16-byte key means a 32-byte derivation, and a parser that always asked for
  48 bytes decrypts such a file to nothing that parses. The cipher's key
  length now drives the derivation. Fixtures from a real `ssh-keygen` cover
  aes128-ctr, aes192-ctr, aes128-cbc and aes192-cbc, and the fuzz corpus
  gains all four; shown to fail against a parser that assumes 32 bytes. The
  round-key wipe is now pinned for 16- and 24-byte schedules as well as
  32-byte ones. Writing is unchanged: this package still exports aes256-ctr
  only.

- **`secmem-crypto`: the key residue scan runs on Windows too.** The
  out-of-process proof was Linux-only, so the protection table's Windows
  column was an inference from "it runs the same Go code" rather than a
  measurement. The harness now splits into a shared part and per-OS halves:
  the Windows half suspends every thread of the victim to freeze it, reads it
  with `VirtualQueryEx` and `ReadProcessMemory`, and asks `QueryWorkingSetEx`,
  per page, whether the kernel has that page locked in physical memory — the
  kernel's answer, not the victim's, as `smaps` is on Linux. A control pins
  that answer (a `SecureBuffer` page must be reported locked and a heap page
  must not); without it the scan could call every page locked and find nothing
  anywhere, and it is shown to fail both ways. A new `test-residue-windows` CI
  job runs it against an empty skip allowlist. Test and CI only.

### Changed

- **`secmem-crypto`: requires core v0.7.0.** The floor rises with the release
  it ships beside; `examples/go.mod` carries the same line.

- **`secmem-crypto`: the Windows residue scan measures this module, not the
  runtime's preemption spill — which is now measured precisely.** A Windows
  scan failed once in CI and about once in a hundred local runs of the
  `X25519Key` scenario, finding two copies of the scalar outside locked memory
  that survived garbage collection and `Destroy`. It was not a leak in the
  library and not a flake in the scan: `Scrub` cannot block asynchronous
  preemption on Windows, and a preemption inside a window does not leave the
  whole saved register file where the window can burn it. The general-purpose
  registers go onto the goroutine's stack; the vector registers go to
  `asyncPreempt`'s per-P scratch buffer and then into a block the runtime
  allocates off-heap (`runtime/preempt_xreg.go`), neither of which is cleared
  after the state is restored and neither of which a collector erases — the
  copies were found at that save layout's 64-byte stride, in two regions
  outside every stack. Only the next preemption on that P overwrites them.
  Nothing in this module can reach that memory, so the scan now runs its
  Windows victims with `GODEBUG=asyncpreemptoff=1` for every scenario except
  the three that exist to observe a preemption: the two controls, which keep it
  on and assert the copies appear, and the borrow-clear proof, which would
  prove nothing without one. Suppressing it for the controls too makes them
  fail, which is the tripwire for getting this wrong. `PROTECTION.md`, `WINDOWS.md` and `TESTING.md` now state
  the mechanism, that a real entry point was caught by it, and the mitigation
  for a caller who needs it: the same `GODEBUG`, plus short windows.

- **`secmem-crypto` documentation: two roadmap items are now decisions.**
  Private-key export stays Ed25519-only — ECDSA and RSA export will not be
  added, because those types are refused by default on a build that cannot
  erase the copies their operations make, so exporting one would write out a
  key the module declines to operate on. And a build whose AES block is not
  the standard library's (BoringCrypto, s390x) keeps failing closed in the
  passphrase paths rather than gaining a fallback: the alternative is
  proceeding with a key schedule that cannot be wiped, which is what those
  paths exist to prevent. Both were listed as gaps; they are refusals with
  reasons now. What remains a gap: PKCS#8 PBES2 and PKCS#8 export for
  Ed25519 (`chacha20-poly1305@openssh.com` and the aes128/192 OpenSSH ciphers
  were listed too; they open now — see *Added*).

- **`secmem-crypto`: `ParsePrivateKeyWithPassphrase` decides what it can
  before the KDF and is binary after it.** The OpenSSH AES containers
  (aes128/192/256, CTR or CBC) carry no MAC, so the ciphertext is malleable,
  and the parser used to report different errors depending on where in the
  decrypted block a modification landed (a wrong check integer, bad padding,
  a length that no longer fit, a public/private disagreement) — the
  format-oracle shape the module's own README gives as its reason for
  refusing legacy PEM. The key type and the `ErrHeapTransients` gate are now
  read off the cleartext public-key block, so an unsupported or refused key
  costs no bcrypt derivation and none of it is decrypted; after decryption
  every failure is one error wrapping `x509.IncorrectPasswordError` that
  reads the same for a wrong passphrase as for a corrupt file; a
  `chacha20-poly1305@openssh.com` authenticator that does not verify, which
  is what both look like under that cipher, is folded into the same error.
  The README explains why the AES containers remain accepted (a
  bcrypt-derived key, and now a binary outcome). One cost, stated: a failure
  to lock memory for the key's own buffer at that point reads as the same
  error; `ParsePrivateKey` on the unprotected form names it.

  *Correction, 2026-12-27:* this holds for the OpenSSH containers it describes.
  It did not hold for the PBES2 files that the same release added: see that
  entry.

- **`secmem-crypto`: stricter OpenSSH container parsing.** The private
  block's pad must be shorter than the cipher block (8 for `none`, 16 for
  AES, 8 for chacha20-poly1305) as well as in sequence — a 200-byte pad was
  accepted; an unencrypted block must be a multiple of 8 bytes; what follows
  the private block must be exactly the cipher's authenticator — the 16-byte
  tag for `chacha20-poly1305@openssh.com`, nothing for `none` and the AES
  modes; trailing bytes used to be accepted by both entry points — and KDF
  options with KDF `none` are refused; a bcrypt salt over
  1 MiB is refused as malformed rather than surfacing as a bare
  `bcrypt_pbkdf` error; an OpenSSH RSA key's `iqmp` is bounded like the
  primes. `x/crypto/ssh` agrees on the KDF-options rule; block alignment and
  the trailing-bytes rule follow OpenSSH's own reader, which is stricter than
  `x/crypto/ssh` on both; the pad-length bound is stricter than either reader
  (OpenSSH checks only the sequence), but no writer ever emits a whole block
  of padding, so nothing well-formed is refused.

### Fixed

- **`secmem-crypto`: the SEC 1 and PKCS#8 readers accept no element after
  the last one the structure defines.** ECPrivateKey's parameters and
  publicKey, and PrivateKeyInfo's attributes and publicKey, are OPTIONAL,
  so a damaged tag read as "absent" — and the element was then left behind
  unread. An EC file whose `[1]` publicKey tag was damaged opened with its
  public-key cross-check silently skipped. Found by the PBES2 damage sweep,
  which flips every ciphertext byte and requires an EC file never to open;
  regression test shown to open against the readers without the check.

- **`secmem-crypto` documentation: ssh-keygen's default bcrypt cost.** Every
  mention said ssh-keygen writes 16 rounds by default; OpenSSH 9.4 raised
  that to 24, which is what the default-profile fixture in
  `testdata/openssh-encrypted` carries. `OpenSSHKDFRounds` stays 16, the
  count this package writes, and its doc now says which default it was.

- **`secmem-crypto`: parser errors no longer repeat unbounded input.**
  `ParsePrivateKey`'s doc said "errors never quote the input", but six error
  sites quoted the PEM block type and the OpenSSH key type, curve, cipher and
  KDF names with `%q` at whatever length the file supplied — a hostile file put a
  4 KiB label, or terminal control sequences, into the caller's log through
  the error. A label is now quoted only when it is at most 32 bytes of
  printable ASCII; a longer printable one is quoted to 32 bytes with its
  length noted, and one with any other byte is described by its length alone.

- **`secmem-crypto`: a half-encrypted OpenSSH header is malformed, not
  misclassified.** A container naming a cipher with KDF `none`, or `none`
  with `bcrypt`, was "passphrase-protected" to `ParsePrivateKey` and "not
  protected" to `ParsePrivateKeyWithPassphrase`, each pointing at the other,
  so the documented prompt-and-retry flow looped. Both now return the
  malformed-key error. OpenSSH's own reader refuses a cipher without a KDF as
  invalid format; refusing a KDF without a cipher, and KDF options with KDF
  `none`, is this parser's rule (the latter shared with `x/crypto/ssh`),
  adopted so that neither entry point sends the caller to the other.

- **`secmem-crypto`: the internal DER length encoder used by OpenSSH RSA
  import is correct for any length.** It encoded lengths modulo 2^24; no
  accepted key could reach that size, and the new `iqmp` bound (above, under
  Changed) keeps
  it that way.

## [secmem-crypto/v0.7.0] - 2026-09-13

*Correction, 2026-12-27:* this release was tagged on 2026-09-20.

What each key type leaves in memory is measured, and what could be fixed is:
X25519, and HKDF and HMAC over SHA-2 and SHA-3, now run in place, and
`WithAESGCM` lends an AES-GCM AEAD whose key schedule is wiped when the
callback returns. RSA and ECDSA keys, whose standard-library copies nothing can
reach, and ML-KEM keys, each of whose decapsulations leaves that ciphertext's
shared key on the heap, are refused on builds without
`GOEXPERIMENT=runtimesecret` unless the caller passes `AllowHeapTransients()`;
`Encapsulate` now wipes the randomness that recovered its shared key and is
not. Also a public `BcryptPBKDFInto`, a configurable OpenSSH passphrase cost,
and wipes of ML-KEM's expanded key and RSA's FIPS-form key. Minor, with
breaking changes (see Changed), and the core floor rises to v0.6.0 for the
register clears the residue scenarios depend on.

### Added

- **`secmem-crypto`: `WithAESGCM` and `ErrAEADOutOfScope`.** An AES key in a
  `SecureBuffer` still ended up on the heap the moment it was used:
  `aes.NewCipher` expands it into a heap `Block`, and `cipher.NewGCM` copies
  that expansion into its own object beside a key-derived GHASH table, and
  nothing exported clears either — the residue test found the round keys after
  every use, whether the AEAD was kept for a session or built per call.
  `WithAESGCM(key, fn)` builds AES-GCM inside a Scrub window, lends it to `fn`,
  and when `fn` returns, errors or panics wipes both round-key arrays of the
  `Block`, their copy in the GCM object and the GHASH table, through unexported
  fields resolved by reflection and pinned by a tripwire; a layout it does not
  recognise is an error before the key is expanded. The lent AEAD panics with
  `ErrAEADOutOfScope` if it is kept and used afterwards, rather than encrypting
  under a wiped schedule. The residue test finds nothing after a call. Sealing
  1 KiB costs about 2.4 µs this way against 0.2 µs on a kept AEAD on a Core
  Ultra 7 265KF, mostly the cache-flushing wipe (`BenchmarkAESGCM`). New API:
  a minor bump.

- **`secmem-crypto`: what each key type leaves in memory is measured.** A new
  out-of-process test (`residue_linux_test.go`) hands a victim subprocess known
  key material, has it build and use each key type, freezes it, and scans its
  whole address space for every encoding that recovers the key — raw bytes,
  limbs, the Ed25519 nonce and scalars in their internal layout, HMAC pads
  and chaining values, ML-KEM's secret polynomial and SHAKE state, AES round
  keys — outside locked memory. Contained entry points must leave nothing;
  transient ones must leave copies, and on a `GOEXPERIMENT=runtimesecret`
  build must lose them to the collector. A new `test-residue` CI job runs it
  on linux/amd64 and linux/arm64 in both build modes with no skip allowed.
  Test and CI only.

- **`secmem-crypto`: `BcryptPBKDFInto` — OpenSSH's bcrypt_pbkdf as a KDF in
  its own right.** The algorithm lives in `golang.org/x/crypto/ssh/internal/bcrypt_pbkdf`,
  where nothing outside x/crypto can call it, so a program that has to
  reproduce ssh-keygen's derivation — opening or writing a key file's
  protection by hand, or matching a derivation performed elsewhere — had to
  vendor it. This module already carries a wiping fork for its own passphrase
  paths; the new function is that fork behind the same `*Into` shape the rest
  of the KDFs use, deriving `out.Len()` bytes — up to `MaxBcryptPBKDFKeyLen`,
  upstream's 1024 — into a `SecureBuffer`. Nothing
  holding secret state touches the heap: the whole working set is one locked
  workspace allocated for the call and wiped before it returns. The doc says
  plainly that this is an interoperability primitive and not the password KDF
  to choose fresh — bcrypt_pbkdf's working set is a 4 KiB Blowfish schedule
  whatever cost you ask for, so `Argon2Into` is the memory-hard answer.

- **`secmem-crypto`: the OpenSSH passphrase cost is configurable.**
  `Ed25519Signer.MarshalOpenSSHPrivateKeyWithPassphraseParams` takes
  `OpenSSHPassphraseParams{Rounds}` — ssh-keygen's `-a` — where the existing
  method always wrote ssh-keygen's default of 16, now exported as
  `OpenSSHKDFRounds`. Rounds are capped at `MaxOpenSSHKDFRounds` (2048), and
  the cap is there for one reason: `x/crypto/ssh` and this package's own
  parser both refuse a file above it, so writing higher would produce a file
  nothing could open. A test anchors that constant to x/crypto's own maximum
  rather than to itself, so the two cannot drift apart unnoticed. A higher
  cost buys time-hardness only, which the doc says plainly.

- **`secmem-crypto`: `ErrRetiredAlgorithm` separates a refusal that is a
  decision from one that is a gap.** Both looked identical to a caller: an
  error wrapping `ErrUnsupportedKey` could mean "convert your file" or "wait
  for a release", and the only way to tell was to read the message. Legacy
  PEM encryption (the `Proc-Type` / `DEK-Info` headers, whatever cipher they
  name) now wraps this marker as well as the sentinel it already wrapped, and
  the error from either entry point says which command rewrites the file. It
  will not gain support:
  the key comes from one pass of MD5 over the passphrase and an 8-byte salt,
  so there is no cost to raise, and the ciphertext is unauthenticated CBC.
  Keeping such a file openable is what lets it stay unconverted. Refusals
  that are only unimplemented — PBES2, `chacha20-poly1305@openssh.com`,
  aes128/192 — deliberately do not wrap it, and a test enforces that
  distinction so the marker cannot decay into a synonym.

- **`secmem-crypto`: every entry point is classified, and the README says
  what each signer buys you.** The module's headline claimed key material
  stays in a `SecureBuffer` "for the whole of the operation"; that is true of
  Ed25519 signing, the parsers, the KDFs and AEAD helpers that write in
  place, and false — admitted a paragraph later — of everything that hands a
  copy to a standard-library primitive. The README now carries a class per
  entry point (**contained**, or **runtimesecret-only**: contained on
  linux/amd64|arm64 with `GOEXPERIMENT=runtimesecret`, transient on the heap
  everywhere else), a table of what is protected at rest and what copies
  each operation leaves on each kind of build after the fixes below, and when
  `RSASigner` and `ECDSASigner` are worth accepting on a legacy build.
  `classification_test.go` pins the classes: `SealFrom` at zero allocations,
  `Ed25519Signer.Sign` at exactly one (the signature) for messages up to
  4 KiB, the standard-library-backed paths as allocating.

- **`secmem-crypto`: `ErrHeapTransients`, `AllowHeapTransients` and
  `Option`.** The error a refused RSA, ECDSA or ML-KEM key returns (see
  Changed), and the option that accepts the residual instead. `Option` is new
  and is taken variadically by `NewRSASigner`, `GenerateRSASigner`,
  `NewECDSASigner`, `GenerateECDSASigner`, `NewMLKEM768Key`,
  `GenerateMLKEM768Key`, `ParsePrivateKey`, `ParsePrivateKeyWithPassphrase`,
  `HKDFInto` and `HMACInto`; a nil `Option` is ignored.

### Changed

- **`secmem-crypto`: `HKDFInto` and `HMACInto` run in place over SHA-2 and
  SHA-3.** `crypto/hmac` kept the key XORed into both pads and the inner and
  outer digest states — each enough to compute the MAC — in heap objects, and
  `x/crypto/hkdf` added the pseudorandom key; the residue test found all of
  them after every call. Over SHA-224/256/384/512, SHA-512/224 and /256 and
  SHA3-224/256/384/512, each HMAC is now two of the standard library's
  one-shot hash calls, whose state is a stack local, over a working region
  that is a stack array in the Scrub window up to about 1 KiB and a locked
  buffer beyond; the output is written straight into the buffer, and the only
  allocation is the digest instance asked of the caller's constructor to
  identify the hash (which must also agree with the one-shot on a fixed
  input). The residue test now finds nothing. Over any other hash the old path
  remains, and on a build without `GOEXPERIMENT=runtimesecret` it returns
  `ErrHeapTransients` unless the caller passes `AllowHeapTransients()` — a
  behaviour change for callers using, say, BLAKE2b there. Measured cost: an
  `HKDFSHA256Into` call went from about 1.4 µs and 15 allocations to about
  3.4 µs and one on a Core Ultra 7, the difference being the cache-flushing
  wipe of each working region.

- **`secmem-crypto`: `X25519Key` computes in place.** `PublicKey` and
  `SharedSecret` no longer go through `golang.org/x/crypto/curve25519`, whose
  `crypto/ecdh` key object copied the scalar to the heap and whose result was
  a heap slice: the standard library's own RFC 7748 ladder, copied into
  `internal/x25519` and pinned to the toolchain's source by a test, runs over
  the borrowed scalar inside the Scrub window and writes the shared secret
  straight into the returned buffer. It allocates nothing. The residue test,
  which found the scalar and the shared secret on the heap after every
  operation, now finds neither on either build mode. No API change.

- **BREAKING — `secmem-crypto`: RSA, ECDSA and ML-KEM keys are refused on a
  build where their heap copies are never erased.** `NewRSASigner`,
  `GenerateRSASigner`, `NewECDSASigner` and `GenerateECDSASigner` now return
  an error wrapping
  `ErrHeapTransients` on every build without `GOEXPERIMENT=runtimesecret` —
  Windows, macOS, and Linux without the experiment — and `ParsePrivateKey`
  and `ParsePrivateKeyWithPassphrase` do the same for an RSA or EC key file.
  `RSASigner` and `ECDSASigner` rebuild the private key through the standard
  library on every signature. On
  those builds the copies are reclaimed by the collector but never zeroed, so
  a process that uses the key has it on the heap whether or not its durable
  copy is locked.
  The refusal happens before the key is handed to the standard library, and a
  buffer passed to a refused constructor stays the caller's. Callers who
  accept the residual pass `AllowHeapTransients()`; the README sets out when
  that is reasonable (load and sign rarely) and when it is not (sign
  continuously). Ed25519 and X25519 keys are never refused, and nothing
  changes on a `GOEXPERIMENT=runtimesecret` build. `HKDFInto` and `HMACInto`
  are refused the same way when given a hash other than SHA-2 or SHA-3 (see
  their in-place entry). `NewMLKEM768Key` and `GenerateMLKEM768Key` are
  refused the same way: the decapsulation key is contained, but each
  `Decapsulate` leaves the message it recovers on the heap, which gives that
  ciphertext's shared key, and on those builds nothing erases it (see the
  `MLKEM768Key` entry). `Encapsulate` leaves nothing and is not refused (see
  Fixed). The constructors, the parsers, `HKDFInto` and `HMACInto` gain a
  variadic `...Option` parameter: existing calls compile unchanged, but a
  function value of the old type no longer matches, which `gorelease` reports
  as incompatible. The SSH agent example follows the same default and gains
  `-allow-heap-transients`.

- **`secmem-crypto`: the legacy-PEM refusal from `ParsePrivateKey` is a
  wrapped error, not the bare sentinel.** A `Proc-Type` / `DEK-Info` file
  used to return `ErrEncryptedKey` itself; it now returns an error that wraps
  it, together with `ErrRetiredAlgorithm` and the conversion hint. `errors.Is`
  keeps working. A caller comparing with `==` stops matching for this one
  input — the other encrypted forms still return the bare sentinel — which
  is recorded here because no signature changed and `gorelease` cannot see
  it.

- **`secmem-crypto`: the Argon2 fork's own vector-register clear is gone, and
  so is the passphrase path's use of it.** The follow-up the v0.6.0 floor
  raise promised. Since core v0.5.0 every `Scrub` and `ScrubErr` window pins
  its goroutine and clears the vector file on the way out, so the fork's
  amd64 `VZEROALL`/`PXOR` helper, the `runtime.LockOSThread` pairs around
  its three windows and the temporary `argon2.ClearVectorRegs` export that
  `opensshCrypt` deferred were all a second copy of what the window already
  does. Nothing observable changes: the same registers are cleared at the
  same point, on the same thread, by the core's proven routine instead of
  the module's. The tests move with it — `scrubclear_amd64_test.go` shows
  the core's clear reaches what blamka and a whole `Derive` leave, and
  `vecclear_amd64_test.go` shows the same for the passphrase path inside
  the window its callers use, each with a bare-run control that must show
  residue. The test-only register probe moves to `internal/regprobe` so both
  packages can use it.

- **`secmem-crypto`: `MLKEM768Key` wipes the expanded key, and the
  encapsulation key is cached.** The type doc said the seed "lives in a
  SecureBuffer for its entire lifetime" and only the expanded key touched
  the heap. In go1.26 that expansion — the `crypto/internal/fips140/mlkem`
  key `NewDecapsulationKey768` allocates — stores the seed halves d and z
  verbatim and the secret polynomial `s`, so every operation put the seed on
  the heap and left it there. The expansion is now wiped by reflection
  through its unexported fields after construction and after every
  `Decapsulate`, with a tripwire test pinning the layout (`dk.Bytes()` reads
  zero and the key no longer decapsulates afterwards) and a call that returns
  an error rather than succeeding over a live copy. The 1184-byte
  encapsulation key is public and is computed once at construction:
  `EncapsulationKeyBytes` no longer expands the seed, and — like
  `Ed25519Signer.Public` — keeps working after `Destroy` and while the seed
  is sealed, where it used to return `ErrDestroyed` / `ErrSealed`.
  crypto/mlkem's hash states and polynomials stay on the stack in the Scrub
  window, and the residue test finds none of the key's secrets outside locked
  memory. What does reach the heap is the 32-byte message each `Decapsulate`
  recovers, which gives that ciphertext's shared key (not the long-term key):
  erased by the runtime at the next collection on a runtimesecret build and
  left to the collector elsewhere. The doc says so, the decapsulation key is
  classified contained, and the type is refused on a legacy build for that
  message (see the BREAKING entry). Holding the cached key makes the
  struct no longer comparable: `*MLKEM768Key` pointers, which is how the
  type is handed out, compare as before, but comparing `MLKEM768Key` values
  or using them as map keys no longer compiles, and `gorelease` reports it
  as incompatible.

- **`secmem-crypto`: `RSASigner` wipes the standard library's FIPS-form
  key, and a wipe it cannot perform is an error.** The type doc said the
  unexported FIPS-form key inside `Precomputed` was "not reachable"; it is
  reachable the same way the AES schedule and the ECDH scalar already were,
  and it holds a second copy of every secret integer as `bigmod` limbs —
  d and qInv, p and q with the Montgomery constants derived from them, dP
  and dQ — which every `Sign` uses and nothing zeroed. `wipeRSAPrivateKey`
  now reaches it by reflection, with a tripwire test that uses
  `crypto/rsa`'s own `Validate` consistency check as the independent oracle,
  and returns an error when the layout is not the one it expects; `Sign`,
  `NewRSASigner` and `GenerateRSASigner` fold that error into their result
  instead of reporting success over a live key. The doc now lists what
  remains — the parse's `big.Int.Bytes()` copies, `Validate`'s comparison
  copies, and the signature's Montgomery scratch — and corrects the claim
  that `math/big` scratch is "left to `ScrubErr` and the collector":
  `math/big`'s division scratch is a `sync.Pool` returned unwiped, which
  stays reachable, so `runtime/secret` does not erase it either. Two-prime
  keys no longer touch it at all (next entry); a deprecated multi-prime key
  still does, and the doc says so.

- **`secmem-crypto`: an OpenSSH RSA key's CRT exponents are computed over
  stack arrays, not with `math/big`.** `pkcs1DER` derived dp and dq with
  `big.Int.Mod`, pushing limbs of d, p and q through the pooled scratch
  above. It now uses a shift-and-subtract reduction (`modreduce.go`, about
  a hundred lines, one conditional subtraction per bit of d, no
  value-dependent branches) over fixed-size stack arrays inside the parse's
  Scrub window, wiped before return; the differential test compares it
  against `math/big` on random operands across the accepted size range and
  the edges, and the parser's allocation proof now covers the OpenSSH RSA
  container it used to exclude. The DER is unchanged byte for byte.

- **`secmem-crypto`: Ed25519 signing assembles the nonce pre-image on the
  stack.** The 32-byte secret prefix and the message were concatenated into
  a heap slice (wiped) for every signature; for messages up to 4 KiB that
  now happens in a stack array inside the Scrub window, so a signature makes
  exactly one heap allocation — the signature. The file doc also corrects
  "the seed itself is never copied": it is copied twice on the stack inside
  `sha512.Sum512`, in frames the window wipes, and says why a streaming
  digest would be worse (a heap block buffer that `Reset` does not clear).

- **`secmem-crypto`: the parser and `ECDSASigner` docs are true.**
  `ParsePrivateKey` said only non-secret material touched the heap with one
  exception; every EC path ends in `ecdsa.ParseRawPrivateKey`, which builds
  a `bigmod.Nat` and a FIPS-form key holding the scalar before the `big.Int`
  the module wipes. The `ECDSASigner` doc now lists every copy `Sign` leaves
  in go1.26, including the FIPS-form key `crypto/ecdsa` keeps in a
  package-level weak-pointer cache until the collector evicts it — not
  reachable from any wipe, kept short-lived by not retaining the transient
  between operations, and named as the longest-lived residue on a legacy
  build.

### Fixed

- **`secmem-crypto`: `Encapsulate` wipes the randomness that recovers the
  shared key.** crypto/mlkem returns the sender's shared key as the first half
  of a 64-byte heap slice, SHA3-512(m || H(ek)), whose second half is the
  encryption randomness r. `Encapsulate` wiped the first half only, and r with
  the public ciphertext gives the message back, and the message the shared
  key. A new residue scenario drives `Encapsulate`'s own wrapper through
  `crypto/mlkem/mlkemtest`'s derandomized encapsulation — the same internal
  path — with the message in locked memory, and found r after every call on
  both build modes, surviving collections and `Destroy` on a legacy build. The
  wipe now covers the slice to its capacity, unless that range would reach
  into the ciphertext being returned, and the scenario finds nothing — not r,
  the shared key or the message, which with the digest that absorbs it stays
  on the stack in the Scrub window. Shown to fail with the old wipe; a unit
  test pins both halves of the rule.

## [secmem-crypto/v0.6.0] - 2026-09-07

The ingress: private-key files parsed into locked memory, unencrypted
(`ParsePrivateKey`) and passphrase-protected (`ParsePrivateKeyWithPassphrase`,
on an in-tree fork of OpenSSH's bcrypt_pbkdf that wipes its working state),
with the matching encrypted egress. Minor: new API, and the core floor rises
to v0.5.0.

### Added

- **`secmem-crypto`: `ParsePrivateKey` — private-key files parsed into
  locked memory.** The module had an egress (`MarshalOpenSSHPrivateKey`) and
  no ingress: loading an existing key meant `pem.Decode` plus
  `ssh.ParseRawPrivateKey` or `crypto/x509`, which materialise the whole
  key on the heap twice — the decoded DER and the parsed `*PrivateKey` with
  its `big.Int` limbs — where nothing can wipe either. `ParsePrivateKey`
  accepts OpenSSH (`ssh-ed25519`, `ecdsa-sha2-nistp{256,384,521}`,
  `ssh-rsa`), PKCS#8 (RSA, EC, Ed25519), SEC 1, and PKCS#1, PEM or raw,
  and returns the matching `Ed25519Signer`, `ECDSASigner`, or `RSASigner`
  behind a new `Signer` interface. The base64 body is decoded straight into
  a `SecureBuffer`, the container is read in place with zero-copy cursors
  (cryptobyte for ASN.1, a twelve-line reader for the SSH wire format), and
  the secret is copied exactly once, into the buffer the signer owns; the
  public key every OpenSSH file (and SEC 1 / PKCS#8 v2 optionally) carries
  is checked against the one derived from the private half. Passphrase-
  protected files return `ErrEncryptedKey` rather than a leaky decrypt —
  bcrypt_pbkdf and PBKDF2 are KDFs whose working state this module does not
  yet control; DSA, FIDO, certificate, X25519, and unknown-curve keys return
  `ErrUnsupportedKey`; errors never quote the input. The one heap exception
  is stated in the doc: an OpenSSH-format RSA key lacks the CRT exponents
  PKCS#1 needs, so dp and dq are computed with `math/big` and wiped limb by
  limb, with `math/big`'s own scratch left to the enclosing `ScrubErr`
  window; the assembled DER is byte-identical to
  `x509.MarshalPKCS1PrivateKey`'s and pinned as such. The claim that the
  parser itself allocates nothing secret is proven, not asserted: a test
  runs the memory profiler at rate 1 over every non-RSA-OpenSSH encoding
  and fails on any allocation owned by the parser's files, and it was shown
  to fail on an injected `bytes.Clone` of the seed. Round-trips are against
  what the standard library and x/crypto write, every proper prefix of a
  raw container is rejected, and a fuzz target requires any input that
  parses to yield a self-consistent signer. Minor bump for `secmem-crypto`;
  no floor change.

- **`secmem-crypto`: `ParsePrivateKeyWithPassphrase` and
  `MarshalOpenSSHPrivateKeyWithPassphrase` — passphrase-protected OpenSSH
  key files, in and out, on a KDF that wipes.** `ParsePrivateKey` refused
  protected files because opening one meant x/crypto's bcrypt_pbkdf, which
  leaves the passphrase in a heap SHA-512 digest, a 4 KiB Blowfish key
  schedule derived from it on the heap for every one of its bcrypt steps
  (32 of them at ssh-keygen's defaults), and the derived key and IV in a
  slice the caller cannot wipe. The KDF is now an in-tree fork,
  `internal/bcryptpbkdf` — x/crypto v0.56.0's `ssh/internal/bcrypt_pbkdf`
  and the `blowfish` it needs, BSD-3-Clause, provenance in `NOTICE`, every
  change listed in its package doc — with its whole working state in a
  caller-owned workspace: the Blowfish schedule is re-keyed in place, the
  SHA-512 steps are one-shots, the output goes into a caller slice. Output
  is pinned by OpenBSD's reference vectors (upstream's own, checked to be
  identical to upstream's), a differential test of the schedule against
  `x/crypto/blowfish`, and an identity test against the resolved x/crypto.
  `ParsePrivateKeyWithPassphrase` opens what ssh-keygen and x/crypto/ssh
  write (bcrypt, aes256-ctr or aes256-cbc, up to x/crypto's cap of 2048
  rounds): the container goes into a SecureBuffer, the private block is
  decrypted into a second one and handed to the same per-type extraction as
  the plain path, and the KDF workspace, the key and IV, and the cipher's
  scratch live in a third. The AES modes are written out over one
  `cipher.Block` rather than taken from `crypto/cipher`, whose CTR and CBC
  objects each copy the round keys into a second unreachable heap object;
  the one Block `crypto/aes` allocates has its schedule wiped by reflection,
  with a tripwire test that fails on a toolchain where the fields move and a
  call that fails closed rather than leave the schedule behind. After the
  SHA-512 and AES steps the vector registers are cleared through the Argon2
  fork's helper, pinned to the thread, until the module's core floor reaches
  the release that clears them in `Scrub` itself. A wrong passphrase is
  `x509.IncorrectPasswordError`, as in x/crypto; an unprotected file is the
  new `ErrNotEncrypted`; chacha20-poly1305, the aes128/192 variants, PKCS#8
  PBES2 and legacy PEM encryption are `ErrUnsupportedKey`. Tested against
  files a real ssh-keygen wrote (every key type, CBC, the default profile;
  fixtures in `testdata/openssh-encrypted`) and x/crypto's encryptor, with
  a fuzz target. `MarshalOpenSSHPrivateKeyWithPassphrase` writes the profile
  ssh-keygen uses by default (aes256-ctr, bcrypt, 16 rounds, a fresh
  16-byte salt), assembled and encrypted in place; ssh-keygen and
  x/crypto/ssh open the result, and the suite runs the real ssh-keygen on
  it where installed. Both paths are proven to put nothing on the heap but
  the AES Block, by the memory-profiler proof `ParsePrivateKey` introduced;
  during development it caught three leaks that would otherwise have
  shipped under this entry — CTR's keystream and counter escaping to the
  heap through the `cipher.Block` interface, the reflection lookup
  allocating per call, and a cipher name boxed by an error formatter. Minor
  bump for `secmem-crypto`; no floor change.

### Changed

- **Requires core v0.5.0.** Every `Scrub` window this module opens — the
  signers', the KDFs', the private-key parser's and the passphrase paths' —
  now clears the vector registers on the way out, from the core rather than
  from this module's own helpers. The Argon2 fork's amd64 clear and the
  passphrase path's use of it are now redundant and are removed in a
  follow-up; nothing observable changes. A dependency-only floor raise is a
  minor bump here, as this module's versioning note explains.

- **`secmem-crypto`: `MarshalOpenSSHPrivateKey` assembles the file in
  place.** It went through `ssh.MarshalPrivateKey` and `encoding/pem`, and
  its doc named the copies that route leaves unreachable: x/crypto's marshal
  scratch and padded key block, and base64's 1 KiB encoder window holding
  an armoured window of the key. The container is now written straight from
  the seed buffer into a SecureBuffer and the PEM armour into the returned
  one, by writers that allocate nothing; the output is byte-identical in
  layout to `encoding/pem`'s and checked as such, and ssh-keygen reads it.
  Behaviour and API are unchanged.

## [secmem-crypto/v0.5.0] - 2026-09-07

Argon2 that wipes its working state, on an in-tree fork of `x/crypto/argon2`,
plus a locked, reusable workspace for it. Minor: new API, no floor change.

### Added

- **`secmem-crypto`: `Argon2Into` and `Argon2Params` — Argon2 that wipes its
  working state.** `golang.org/x/crypto/argon2` leaves the whole derivation
  footprint behind: the 64 MiB matrix on the heap, the pre-hash H0, a scratch
  block per worker goroutine on that goroutine's stack, and a heap BLAKE2b
  digest whose block buffer holds the raw password after `Sum` and after
  `Reset`. No wrapper reaches it — `runtime/secret.Do` (so `secmem.Scrub`)
  does not extend to goroutines the wrapped function spawns, and erases heap
  only when the collector gets to it. `secmem-crypto/internal/argon2` is a
  fork of x/crypto v0.56.0 (BSD-3, see `NOTICE`) in which every piece of
  working state lives in one parent-owned workspace, wiped with
  `SecureWipe` before the call returns; H0 and H' are stack-only BLAKE2b
  for every output length (x/crypto's one-shots plus a forked portable
  finalisation); every worker goroutine runs its segment inside a `Scrub`
  window of its own, so a runtime/secret build erases worker stacks and
  registers and does not preempt them mid-block; and on amd64 the vector
  registers are cleared inside every window on the pinned thread (with an
  empirical register-dump test, per the rule in `scrub_legacy.go`). Output
  is byte-identical to upstream: pinned by the RFC 9106 §5 vectors for all
  three variants, a 24-case table and a differential fuzz target against
  x/crypto, and the forked assembly and verbatim functions are checked
  against the resolved x/crypto so a Dependabot bump that changes them goes
  red. The new function exposes the RFC's secret key K and associated data
  X, and the Argon2d variant, none of which x/crypto's public API can
  express. What is not covered is stated in `Argon2Into`'s doc: the
  workspace is pageable, dumpable heap for the call's duration and is not
  registered with secmem (`Argon2Workspace`, below, is the locked form), and on the
  legacy Scrub path an asynchronous preemption's copy of a worker's
  registers in runtime buffers is out of reach. Cost: the wipe is one
  cache-flushing pass over the working set, 5.5 ms for 64 MiB on a 2025
  desktop where the derivation takes 29 ms, so about a fifth more there and
  proportionally less on slower hardware (`BenchmarkForkVsUpstream`).
  Requested by secmem's second consumer; the brief and its fact-check are in
  the PR.

- **`secmem-crypto`: `Argon2Workspace` and `Argon2Pool` — Argon2 with its
  working state in locked memory, reused across calls.** `Argon2Into` wipes
  after the call but runs on pageable, dumpable, unregistered heap during
  it. A workspace puts the whole working set (matrix, lane scratch, H0, the
  H0 input holding the password and pepper) in one `SecureBuffer`: locked,
  guard-paged, dump-excluded where the platform allows, and registered so
  `WipeAllSecrets` and the termination wipe cover it. It is reused because
  a locked 64 MiB mapping costs more to create (14 ms) and destroy (24 ms)
  than the derivation (29 ms); between uses it holds zeros, wiped with the
  cache-flushing wipe whether or not the derivation succeeded. A pool holds
  a fixed number for concurrent callers, which is also the ceiling on
  in-flight derivations and locked memory. Neither falls back to the heap:
  a lock budget that cannot hold them fails at construction, before the
  first login, so a program's posture is decided where it can be seen
  (raise the budget with `EnsureMemlockLimit` at startup). Both borrow the
  workspace and the output in ascending `LockOrder`, the module's
  two-buffer rule. A non-flushing wipe for the between-use pass was
  measured (1.0 ms against 6.3 ms at 64 MiB) and not adopted: it leaves
  old contents under cached zero lines for as long as an idle workspace
  sits, and nothing short of a timer closes that. Measured at the package
  defaults on a 2025 desktop: x/crypto 30 ms, `Argon2Into` 35 ms, a reused
  workspace 35–38 ms, a workspace created and destroyed per call 68 ms
  (`BenchmarkArgon2_HeapVsWorkspace`). The workspace buys residence, not
  speed; reuse is what keeps it from costing double.

  *Correction, 2026-12-27:* "Neither falls back to the heap" was not true from
  0.5.0 to 0.9.0. When the password, salt, secret and associated data together
  exceeded about 4 KiB, they were assembled in a heap buffer, wiped after the
  call. Fixed in 0.10.0.

### Changed

- **`secmem-crypto`: `Argon2IDKeyInto` and `Argon2DeriveInto` now run on
  the in-tree fork.** Same signatures, same bytes out; the heap caveat in
  their documentation is gone because the residue it described is. The
  output buffer is now borrowed (the shared read lease of `WithBytesErr`)
  for the whole derivation rather than for a copy at the end, since the tag
  is computed in place: writers to it block for the derivation, and a
  concurrent reader would see the old or a partly written tag, so do not
  read it from another goroutine mid-derivation. Callers who wrapped the
  call in `ScrubErr` on the old doc's advice should remove the wrapper (see
  `Argon2Into`). `golang.org/x/sys` becomes a direct dependency of
  `secmem-crypto` (the fork's CPU-feature check; it was already indirect
  via x/crypto).

## [secmem-crypto/v0.4.0] - 2026-09-07

The review's crypto rows, plus the floor raise to core v0.4.0 and the switch to
`SecureBuffer.LockOrder` for lock ordering. Minor: the dependency floor moved.

### Changed

- **Requires core `secmem` v0.4.0.** The floor rises for `SecureBuffer.LockOrder`,
  which `X25519Key.ConstantTimeEqual` now orders its locks by (see Fixed).

- **`secmem-crypto`, `examples`: `golang.org/x/crypto` 0.54.0 → 0.56.0.**
  Maintenance, not a fix: the `vuln` job was green against 0.54.0, so nothing
  outstanding was reachable. Recorded because a `require` change in
  `secmem-crypto` raises the floor for everyone importing it, which is the same
  reason `secmem-crypto/v0.3.1` was a dependency-only release with an entry of
  its own.

  0.56.0 declares `go 1.26.0`, so both go directives moved with it. The two
  modules have to move together. `examples` pins `secmem-crypto` with a
  `replace`, but a replace does not exempt the `require` line from minimum
  version selection: bumping only `secmem-crypto` makes MVS select the newer
  version for `examples` too, while `examples/go.mod` still asks for the old
  one — and CI runs readonly, so that is a hard error before any package loads.

### Fixed

- **`X25519Key.ConstantTimeEqual` no longer deadlocks on a reversed comparison.**
  The same defect as the core's `Secret.ConstantTimeEqual`: both read locks were
  taken in argument order. It now acquires in a fixed global order by
  `SecureBuffer.LockOrder`, the process-unique ordinal the core exports as of
  v0.4.0 — which is why this module's floor rises with it.

- **`HKDFInto` now performs the Extract step inside its scrub window.**
  `hkdf.New` computes the PRK — `HMAC(salt, secret)`, key-equivalent for every
  byte Expand goes on to produce — and it was called *outside* the
  `secmem.ScrubErr` window the doc says wraps the derivation. The single most
  sensitive intermediate was the one value the window did not cover.

- **`MarshalOpenSSHPrivateKey` no longer claims to wipe copies it cannot
  reach.** The comment said "this copy, and every derived form below, is wiped";
  in fact only the forms this package holds a reference to are —
  `ssh.MarshalPrivateKey` builds its own intermediates around the private key
  and returns only the final slice. The claim now names its limit. The PEM step
  also encodes into a pre-grown buffer instead of `pem.EncodeToMemory`, whose
  growing `bytes.Buffer` orphaned an unwiped array holding a prefix of the
  base64-encoded private key on every reallocation.

- **`secmem-crypto` fails loud where a wipe or an in-place decrypt cannot be
  proven.** Three hardening fixes: the reflection-based ECDH-scalar wipe now
  returns an error — and a test tripwire fails on a toolchain field rename —
  instead of silently no-opping; diceware word selection reads the whole wordlist
  on every draw, so the choice is no longer a secret-dependent memory access, and
  the chosen words are written straight into a `SecureBuffer` rather than a heap
  `[]string`; and `OpenInto` verifies the AEAD wrote in place, wiping the stray
  heap plaintext and returning an error instead of silently succeeding with an
  unwritten buffer when it did not.

## [secmem-crypto/v0.3.2] - 2026-08-16

Retracts `secmem-crypto/v0.3.0`, and documents the module.

The `retract` directive is the supported way to mark a published version
unusable, and unlike a changelog note it reaches the toolchain — `go list -m
-retracted` and `go get` surface it to someone already on v0.3.0. A retraction
only ships in a *later* version, which is what this release is for. No source
change.

Adds `secmem-crypto/README.md`, which puts the reason this module reimplements
RFC 8032 signing above the fold: `crypto/ed25519`'s FIPS-140 path caches the
private key in a structure no wipe can reach, and panics outright on mmap'd
memory. "Rolled their own Ed25519" deserves scrutiny, so the justification
should not be buried in a per-file comment.

*Correction, 2026-12-27:* `crypto/ed25519` does not panic on a key in such
memory. It ends the process with a fatal runtime error, which cannot be
recovered.

## [secmem-crypto/v0.3.1] - 2026-08-16

Dependency-only release: requires `secmem` v0.3.0, so code importing only this
module resolves the v0.3.0 core.

Supersedes `secmem-crypto/v0.3.0`, which was tagged from a commit predating the
`go.mod` change and therefore still requires `secmem` v0.2.0. That tag is left
published: `proxy.golang.org` and `sum.golang.org` are append-only, so
re-pointing it would only make this repository disagree with them.

## [secmem-crypto/v0.3.0] - 2026-08-16

**Retracted; use v0.3.1 or later.** It was meant to require core v0.3.0 but was
tagged one commit too early. Its content is identical to `secmem-crypto/v0.2.0`,
and it still requires core v0.2.0. (This entry was added on 2026-12-27.)

## [secmem-crypto/v0.2.0] - 2026-07-19

*Correction, 2026-12-27:* this release was tagged on 2026-07-20.

Dependency-only release. `secmem-crypto` now requires `secmem` v0.2.0, so code
that imports only this module picks up the read-only crash fix below — v0.1.0
of this module pins `secmem` v0.1.0 and would otherwise keep resolving the
faulting core.

No `secmem-crypto` source change: the only additions since
`secmem-crypto/v0.1.0` are the `FuzzSignerLifecycle` state-machine fuzzer and
its seed corpus, both test-only. It is a **minor** bump rather than a patch
because this module's exported API hands back `*secmem.SecureBuffer` values,
so raising its `secmem` floor to v0.2.0 raises the minimum for every consumer
too — a dependency-graph change they should opt into deliberately
(`gorelease` classifies it the same way).

## [secmem-crypto/v0.1.0] - 2026-07-16

First tagged release of the `secmem-crypto` module. Depends on `secmem`
v0.1.0 — the in-repo `replace` development bridge is gone as of this
release, so the module is consumable outside this checkout.

### Added

- `Ed25519Signer` — a `crypto.Signer`/`crypto.MessageSigner` whose Ed25519 seed
  lives in a `SecureBuffer` for its entire lifetime, with in-place RFC 8032
  signing that bypasses `crypto/ed25519`'s FIPS cache (which panics on
  mmap'd memory). Pure Ed25519 only; Ed25519ph and Ed25519ctx requests are
  refused rather than silently mis-signed. `WithSeed` provides the
  deliberate, documented egress point for generate-then-persist flows.
- `HKDFInto` / `HKDFSHA256Into` — RFC 5869 HKDF deriving directly into a
  `SecureBuffer`, with the full salt/info parameter surface (verified
  against RFC 5869 test cases 1–3) and hash agility.
- `HMACInto` / `HMACSHA256Into` — a raw keyed-HMAC PRF deriving directly into
  a `SecureBuffer`, for domain-separated subkey derivation from an
  already-uniform secret. Distinct from `HKDFInto`: HKDF's Extract step also
  computes an HMAC, but with `secret` and the key argument swapped for its
  own purpose, so the two are not interchangeable — verified against a
  published RFC 4231 test vector and hash-agile beyond SHA-256.
- `GenerateDicewarePassphrase` — a diceware-style passphrase drawn from the
  EFF long wordlist (7776 words, CC BY 3.0 — see `secmem-crypto/NOTICE`)
  via `crypto/rand`, assembled directly inside the returned `SecureBuffer`'s
  own memory with no intermediate heap string at any point. Word selection
  and assembly run inside a `ScrubErr`-guarded region, since which words are
  chosen and in what order is the passphrase, even though each word's text
  is public.
- `Argon2IDKeyInto` / `Argon2DeriveInto` — Argon2id deriving directly into a
  `SecureBuffer`; explicit cost parameters are validated (error, never
  panic), and the defaults follow RFC 9106 §4's second recommended option,
  frozen permanently.
- `WipeEd25519Scalar` — hardened wipe for `edwards25519.Scalar` values,
  whose unexported fields `SecureWipe` cannot reach.
- `OpenInto` / `SealFrom` — AEAD decryption directly into a `SecureBuffer`,
  and encryption straight from one, so an AEAD plaintext never lands on the
  heap as an intermediate. A tampered ciphertext leaves the buffer zeroed;
  the in-place decrypt is measured at zero allocations.
- `X25519Key` — X25519 Diffie-Hellman with the private scalar in a
  `SecureBuffer`; `PublicKey`/`SharedSecret` (returned hardened, low-order
  points rejected)/`WithScalar`/`ConstantTimeEqual`. Verified against
  RFC 7748 vectors.
- `MLKEM768Key` — post-quantum ML-KEM-768 (FIPS 203) decapsulation-key
  custody: 64-byte seed in a `SecureBuffer`, expanded per operation;
  `EncapsulationKeyBytes`/`Decapsulate`/`WithSeed`. `Encapsulate`
  hardens the sender side too, delivering the encapsulating peer's shared
  secret into a `SecureBuffer` instead of the plain heap.
- Fuzz targets (sign-vs-stdlib, HKDF, Argon2 params, AEAD round-trip,
  X25519-vs-stdlib) and benchmarks with allocation reporting across the
  sign, AEAD, DH, and KEM paths.
- `ECDSASigner` — a `crypto.Signer` for P-224/P-256/P-384/P-521 with the raw
  scalar in a `SecureBuffer` between operations. ECDSA is deliberately NOT
  reimplemented (per-signature nonce arithmetic is where implementations
  leak keys); each Sign transiently materializes a stdlib key via
  `ecdsa.ParseRawPrivateKey`, signs, and zeroes the transient's limbs, with
  the residue that can't be reached documented honestly. Deterministic
  RFC 6979 mode (nil `random`) verified against the RFC's test vectors and
  differentially fuzzed byte-identical against stdlib; generation uses
  candidate testing so the scalar is born inside the `SecureBuffer`.
- `RSASigner` — a `crypto.Signer` with the RSA key held as PKCS#1 or PKCS#8
  DER (auto-detected) in a `SecureBuffer`, transiently parsed per operation
  under the same wipe discipline, PKCS#1 v1.5 and PSS via stdlib.
  Signing-only by design (no `crypto.Decrypter`); the per-operation heap
  exposure of the full key is documented rather than downplayed.
- `AsSSH` — adapts any `crypto.Signer` to `golang.org/x/crypto/ssh`. For RSA
  keys the returned signer makes legacy `ssh-rsa` (SHA-1) unreachable on
  every path — negotiation offers only `rsa-sha2-512`/`rsa-sha2-256`,
  explicit requests for `ssh-rsa` error, and plain `Sign` (which x/crypto's
  own restricted signer still routes to SHA-1) is overridden to rsa-sha2-512.
- Runnable examples showing the two most common adoption points for a
  `crypto.Signer`: `ExampleECDSASigner_tlsCertificate` (self-signing an
  `x509.Certificate` and assembling a `tls.Certificate` — what
  `tls.Config.Certificates` expects) and `ExampleAsSSH_hostKey` (wiring an
  adapted signer into `ssh.ServerConfig.AddHostKey`).
- ML-KEM-768 accumulated known-answer test pinning the wrapper's keygen and
  decapsulation byte-for-byte to the standard library's FIPS 203
  implementation (upgrading it from round-trip-only), a published AES-256-GCM
  vector threaded through `SealFrom`/`OpenInto`, a `testing.AllocsPerRun` gate
  enforcing `OpenInto`'s zero-heap-escape, and a proof that `Sign` wipes its
  live transient key (not just the wipe helpers in isolation).

[Unreleased]: https://github.com/deadpoets/secmem/compare/secmem-crypto%2Fv0.13.0...HEAD
[secmem-crypto/v0.13.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.13.0
[secmem-crypto/v0.10.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.0
[secmem-crypto/v0.12.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.12.0
[secmem-crypto/v0.11.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.11.0
[secmem-crypto/v0.10.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.2
[secmem-crypto/v0.10.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.1
[secmem-crypto/v0.9.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.9.0
[secmem-crypto/v0.7.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.7.0
[secmem-crypto/v0.6.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.6.0
[secmem-crypto/v0.5.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.5.0
[secmem-crypto/v0.4.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.4.0
[secmem-crypto/v0.8.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.8.0
[secmem-crypto/v0.3.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.2
[secmem-crypto/v0.3.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.1
[secmem-crypto/v0.3.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.0
[secmem-crypto/v0.2.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.2.0
[secmem-crypto/v0.1.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.1.0
