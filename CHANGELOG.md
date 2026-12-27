# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This repository holds three Go modules that are versioned separately. A heading
such as `[secmem-crypto/v0.12.0]` or `[secmem-lint/v0.7.1]` names its module; a
heading with a bare version, such as `[0.8.3]`, is the core module, `secmem`.

While a module's version is `0.x`, its API may change between minor versions;
breaking changes are called out. `1.0.0` marks the stability commitment.

Dates are the day the release was tagged, in US Eastern time. Released entries are
not rewritten: a statement later found wrong has a line marked *Correction* below
it, with the date of the correction.

## Security fixes

The defects that could expose a secret, leave one unwiped, or act on the wrong
one. Take the newest release rather than the one in "Fixed in". "Before 0.8.0"
means every earlier release; the core's `1.0.0` release candidates came after
0.8.0 and are affected only where they are named. Each range was checked on
2026-12-27 by reading or searching the code at the first and the last affected
tag and at the fixing one; most were not reproduced by running the old release. A
*legacy build* is one without `GOEXPERIMENT=runtimesecret`.

To see which version your program uses: `go list -m github.com/deadpoets/secmem`.

**`secmem` (core)**

| Affected | Fixed in | What was wrong | Advisory |
|---|---|---|---|
| before 0.8.4; 1.0.0-rc.1 to rc.5 | 0.8.4; the next 1.0.0 release candidate, **not released yet** | `ReadFrom` and `NewBufferFromReader` accepted a secret cut short by a dropped connection as complete, with a nil error. On a release candidate, compare the length with what you expect | [GHSA-9m7h-5h3v-x3fm](https://github.com/deadpoets/secmem/security/advisories/GHSA-9m7h-5h3v-x3fm) |
| before 0.8.3; 1.0.0-rc.1 to rc.4 | 0.8.3, 1.0.0-rc.5 | Legacy builds: a garbage collection inside `Scrub` could leave the key in freed stack memory | [GHSA-hrq3-3h3x-4236](https://github.com/deadpoets/secmem/security/advisories/GHSA-hrq3-3h3x-4236) |
| before 0.8.0 | 0.8.0 | Windows: after `Seal` and `Unseal` a buffer was no longer locked, and could be written to the pagefile | [GHSA-3r5h-2wp7-397v](https://github.com/deadpoets/secmem/security/advisories/GHSA-3r5h-2wp7-397v) |
| before 0.8.0 | 0.8.0 | After `WipeAllSecrets`, reads succeeded and returned zeros, so a surviving process could sign or encrypt under an all-zero key | |
| before 0.8.0 | 0.8.0 | Two goroutines releasing the same `ArenaSlot` could wipe the slot's next owner's secret | |
| before 0.8.0 | 0.8.0 | Linux: `HardenProcess` set `no_new_privs` on one thread and reported it for the process | |
| before 0.8.0 | 0.8.0 | Windows: `Seal` on 4 GiB or more encrypted only part of it and reported success | |
| 0.2.0 to 0.7.0 | 0.8.0 | An `Unseal` that failed at its last step left a read-only buffer marked sealed with its plaintext readable | |
| before 0.7.0 | 0.7.0 | `InstallTerminationWipe`: with a signal inherited as ignored (`cmd &` in a script), the process wiped its keys and ran on with zeros | |
| before 0.7.0 | 0.7.0 | A `WipeAllSecrets` that ran while `NewBuffer` was copying missed the new secret | |
| 0.6.0 | 0.7.0 | `redact.Handler` wrote the bytes of a `SecureBuffer` in an unexported field to the log | [GHSA-jp56-435h-vxfj](https://github.com/deadpoets/secmem/security/advisories/GHSA-jp56-435h-vxfj) |
| 0.5.0 to 0.8.3 | 1.0.0-rc.1 | `httpauth` with no hosts named sent the credential to every host, redirect targets included. This was documented; it is now an error. **On 0.8, always name the hosts** | |
| 0.5.0 | 0.6.0 | `httpauth` sent the credential over cleartext `http://` to a listed host | |
| before 0.6.0 | 0.6.0 | When the function passed to `Scrub` panicked, its stack was not wiped | |
| before 0.6.0 | 0.6.0 | A released `ArenaSlot` handle that waited for the lock could read or overwrite the next owner's secret | |
| before 0.6.0 | 0.6.0 | Reading or copying a secret left it in CPU registers, which the Go scheduler could save to the stack | |
| before 0.6.0 | 0.6.0 | `redact.Handler` passed structs, maps and `[]byte` through unredacted, and ignored attribute names such as `password` | |
| 0.4.0 to 0.5.0 | 0.6.0 | 32-bit: after 2³² allocations, one buffer's `Destroy` could wipe and free another live buffer | |
| before 0.4.0 | 0.4.0 | A constructor that failed left the caller's plaintext unwiped, though documented to wipe it | |
| before 0.4.0 | 0.4.0 | Windows: after Ctrl-C the keys were wiped and the process ran on with zeros | |
| 0.3.0 | 0.4.0 | `WipeAllSecrets` could zero a different, live buffer without holding its lock | |
| before 0.4.0 | 0.4.0 | One long borrow could keep `WipeAllSecrets` from wiping other secrets | |
| before 0.4.0 | 0.4.0 | Linux: a child process started during an allocation could inherit the descriptor of a `memfd_secret` buffer | |
| before 0.4.0 | 0.4.0 | `redact` did not match JSON such as `{"password": "x"}` | |
| before 0.4.0 | 0.4.0 | Windows: after two failures inside one `Seal`, the buffer handed out ciphertext as the secret | |
| before 0.3.0 | 0.3.0 | Off amd64 and arm64, the compiler was free to remove the wipe. No Go release is known to have done so | |

**`secmem-crypto`**

| Affected | Fixed in | What was wrong | Advisory |
|---|---|---|---|
| 0.12.0 and before | the next release; **not released yet** | `GenerateDicewarePassphrase` left the random bytes that chose each word on the heap, in builds without `GOEXPERIMENT=runtimesecret` | |
| 0.7.0 to 0.12.0 | the next release; **not released yet** | `HMACInto` and `HKDFInto` could compute a wrong value, without an error, when given a hash constructor whose digest has input already absorbed. `sha256.New` and the like are not affected | |
| before 0.12.0 | 0.12.0 | Legacy builds: the core's `Scrub` defect above, for every key type. A program that also requires core 0.8.3 has that part fixed. `Encapsulate` had the same defect on its own, and needs 0.12.0 | [GHSA-hrq3-3h3x-4236](https://github.com/deadpoets/secmem/security/advisories/GHSA-hrq3-3h3x-4236) |
| 0.8.0 to 0.9.0 | 0.10.0 | An error from a tampered PBES2 key file could contain bytes of the private key | [GHSA-wj7v-8x84-p8pp](https://github.com/deadpoets/secmem/security/advisories/GHSA-wj7v-8x84-p8pp) |
| before 0.10.0 | 0.10.0 | `RSASigner` built from PKCS#8 left a copy of the whole key on the heap for every signature | |
| 0.5.0 to 0.9.0 | 0.10.0 | `Argon2Workspace` put the password in ordinary heap memory for inputs over 4096 bytes, and wiped it afterwards | |
| 0.6.0 to 0.7.0 | 0.8.0 | An EC key file with a damaged public key field opened without the check against the private key | |
| before 0.7.0 | 0.7.0 | `MLKEM768Key` left its seed on the heap after every use | |
| before 0.7.0 | 0.7.0 | `Encapsulate` left the encryption randomness on the heap; with the public ciphertext it gives the shared key | |
| before 0.6.0 | 0.6.0 | `MarshalOpenSSHPrivateKey` left parts of the private key in heap memory | |
| before 0.4.0 | 0.4.0 | `HKDFInto` computed its key-equivalent intermediate value outside the `Scrub` window | |
| before 0.4.0 | 0.4.0 | `OpenInto` reported success, with the plaintext on the heap and the buffer unwritten, when an AEAD did not write in place | |

These could end the process or refuse to work, and exposed nothing:

| Module | Affected | Fixed in | What was wrong |
|---|---|---|---|
| core | 0.8.0 to 0.8.1; 1.0.0-rc.1 to rc.3 | 0.8.2, 1.0.0-rc.4 | Linux with 64 KiB pages: every `Seal` failed |
| core | before 0.8.1; 1.0.0-rc.1 | 0.8.1, 1.0.0-rc.2 | Linux, on kernels that charge `memfd_secret` memory per page fault: an allocation over the limit killed the process with `SIGBUS` |
| core | before 0.8.0 | 0.8.0 | Linux: a refused `memfd_secret` allocation could unmap memory in use elsewhere in the program and crash it |
| core | 0.1.0 | 0.2.0 | Writing to a buffer or releasing a slot after `ReadOnly` crashed the process |

## [Unreleased]

### Changed

- **`Seal` encrypts the buffer on every platform**, not only on Windows. A
  sealed secret was plaintext behind `PROT_NONE`, which `/proc/<pid>/mem`, a
  dump and a RAMBleed side channel all go around; they now get ciphertext. The
  key is derived from the 16 KiB prekey the seal tag already used, and exists
  only while `Seal` or `Unseal` runs, so decrypting takes an exact read of the
  whole prekey. It does not protect against a complete memory image, which has
  the prekey too. On Windows `CryptProtectMemory` stays, on top. No API changes
  and no more locked memory. What does change:
  - A `Seal` and `Unseal` pair costs about 0.12 ms more for a one-page buffer
    (59 to 176 µs on a 2025 desktop), and about 1.3 ms more for 64 KiB.
  - `WithUnauthenticatedSeal` turns off the encryption with the tag, since both
    need the prekey. Off Windows such a buffer is still plaintext while sealed.
  - A buffer that is sealed when `WipeAllSecrets` wipes it, or when the garbage
    collector frees it, no longer has its overflow canary checked, as was
    already so on Windows. `Destroy` still checks it.
- **`Secret.ConstantTimeEqual` returns `(bool, error)`**, like
  `SecureBuffer.ConstantTimeEqual`. It returned `false` for a destroyed, wiped or
  sealed `Secret`, which reads as "wrong password". Everyone who calls it has to
  take the second result, and check it first: `ErrDestroyed`, `ErrWiped` and
  `ErrSealed` mean that nothing was compared.
- **`httpauth`: a request to a listed host on a port that no entry admits fails
  with `ErrHostMismatch`.** It went out without the credential and came back as a
  401. The same now holds for a listed name with a trailing dot, a listed address
  written another way, and an https request to a host listed only as `http://`
  (that one was `ErrInsecureScheme`). The error names the request, the entries,
  and the entry to add. Hosts that no entry names still pass through without the
  credential. If you use one client for two ports of one host and want the
  credential on only one, use a second client for the other.
- **`httpauth`: the default port matches whether or not it is written.**
  `api.example.com` and `api.example.com:443` admit the same https requests, and
  likewise port 80 for http. Nothing else gets the credential that did not
  before.
- **`httpauth`: `WithHosts` refuses entries that could never match**: an IPv6
  address without brackets, a port that is not a number from 1 to 65535, and
  wildcards. The constructor returns `ErrInvalidConfig` and says what to write.
- **`Capabilities.Warnings` has other text.** The Windows line about an idle
  process being paged out is gone, because Microsoft documents that locked pages
  stay out of the pagefile. A `WithClosedAtRest` buffer on Windows gets a line,
  because its page is unlocked, and in plaintext, between uses. The "no kernel
  isolation" line now says that hibernation writes the memory to disk, and on
  linux/amd64 and arm64 that `memfd_secret` needs the boot option
  `secretmem.enable=y` before Linux 6.5. Do not match these strings in code; use
  the fields.
- **`redact`: a rule or an allowlist entry with a nil pattern panics when the
  `Sanitizer` is built**, and the message says which one. It used to panic in the
  first call that logged something.
- **`redact` redacts four more keys by default**: `secretkey`, `secretaccess`,
  `secretaccesskey` and `signingkey`, written as one word. The text rules knew
  them and the key list did not. The documentation now says what v1 freezes: the
  API, not the set of strings that get redacted.
- **`secmem-crypto`: every key type has `Seal` and `Unseal`**, and so do the
  `Signer` and `DecapsulationKey` interfaces. Until now only `MLDSASigner` had
  them, so a key returned by `ParsePrivateKey` could not be sealed while idle.
  `Seal` waits for operations in progress; the public half keeps working; any
  other use returns an error wrapping `secmem.ErrSealed`. Sealing is for idle
  keys: a `Seal` and `Unseal` pair costs more than an Ed25519 signature.
- **`secmem-crypto`: only this module can implement `Signer` and
  `DecapsulationKey`.** Both have an unexported method now, so a later minor
  release can add methods to them. **Breaking** for a type outside this module
  that implements one, such as a test fake: embed the interface in the struct
  and define the methods the test needs. The `Signer` documentation shows how.
- **`secmem-crypto`: `X25519Key` computes its public key once, at
  construction.** `PublicKey` no longer borrows the scalar, so it works while
  the key is sealed and after `Destroy`, as `Public` does on the signers. It
  returns an error only for a nil or zero-value key. Building a key costs about
  36 µs more, and `NewX25519Key` now refuses a sealed buffer with `ErrSealed`
  where it used to accept one. Unseal the buffer first.
- **`secmem-crypto`: `X25519Key.ConstantTimeEqual` returns `(bool, error)`**.
  It returned false for a destroyed or sealed key, which reads as "different
  key". **Breaking**: take the second result and check it.
- **`secmem-crypto`: encrypted OpenSSH files are written with 24 bcrypt rounds**
  (`OpenSSHKDFRounds`), up from 16. This is what ssh-keygen has written since
  OpenSSH 9.4. Existing files still open, here and in OpenSSH, which reads
  the count from the file. Writing or opening one takes half as long again
  (about 80 to 120 ms on a 2025 desktop). To keep 16, pass
  `OpenSSHPassphraseParams{Rounds: 16}`.
- **`secmem-crypto`: the documentation says which constants may change in a
  minor release.** They are the costs written into key files
  (`OpenSSHKDFRounds`, `PKCS8KDFIterations`) and the limits on reading them
  (`MaxOpenSSHKDFRounds`, `MaxPBKDF2Iterations`, `MaxScryptMemory`,
  `MaxScryptWork`). Use the constants, not their values. The Argon2 defaults
  never change, because a derived key depends on them.
- **`secmem-lint`: the `json.Unmarshal` finding says what to do.** Plain `string` and
  `[]byte` fields are heap copies. Give each secret field an `UnmarshalJSON` that
  calls `secmem.NewSecret`, then suppress the line. What is reported is the same.

### Added

- **`secmem-crypto`: `ParsePrivateKey` and `ParsePrivateKeyWithPassphrase` open
  ML-DSA keys** from PKCS#8 files (RFC 9881), in builds made with Go 1.27 or
  later, and return an `*MLDSASigner`. The file must hold the seed: alone, as Go
  writes it, or with the expanded key, as `openssl genpkey` does by default and
  `crypto/x509` refuses. The two are compared in locked memory, and a file whose
  halves are different keys is refused. A file with only the expanded key is
  `ErrUnsupportedKey`. A program that switches on the returned type may now see
  one it did not before.
- **`secmem-crypto`: `ParseDecapsulationKey` and
  `ParseDecapsulationKeyWithPassphrase` open ML-KEM-768 and ML-KEM-1024 keys**
  from PKCS#8 files (RFC 9935), which `crypto/x509` does not read. The rules are
  those for ML-DSA above: the seed must be there, and an expanded key beside it
  must match. They return the new `DecapsulationKey` interface, holding an
  `*MLKEM768Key` or `*MLKEM1024Key`. In FIPS 140-3 mode they are refused without
  `AllowOutsideFIPSModule`, as those types are.
- **`secmem-crypto`: `ParseX25519Key` and `ParseX25519KeyWithPassphrase` open
  X25519 keys** from PKCS#8 files (RFC 8410), as openssl and Go write them. In
  FIPS 140-3 mode they are refused without `AllowOutsideFIPSModule`.
- **`secmem-crypto`: `MarshalPKCS8PrivateKey` and
  `MarshalPKCS8PrivateKeyWithPassphrase`** on `Ed25519Signer`, `X25519Key`,
  `MLDSASigner`, `MLKEM768Key` and `MLKEM1024Key` write a PKCS#8 PEM file into a
  buffer, ML-DSA and ML-KEM keys as the seed alone. The passphrase form is PBES2
  with PBKDF2-HMAC-SHA-256 at 600 000 iterations (`PKCS8KDFIterations`) and
  AES-256-CBC, which openssl opens. There is still no export for RSA and ECDSA.
- **`secmem-crypto`: `MarshalPKCS8PrivateKeyWithPassphraseParams`** on the same
  types can protect the file with scrypt instead (`PKCS8Scrypt`: N=16384, r=8,
  p=5), so that every guess at the passphrase costs 16 MiB. openssl opens it with
  its default limits. Writing or opening one locks a little over 16 MiB; where
  that is refused the call fails and does not use PBKDF2.
- **`secmem-lint`: R1 covers the new `Marshal` methods**: calling one inside the
  same key's `WithSeed` is reported.
- **`Secret.Buffer`** returns the `*SecureBuffer` behind a `Secret`, for
  `httpauth` and `secmem-crypto`, which take one. It is the same buffer, not a
  copy: destroying either destroys both. For the zero `Secret` it is a destroyed
  buffer, never nil.
- **`Secret.WithBytesErr`**, like the method of `SecureBuffer`.
- **`Secret.Format`**, so that verbs such as `%d` print `[REDACTED]`. They
  printed the address of the buffer, never its contents.
- **`httpauth.ErrHostMismatch`**; see above.
- **An example of how to take a token out of a JSON document** without leaving
  it in the document. The `Secret` documentation told you to decode it into a
  `[]byte`, which `encoding/json` treats as base64.
- **`secmem-lint`: L2 reports an exit that skips a deferred `Destroy`.** `os.Exit`,
  `log.Fatal` and the fatal calls of logrus, zap and klog end the process without
  running deferred calls, so the secret is not wiped. On by default, so a lint run
  that passed may now fail. Return an error and exit afterwards, or call
  `secmem.WipeAllSecrets()` first. `t.Fatal` is not reported.
- **`secmem-lint`: E5 reports `CopyOut` into a slice or array that the same
  function made and never wipes.** On by default outside `_test.go` files; `-strict`
  covers those too. Borrow the secret with `WithBytes`, or add
  `defer secmem.SecureWipe(dst)`.
- **`secmem-lint`: the rules know `Secret.Buffer`, `Secret.WithBytesErr`, and
  `Seal` and `Unseal` on every key type.** Calling one that takes the lock inside
  the same key's borrow is reported. `X25519Key.PublicKey` no longer is, because
  it no longer takes the lock.

### Removed

- **`secmem-crypto`: `WipeEd25519Scalar`.** It put a type of
  `filippo.io/edwards25519` in this module's API. **Breaking**: a caller can do
  the same with `s.Set(edwards25519.NewScalar())`.

### Fixed

- **`secmem-crypto`: `GenerateDicewarePassphrase` left the random bytes that
  chose each word on the heap**, two per word, in builds without
  `GOEXPERIMENT=runtimesecret`. `crypto/rand.Int` reads them into a slice of its
  own. They are now read into the locked buffer and wiped with its tail; the same
  random bytes still give the same passphrase. Affected: every earlier release.
- **A secret read from a source that failed part-way was accepted as complete.**
  `SecureBuffer.ReadFrom` and `NewBufferFromReader` treated `io.ErrUnexpectedEOF`
  from the source as the end of the data. `net/http` returns that error when a
  connection drops in the middle of a response, so a key fetched over HTTP could
  come back shortened, with a nil error. An error returned together with the last
  bytes was lost too. Both functions now return every error but `io.EOF`, and
  store nothing. Every release before `v0.8.4` is affected, and `rc.1` to `rc.5`. If you fill a buffer
  from a network source, upgrade, or compare the length with what you expect. A
  source that ends early with a plain `io.EOF` is still not an error.
- **`ArenaSlot.IsLive` returned true after the arena was destroyed or wiped.** It
  returns false now. No access was possible either way: every method already
  returned an error.
- **The termination wipe did not report its own errors.** An overwritten canary
  that it found was dropped. It is logged with `slog.Error` before the process
  ends.
- **A refused lock now says what to do.** The error gives the lock budget and
  names `EnsureMemlockLimit`, when the budget can be the cause. `errors.Is`
  still finds the system's error.
- **`redact`: a nil option is ignored** by `NewSanitizer` and `NewHandler`; it
  was a nil dereference.
- **`secmem-crypto`: `HMACInto` and `HKDFInto` could return the wrong value
  without an error** when the hash constructor returned a digest with input
  already absorbed, such as a restored midstate. The digest was checked only the
  first time its type was seen, so after one ordinary call the absorbed input
  was ignored. Affected: 0.7.0 to 0.12.0. It is now checked on every call (0.05
  to 0.25 µs) and such a digest goes through `crypto/hmac`: right answer on a
  runtimesecret build or with `AllowHeapTransients`, `ErrHeapTransients`
  otherwise. Callers passing `sha256.New` and the like are not affected. Others
  should recompute what they stored.
- **`examples/password-login` could register a shortened password.** A read error
  part way through was treated as Enter. It now aborts and uses nothing. Input
  that ends without a newline is refused as well, for `register` and `login`,
  because a pipe whose writer died looks the same. `printf secret |` needs a
  `\n`; `echo secret |` works.

### Repository

No effect on users of the modules.

- **CI fails a change that breaks the API of a stable v1 release.** For 0.x and
  pre-releases it still only warns. A v2 changes the module path to `/v2` in the
  same pull request, which the check accepts.
- **CodeQL analyzes `secmem-crypto` and `secmem-lint`.** Neither had been analyzed
  before: the job passed while extracting no file of either.
- **`make fuzz` works**, for every fuzz target in the core and `secmem-crypto`.
  `make fuzz FUZZTIME=5s` sets the time per target. The nightly job uses the same
  script.
- **The pre-push check looks at every commit**, so a key file added in one commit
  and removed in a later one is found. Contributors: run
  `bash .github/scripts/install-hooks.sh` again.
- **Staticcheck is 2026.2.2**, installed as released. The separate tool module is
  gone.

## [0.8.4] - 2026-12-27

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.3. Every program that fills a buffer with `ReadFrom` or
`NewBufferFromReader` should take it.

### Fixed

- **`ReadFrom` and `NewBufferFromReader` report a source that was cut off.** They
  took `io.ErrUnexpectedEOF` for a normal end, and that is what `net/http`
  returns when a connection drops partway through a response. A shortened secret
  was stored with no error; only the byte count showed it. Now any error but a
  plain `io.EOF` is returned and nothing is stored. That includes an error that
  arrives with the last bytes. A source that ends early with `io.EOF` still
  succeeds, so keep checking the count.
  Affected: every release before this one, and `1.0.0-rc.1` to `rc.5`.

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

## [secmem-lint/v0.7.1] - 2026-12-26

The analyzer knows the key types `secmem-crypto` v0.12.0 adds.

### Added

- **Knows `MLKEM1024Key`.** Calling `Decapsulate` or `Destroy` on a key from
  inside its own `WithSeed` closure is reported.
- **Knows `MLDSASigner`.** Calling `Sign` or `SignMessage` on a signer from
  inside its own `WithSeed` closure is reported, like the other keys: `Sign`
  asks the seed's buffer whether it is sealed, a read acquire on the lock the
  borrow holds.

## [1.0.0-rc.5] - 2026-12-26

The fifth release candidate for 1.0: one fix on top of rc.4, for keys left on
the stack on builds without `GOEXPERIMENT=runtimesecret`. The same fix is in
0.8.3 for the 0.8 line. A pre-release is never selected by `go get` on its own;
ask for `@v1.0.0-rc.5` to try it.

### Changed

- **`golang.org/x/sys` moves to v0.51.0.**

### Fixed

- **`Scrub` and `ScrubErr` keep the collector from moving the stack on a legacy
  build.** A garbage collection inside the window could move the goroutine to a
  smaller stack and free the old one with `fn`'s secrets on it, out of reach of
  the exit wipe. This was listed as a theoretical limit; measured, it left keys
  behind from every `secmem-crypto` type that relies on `Scrub`: Ed25519, X25519,
  HKDF, HMAC, Argon2 and key parsing. On amd64 and arm64 the window now holds
  enough of the stack in use that the collector leaves it alone. A window costs
  about 1.5 µs more. `runtime/secret` builds were never affected.
  Affected: every release before 0.8.3, and the first four 1.0 release
  candidates.

## [0.8.3] - 2026-12-26

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.2. Every program that uses `Scrub` or `secmem-crypto` on a build
without `GOEXPERIMENT=runtimesecret` should take it.

### Fixed

- **`Scrub` and `ScrubErr` keep the collector from moving the stack on a legacy
  build.** A garbage collection inside the window could move the goroutine to a
  smaller stack and free the old one with `fn`'s secrets on it, out of reach of
  the exit wipe. This was listed as a theoretical limit; measured, it left keys
  behind from every `secmem-crypto` type that relies on `Scrub`: Ed25519, X25519,
  HKDF, HMAC, Argon2 and key parsing. On amd64 and arm64 the window now holds
  enough of the stack in use that the collector leaves it alone. A window costs
  about 1.5 µs more. `runtime/secret` builds were never affected.
  Affected: every release before this one.

## [1.0.0-rc.4] - 2026-12-25

*Correction, 2026-12-27:* this release was tagged on 2026-12-26.

The fourth release candidate for 1.0: one fix on top of rc.3, for Linux
kernels with pages larger than 16 KiB. The same fix is in 0.8.2 for the 0.8
line. A pre-release is never selected by `go get` on its own; ask for
`@v1.0.0-rc.4` to try it.

### Changed

- **`KERNELS.md`: the first row for 1.0.0-rc.3**, Ubuntu 26.04.1's
  7.0.0-44-generic on amd64, a kernel that charges `memfd_secret` per fault.
  Every stage passed, 3/3 proofs.
- **`go.mod` carries `toolchain go1.27.5`**, the release CI pins. CI moves to
  go1.27.5 and go1.26.12, both security releases.

### Fixed

- **Linux: `Seal` works on kernels with pages larger than 16 KiB.** Sealing
  keeps a 16 KiB prekey in locked memory, and the code required that to fill
  its pages exactly. On a 64 KiB-page kernel (some arm64 and ppc64
  distributions) it does not, so every `Seal` returned "seal prekey:
  allocation is not page-exact". Nothing else was affected: buffers,
  arenas and borrows work there, and the failure is an error, not a leak.
  Affected: 0.8.0, 0.8.1 and the three 1.0 release candidates. Found by the
  gauntlet on Ubuntu's 7.0.0-38-generic-64k; 4 KiB and 16 KiB pages were
  never affected.

## [0.8.2] - 2026-12-25

*Correction, 2026-12-27:* this release was tagged on 2026-12-26.

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.1, and the Go toolchain move.

### Changed

- **`go.mod` carries `toolchain go1.27.5`**, the release CI pins. CI moves to
  go1.27.5 and go1.26.12, both security releases.

### Fixed

- **Linux: `Seal` works on kernels with pages larger than 16 KiB.** The fix
  described under 1.0.0-rc.4 above, backported. Affected: 0.8.0 and 0.8.1.

## [1.0.0-rc.3] - 2026-11-22

The third release candidate for 1.0. One addition to the API, so that a
refused `Probe` reports the refusal, and no change to what the library does
with a secret. The rest is a dependency bump, tests and documentation. A
pre-release is never selected by `go get` on its own; ask for `@v1.0.0-rc.3`
to try it.

### Added

- **`Capabilities.ProbeErr`: a refused probe says it was refused.** When the
  allocation `Probe` makes is refused, at a zero `RLIMIT_MEMLOCK` or with the
  lock budget spent, the report used to be an allocation with no protection,
  and `Warnings` said the memory was on the Go heap and could reach swap. No
  constructor does that: each returns the error and allocates nothing.
  `ProbeErr` now carries that error, `Warnings` leads with the refusal and
  keeps only the process-wide lines, and `String` prints `REFUSED(...)` in
  place of a list of missing protections. Reports about a buffer or arena
  are unchanged.

### Changed

- **`golang.org/x/sys` moves to v0.50.0.**
- **`kernel-gauntlet.sh`: the run a `KERNELS.md` row records is now a
  script.** Its first run, on Ubuntu 26.04's 7.0.0-44-generic, found two
  things in the tests and nothing in the library: the KSM opt-out test looked
  its control mapping up by start address, which fails when the kernel merges
  that mapping into a neighbour, and the allocation-count proofs ran under
  `-asan`, where they count the sanitizer's allocations. Both are fixed; no
  CI lane runs `-asan`.
- **`ENVIRONMENTS.md`: rootless containers are measured, not reasoned.** The
  suites were run in rootless podman at its default memlock limit, where
  everything passes on `memfd_secret`, and at 64 KiB, where six small buffers
  fit, the library fails closed after them, and the test suites do not pass.
- **Tests skip on a refused lock instead of failing.** The core and
  `secmem-crypto` tests now skip when the OS refuses to lock memory, so a
  host with a small lock budget reports skips with the kernel's reason and
  not failures. CI is unchanged: its lanes fail on any skip that is not
  allowlisted. Runnable examples cannot skip and still exit on a refusal.
  Tests only.

### Fixed

- **The vector-register proofs no longer fail when the runtime copies the
  stack under them.** A collection can move a goroutine to a smaller stack,
  and the copy goes through the vector registers. When it landed between a
  window's clear and the test's dump, the dump showed stack words and the
  proof failed, about once in 3,000 runs. The proofs now repeat an attempt
  if, and only if, the stack is shown to have moved during it; residue with
  the stack in place still fails at once. Tests only, in the core and
  `secmem-crypto`.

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

## [secmem-lint/v0.7.0] - 2026-11-22

No change to the analyzer. Minor because the module's dependency floor
rises, which is how `gorelease` classifies it.

### Changed

- **`golang.org/x/tools` moves to v0.53.0** (was v0.52.0).

## [1.0.0-rc.2] - 2026-11-14

The second release candidate for 1.0: one fix on top of rc.1, for Linux
kernels that charge `memfd_secret` per fault. The same fix is in 0.8.1 for the
0.8 line. A pre-release is never selected by `go get` on its own; ask for
`@v1.0.0-rc.2` to try it.

### Fixed

- **Linux: an over-budget `memfd_secret` allocation is an error again, not a
  `SIGBUS`.** Kernels carrying "mm/secretmem: properly account locked pages"
  (mainline since September 2026, backported to stable kernels as a security
  fix; Ubuntu 26.04's 7.0.0-1019-azure has it) no longer refuse a secretmem
  mapping that exceeds `RLIMIT_MEMLOCK`. They charge each page when it is
  first faulted and answer a fault over the limit with `SIGBUS`. Every
  earlier release left the pages to fault on first use, so on such a kernel a
  constructor succeeded and the process died at a later write, where the old
  kernels returned an error. The allocator now faults every page in before it
  returns, through a syscall so that a refusal is an errno, and falls through
  to mmap+mlock as for any other `memfd_secret` refusal. On those kernels the
  secretmem budget is per user, `CAP_IPC_LOCK` does not lift it, and the
  guard pages are no longer charged; `ENVIRONMENTS.md` and `ADOPTION.md` have
  the details.

### Changed

- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins. CI moves to
  go1.27.4 and go1.26.11.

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

## [secmem-lint/v0.6.2] - 2026-11-14

No change to the analyzer.

### Changed

- **The module ships its own `LICENSE` and `NOTICE`**, for the reason given
  under secmem-crypto v0.10.2.
- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins.

## [0.8.1] - 2026-11-14

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.0.

### Fixed

- **Linux: an over-budget `memfd_secret` allocation is an error again, not a
  `SIGBUS`.** Kernels carrying "mm/secretmem: properly account locked pages"
  (mainline since September 2026, backported to stable kernels as a security
  fix; Ubuntu 26.04's 7.0.0-1019-azure has it) no longer refuse a secretmem
  mapping that exceeds `RLIMIT_MEMLOCK`. They charge each page when it is
  first faulted and answer a fault over the limit with `SIGBUS`. Every
  earlier release left the pages to fault on first use, so on such a kernel a
  constructor succeeded and the process died at a later write, where the old
  kernels returned an error. The allocator now faults every page in before it
  returns, through a syscall so that a refusal is an errno, and falls through
  to mmap+mlock as for any other `memfd_secret` refusal. On those kernels the
  secretmem budget is per user, `CAP_IPC_LOCK` does not lift it, and the
  guard pages are no longer charged; `ENVIRONMENTS.md` and `ADOPTION.md` have
  the details.

### Changed

- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins.

## [1.0.0-rc.1] - 2026-10-22

The first release candidate for 1.0. 1.0 is the stability commitment:
after it, removing or renaming anything exported needs a new module path, so
this release makes every break the API pass decided on, and each entry below
that breaks callers says what to write instead. Also here: the destroy-time
quarantine and `WithClosedAtRest`, an `httpauth` that will not be built
without being told which hosts get the credential, and every package's
documentation checked against the code. A pre-release is never selected by
`go get` on its own; ask for `@v1.0.0-rc.1` to try it.

### Added

- **`WithoutMemfdSecret`**, a constructor option that skips the Linux
  memfd_secret tier and allocates the locked anonymous mapping directly. The
  kernel refuses to pin secretmem pages, so a buffer handed to O_DIRECT I/O,
  io_uring registered buffers, `vmsplice` or `process_vm_readv` needs it. It
  replaces `NewSyscallSafeBuffer` and also applies to `NewEmptyBuffer`,
  `NewBufferFromReader` and `NewArena`, which the old constructor could not
  serve.
- **`WithClosedAtRest`: a buffer that is no-access except while in use.** A
  construction option for `SecureBuffer`. The pages are `PROT_NONE` /
  `PAGE_NOACCESS` at rest, opened for a borrowing callback or an access
  method and closed when the last concurrent one ends, so a stray read
  elsewhere in the process, or a slice kept from an earlier callback, faults
  instead of reaching the secret. It costs two page-protection system calls
  per use that finds the buffer closed (about 2 µs per borrow against 13 ns
  measured on both Linux and Windows); buffers built without it are not
  slowed. On Windows a closed page is not locked, so its plaintext is
  pageable while closed; `Seal` encrypts for that reason and this option does
  not. It is off by default, reported as `Capabilities().ClosedAtRest`, and
  refused by `NewArena`.
- **Destroy-time quarantine (Linux, Windows).** `Destroy` used to unmap a
  region, and the next allocation was usually given the same addresses, so a
  slice wrongly retained from a callback became a view of a different live
  buffer. A destroyed region is now wiped and then kept as a no-access
  reservation with nothing behind it: such a slice faults, and nothing can be
  allocated there. A held region costs address space only, no memory and no
  lock budget. The quarantine is a FIFO bounded by `SetQuarantineLimits`
  (default 4096 regions / 4 GiB of address space, 64 regions / 16 MiB on
  32-bit; zero turns it off), so the protection covers the most recently
  destroyed regions and lapses on eviction. Reported as
  `Capabilities().DestroyQuarantine`; not implemented on macOS, where the
  replacement mapping has not been run. On Linux the region is replaced with
  `MAP_FIXED`; if that fails, the range is left as it is and `Destroy`
  returns the error, because a failed `MAP_FIXED` can leave a hole another
  mapping now occupies (the case fixed for allocation in 0.8.0).

### Changed

- **`NewBufferFromReader` returns `(*SecureBuffer, error)`, and the buffer's
  `Len` is the number of bytes read.** A source shorter than `size` used to
  give a buffer of `size` bytes with a zero-filled tail and a count the caller
  had to check, so a 20-byte file read as a 32-byte key became a key padded
  with zeros. Now it gives a 20-byte buffer; where a secret must have an
  exact length, check `Len`. An empty source is still refused with `io.EOF`.
  Write `buf, err := NewBufferFromReader(r, size)`.
- **`Capabilities.RegisterScrub` is `Capabilities.RuntimeSecret`**, and its
  `String()` flag is `runtime-secret`. It reports `runtime/secret`, not
  register clearing: since the register clears shipped, `RegisterScrub=false`
  next to `GPRegisterClear=true` read as a contradiction.
- **`HardenProcess` takes no arguments.** Its `context.Context` was unused.
  Write `secmem.HardenProcess()`.
- **`HardenLevel` bits have fixed values:** `HardenNoDump` 1, `HardenNoNewPriv`
  2, `HardenStrictHandles` 4, `HardenNoDynamicCode` 8. They were assigned by
  `iota` after `HardenNone`, which left bit 0 unused and would have moved them
  had a constant been inserted. Code that tests bits by name is unaffected.
- **`redact.Option` is `redact.SanitizerOption`, and it configures the
  constructor only.** Options were functions of `*Sanitizer`, so
  `redact.WithMaxLen(n)(shared)` changed a Sanitizer documented as immutable
  and safe for concurrent use. They now act on unexported settings, and
  `NewSanitizer` copies the rules and allowlist slices, so later changes to
  the caller's slices do not reach it. The new name sits beside
  `HandlerOption`. Code that only passes options to `NewSanitizer` is
  unaffected; code that names the type writes `redact.SanitizerOption`.
- **The memfd_secret tier is attempted on linux/amd64 and linux/arm64 only.**
  It was attempted on every 64-bit Linux, although the isolation proofs have
  only run on those two and the documentation said so. Other architectures
  get the locked anonymous mapping, as 32-bit builds always did.
- **`httpauth`: a `Transport` is built only by its constructors, is
  immutable, and requires a host decision.** It was configured through
  exported fields, so a Transport in use could be changed under concurrent
  requests, could be built incoherently (a Basic transport with a `Prefix`
  it ignored), and, when the host list was left out, injected the
  credential into every request, including after a redirect to another
  domain: this transport sits below `http.Client`, so the Client's own
  stripping of `Authorization` on such a redirect does not apply. Now
  `NewBearer`, `NewHeader` and `NewBasic` take options and return
  `(*Transport, error)`; construction fails with the new `ErrNoHosts` unless
  `WithHosts(...)` or, deliberately, `WithAnyHost()` is given, and with the
  new `ErrInvalidConfig` for a header name that is not an HTTP token, a
  prefix containing CR, LF or NUL, or a malformed host entry; a nil token is
  `ErrNoToken` and a ':' in a Basic username `ErrBasicUsername`, both at
  construction. Migration: `httpauth.NewBearer(tok, nil, "api.example.com")`
  becomes `httpauth.NewBearer(tok, httpauth.WithHosts("api.example.com"))`;
  a `base` argument becomes `WithBase(rt)`, and `AllowInsecureHTTP = true`
  becomes `WithInsecureHTTP()`.
- **`httpauth`: an empty token is refused as "httpauth: token is empty".**
  A live token truncated to nothing used to fail the request with an
  offset-out-of-range error from the buffer. A destroyed, wiped or sealed
  token still reports that state.
- **Error messages:** `ErrDestroyed` reads "secure memory has been destroyed"
  (it covers arenas too); `ErrRuntimeSecretInactive` and the errors
  `HardenProcess` returns carry the `secmem:` prefix like every other error.
  `errors.Is` is unchanged.
- **Documentation:** comments at the top of platform files no longer render
  as part of the package documentation, and exported docs no longer name
  unexported identifiers or source files. Every package's godoc and every
  repository document was checked against the code; the corrections are too
  many to list and change no behaviour.
- **`SecureArena` reuses released slots first-in, first-out.** The free list
  was last-in, first-out, so the slot a caller had just released was the next
  one handed out, and a slice wrongly kept from the old tenant's callback
  pointed at the new tenant's secret at once. A released slot now goes to
  the back of the list. That delays the reuse and does not prevent it: the
  arena documentation now says slots are not isolated from a retained slice
  (the quarantine and `WithClosedAtRest` work on whole mappings), and to give
  a secret its own `SecureBuffer` where that matters. Measured cost: none on
  the contended path, up to about 10% on a serial acquire/release loop over
  a large arena.
- **The core's `go.mod` carries `toolchain go1.27.3`**, the release CI pins.
  A local `go` switches to it by itself; consumers ignore the line. CI moves
  to go1.27.3 and go1.26.10 (GO-2026-6809, `crypto/x509`).
- **The Go pins are checked, not remembered.** `go-current.sh` fails when a
  pin is not the newest patch of its release, when the pin sites disagree, or
  (with `--local`) when the go that runs is not the pin. It runs on every PR
  and every six hours, in `release.sh`, and in the pre-push hook.

### Removed

- **`ErrArenaDestroyed`.** `SecureArena` and `ArenaSlot` methods return
  `ErrDestroyed` after `Destroy`, as buffers do, and `ErrWiped` (which wraps
  it) after `WipeAllSecrets`, so one `errors.Is(err, ErrDestroyed)` covers
  every way an object dies; before, neither sentinel caught both for an
  arena. Use `ErrDestroyed`.
- **`NewSyscallSafeBuffer`.** Use `NewBuffer(raw, WithoutMemfdSecret())`; the
  option (Added, below) works on every constructor.

  *Correction, 2026-12-27:* "Added, below" here and "Changed, below" in the next
  item refer to sections above this one.
- **`HardenSeccomp`.** It was reserved and never set. The remaining
  `HardenLevel` bits have explicit values (Changed, below).
- **`RuntimeSecretEnforced` and the `devmode` build tag.** Whether an
  inactive `runtime/secret` layer is fatal is the application's policy:
  treat `AssertRuntimeSecret`'s error as fatal, or downgrade it behind a flag
  or tag of your own.
- **`HasCLFLUSHOPT`.** It only reported a speed detail; whether the wipe
  flushes is `Capabilities.FlushedWipe`.
- **`TerminationWipeTimeout`.** An exported constant's value is frozen with
  the API. The termination handler still waits five seconds for
  `WipeAllSecrets`, as documented on `InstallTerminationWipe`.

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

## [secmem-lint/v0.6.1] - 2026-10-22

Two bugs in v0.6.0's suppression and wrapper handling. No API change; a
project that relied on a bare `//nolint // reason` not suppressing anything
sees fewer findings, and one with multi-closure wrappers may see more.

### Fixed

- **`secmem-lint`: `//nolint // reason` suppresses a finding**, as the
  documentation said. Only an exact `//nolint` did; the common form with an
  explanation after it was ignored. Directives now follow golangci-lint's
  grammar: a bare `nolint` covers every linter, and `nolint:<list>` covers
  secmem-lint only when the list names `secmem-lint` or `all`.
- **`secmem-lint`: every closure a borrowing wrapper forwards is checked.** A
  wrapper that forwards two or more closure parameters had only the first
  one's argument checked at its call sites, so a leak in another went
  unreported, including the `-strict` report of an unresolvable closure.

## [secmem-lint/v0.6.0] - 2026-10-22

*Correction, 2026-12-27:* this release was tagged on 2026-10-21 (the 22nd in
UTC).

The analyzer reports `ExposeString` as it reports `string(b)`, and checks
the closures passed to a function that forwards one to a borrowing accessor.
No exported API changed; this is a minor rather than a patch because the new
findings can fail a downstream CI run that passed before.
`golang.org/x/tools` moves to v0.52.0.

### Added

- **`secmem-lint`: `ExposeString` is an E4 finding wherever it is written**
  ([#159](https://github.com/deadpoets/secmem/issues/159)), as a call, method
  value or method expression. It makes the heap string `E1` reports for
  `string(b)`, without a closure for `E1` to see. A deliberate egress is one
  `//nolint:secmem-lint` line; code that calls it today gains a finding.
- **`secmem-lint`: borrowing wrappers are checked at their call sites**
  ([#158](https://github.com/deadpoets/secmem/issues/158)). A function or
  method that forwards a func parameter unchanged to a borrowing accessor
  counts as one, so the literals its callers pass are checked, and `-strict`
  no longer reports its forwarding line. The result is a `go/analysis` fact,
  so it holds across packages; `go vet` now runs the tool over dependencies
  to collect it.

## [0.8.0] - 2026-10-11

Fixes from the October stabilization review, and `Seal` now authenticates
what it leaves at rest. The Windows half of the review's two security
findings is here: a buffer that had been sealed was no longer locked after
`Unseal`, and is again (GHSA-3r5h-2wp7-397v). `Seal` takes a keyed tag over
the dormant bytes and `Unseal` refuses a changed one with `ErrIntegrity`, so a
bit flipped while a key was dormant is never handed out. A borrow on an
emergency-wiped buffer returns `ErrWiped`; a copy of a `SecureBuffer` or
`SecureArena` is an alias of the original, and the zero values are
destroyed; the termination handler's wait is bounded by
`TerminationWipeTimeout`; `ArenaSlot.Release` cannot wipe the slot's next
owner; `no_new_privs` is set on every thread; a refused `memfd_secret`
allocation no longer unmaps memory it does not own. Minor: `ErrIntegrity`,
`WithUnauthenticatedSeal`, `Capabilities.UnauthenticatedSeal` and
`TerminationWipeTimeout` are added; `golang.org/x/sys` moves to v0.49.0,
which raises the floor for every consumer; CI runs on go1.27.2 and go1.26.9.

### Added

- **`Seal` authenticates the dormant bytes; `Unseal` refuses a changed one
  with `ErrIntegrity`.** A Rowhammer flip or a DRAM soft error in a sealed
  page used to come back from `Unseal` as the secret, and a signing key with
  one known bit changed leaks that bit of the real key per signature. `Seal`
  now takes an HMAC-SHA-512 tag over the whole region as it sits at rest —
  on Windows, over the `CryptProtectMemory` ciphertext — under a key derived
  from a 16 KiB prekey locked once per process on the first `Seal` (the
  OpenSSH key-shielding shape, chosen to carry an at-rest cipher later), with
  a fresh nonce per seal and the buffer's identity bound in. `Unseal`
  verifies in constant time before it reads or decrypts; on a mismatch the
  buffer stays sealed and a later `Unseal` verifies again, so a restored bit
  recovers. `Destroy` verifies and reports too, and never skips the wipe.
  `WipeAllSecrets` zeroes the prekey with everything else; the next `Seal`
  allocates a fresh one rather than deriving from zeros.

  Costs and the new surface, a minor bump: the prekey is 16 KiB of lock
  budget per process, and `Seal` and `Unseal` each pay one hash of it and one
  of the region — about 20 µs for a page on a 2025 desktop. If the prekey
  cannot be locked, `Seal` fails. **`WithUnauthenticatedSeal`** is the
  per-buffer opt-out for a process that cannot spare the budget; it is
  reported by the new **`Capabilities.UnauthenticatedSeal`** and named by
  `Warnings()`. **`ErrIntegrity`** is the new sentinel. The derivation
  allocates nothing (pinned by a test) and runs inside a `Scrub` window;
  THREAT-MODEL.md gains a section on Rowhammer and RAMBleed stating what this
  detects, what it does not, and what remains a gap.

### Changed

- **`redact`: the Handler honours `MarshalJSON`, `LogValue` and `GoString`
  inside an `Any` value.** A type whose only self-redaction was one of these
  was walked field by field, so `"***"` behind a bare JSON handler became
  `{v:abc123}` behind this one. The method is now called (on the pointer too
  when it is declared there, and at any depth for a `LogValuer`); a method
  that fails leaves `[REDACTED:marshal_error]`, never the fields. The doc now
  says that a struct with no such method has every field printed, unexported
  and `json:"-"` ones included.

- **`httpauth`: `RoundTrip` no longer modifies the request after the base
  transport returns.** Deleting the header from the clone raced a transport
  still writing it (a response that arrives before the request head is out, a
  cancelled HTTP/2 stream): a data race, and a request head sent without the
  credential. The response's `Request` field is now the caller's request,
  which never carried the value; the clone is left to the transport.

- **A borrow on an emergency-wiped buffer or arena returns `ErrWiped`.**
  After `WipeAllSecrets` the region is left mapped, and until now only the
  mutating methods refused: `WithBytes`, `WithBytesErr`, `CopyOut`, `ByteAt`,
  `ConstantTimeEqual` and `WriteTo` kept succeeding and handed out the zeros,
  as did `ArenaSlot.WithBytes` on a slot acquired before the wipe. A process
  that survived the wipe (`InstallTerminationWipeNoExit`, a handler of its
  own, a recovered panic) could therefore run AES-GCM, X25519, ML-KEM or
  Ed25519 under an all-zero key and be told it worked. All of them now return
  `ErrWiped`, which wraps `ErrDestroyed`, and the callback is not called. The
  pre-wipe slot handle that could still write a fresh secret into a wiped
  slab is closed by the same check. This is a behaviour change: code that
  read a wiped buffer to see zeros gets an error instead. `Len`,
  `IsDestroyed`, `Capabilities`, `Destroy` and `ArenaSlot.Release` are
  unaffected.

- **A copy of a `SecureBuffer` or `SecureArena` value is an alias of the
  original, and a zero value is a destroyed one.** The types are used through
  pointers, but nothing stopped `c := *buf`, and vet's copylocks check does
  not see it. The copy carried its own liveness fields over the shared
  mapping, so after `buf.Destroy()` it still handed out a slice, now over
  unmapped memory or over whatever mapping had reused the address; a copied
  arena kept handing out slots in a slab that was gone. All state now lives
  behind one pointer, as in `os.File`: a copy or an overwrite (`*a = *b`) is
  a second handle on the same buffer, state changed through one is seen
  through all, and `Destroy` on any of them destroys it for all. The
  finalization fallback follows the shared state, so the region is released
  when the last handle is gone. A zero-value `SecureBuffer`, `SecureArena` or
  `ArenaSlot`, which used to dereference a nil lock on every method, now
  behaves as a destroyed buffer or arena, or a released slot. Method sets and
  signatures are unchanged.

- **The local git hooks check what a push would publish.** `install-hooks.sh`
  now installs a `pre-push` hook that runs `check-commits.sh` over exactly the
  commits being pushed — blocked paths, gitleaks per commit, attribution
  trailers, signatures, gofmt — reading the commits rather than the working
  tree, and skipping commits `origin` already has; `pre-commit` scans the
  staged diff for secrets and checks gofmt on staged Go files. All remain
  bypassable with `--no-verify`, deliberately.

### Fixed

- **Windows: a buffer that had been sealed was no longer locked.**
  `PAGE_NOACCESS` takes a page out of the working set and Windows drops its
  `VirtualLock` with it; `Unseal` restored the protection but never the lock,
  so after one `Seal`/`Unseal` the plaintext sat in a pageable page while
  `Capabilities().Mlocked` still said true. `Unseal` now locks the page again
  before it decrypts and stays sealed if the lock is refused. A sealed page
  itself is unlocked ciphertext, which `WINDOWS.md` now says.

- **A refused `memfd_secret` allocation could unmap memory it did not own and
  crash the Go runtime.** The allocator mapped the secretmem file `MAP_FIXED`
  into a guard reservation; when that mmap failed (for example once
  `RLIMIT_MEMLOCK` was spent), the kernel had already removed the middle, and
  the cleanup unmapped the whole reservation, including anything another
  thread had mapped into the hole. The secret and both guards are now one
  secretmem mapping, so no hole exists. **Budget change:** the kernel charges
  the guard pages of that mapping, so each `memfd_secret` buffer costs two
  more pages of `RLIMIT_MEMLOCK`. With one-page secrets and the 8 MiB systemd
  default, that is about 680 `memfd_secret` buffers instead of 2048; past
  that, allocations fall back to mmap+mlock. Other tiers are unchanged.

- **`redact`: a panicking `MarshalText` no longer panics out of the log
  call.** A nil pointer to a type with a value-receiver `MarshalText` (and no
  `String`), or any `MarshalText` that panics, took `logger.Info` down with
  it. The handler now recovers it as slog's own handlers do and writes
  `<nil>` or `[REDACTED:panic]`.

- **`redact`: every byte slice and byte array is rendered as text.** A
  defined byte-slice type, a `[]byte` in an unexported field and a byte array
  reached the sink as a list of decimals that no value rule could match.

- **`redact`: attribute keys split on any punctuation, and `cookies` is a
  sensitive key.** `user[password]`, `user(password)` and similar were one
  glued component and passed the key match, including as `url.Values` map
  keys. The key list now covers every key name the text rules know.

- **`redact`: `Authorization` inside a printed header map, single-quoted
  keys and bracketed keys are caught.** `map[Authorization:[Bearer x]]` lost
  only its scheme and left the credential; `{'password': 'x'}` and
  `user[password]=x` were not matched at all.

- **`redact`: the render cap bounds many small members.** Map keys and field
  names were written past the cap, and a large map had every key formatted
  and sorted before anything was cut.

- **`redact`: the package doc states the entropy rules' single-case and
  prefixed-hex gap.**

- **`httpauth`: `ForceHTTP1` overrides `Transport.Protocols`.** A base that
  enabled HTTP/2 through `Protocols` still negotiated h2 after `ForceHTTP1`,
  because that field is consulted ahead of `ForceAttemptHTTP2` and
  `TLSNextProto` and `Clone` copies it.

- **`httpauth`: the request body is closed when `RoundTrip` fails before
  calling the base transport** (cleartext refusal, missing token, token read
  error), as the `RoundTripper` contract requires.

- **CI: `secmem-crypto`'s `//go:build !race` allocation proofs ran on no
  audited 64-bit lane.** `test-noescape` selected `TestNoHeapEscape` only, so
  the classification, parser, marshal and `BcryptPBKDFInto` proofs ran only on
  linux/386. That job now runs the module's whole suite without `-race`, less
  the residue scans, and gains windows/amd64 legs on both toolchains.

- **CI: the Windows and Darwin source files are linted** (`GOOS=windows` and
  `GOOS=darwin` golangci-lint passes), and windows/amd64 gets the full
  `go vet`.

- **Docs: ADOPTION.md no longer says every helper in the boundary table runs
  in a `Scrub` window.** `NewBuffer`, `NewBufferFromReader`, `ReadFrom` and
  `WriteTo` clear registers on return and open none. ADOPTION.md and
  ENVIRONMENTS.md named `ErrNoSecureMemory` for a refused lock; it is the
  wrapped `mlock`/`VirtualLock` error.

- **Docs: TESTING.md names the `go test` steps that are not skip-audited**,
  and CONTRIBUTING.md no longer hard-codes a required-check count.

- **`examples/hardened-ssh-agent`: a message that fails to arrive in full is
  wiped.** It used to be dropped with whatever part of a key had arrived. The
  example's headline now says keys are never *at rest* on the heap.

- **`examples/hardened-ssh-agent`: `ssh-add -t` lifetimes are enforced on
  the wall clock.** The deadline carried Go's monotonic reading, which stops
  during a suspend, so a key outlived its lifetime by the time asleep.

- **`examples/hardened-ssh-agent`: the default socket directory has a random
  name and is removed on exit.** The pid-named one was left behind and made a
  restart under the same pid fail.

- **`examples/password-login`: `register` refuses a name that already has a
  record** instead of replacing its verifier, and the password prompt removes
  a whole character on backspace, clears on ^U, ends on ^D and refuses other
  control keys instead of storing them in the password.

- **`InstallTerminationWipe` could hang behind one borrowing callback.** The
  handler called `WipeAllSecrets` synchronously, and that call waits for every
  borrow. A callback blocked on I/O, or one that called `Len` or `IsSealed` on
  its own buffer while the wipe was queued, kept the handler from reaching
  the re-raise: every other secret was zeroed, the process ran on, and later
  signals were swallowed by the handler's own registration. The handler now
  waits `TerminationWipeTimeout` (5 s, a new exported constant) and then
  terminates as it would have, with a warning logged. Everything that was not
  borrowed is zeroed by then; the secret inside the stuck callback is not,
  and the installer's documentation says so.

- **Linux: `HardenProcess` set `no_new_privs` on one thread and reported it
  for the process.** The attribute belongs to a thread and is inherited by
  what that thread creates. A Go program has several threads before `main`
  runs and forks a child from whichever one the calling goroutine is on, so
  `os/exec` could still start a setuid binary from another thread while the
  returned level said it could not (measured: 9 of 10 threads without it).
  It is now set on every thread. A binary that links cgo cannot do that; there
  it is set on the calling thread only and `HardenNoNewPriv` is no longer in
  the returned level, where it used to be reported regardless.

- **`DisableCoreDumps` documentation: `RLIMIT_CORE=0` does not stop a piped
  core dump.** The godoc said it stops the entire process from dumping. Linux
  ignores the limit when `core_pattern` is a pipe, the default with
  systemd-coredump or apport, and hands the image to that program. The godoc
  and `ADOPTION.md` now say so and point at `HardenProcess`, whose
  `PR_SET_DUMPABLE=0` does stop it.

- **`ArenaSlot.Release` on one handle from two goroutines could wipe the
  slot's next owner.** The liveness check ran before the region lock and the
  wipe after it, so a Release that waited behind a queued writer resumed
  after the other Release had finished and the slot had been re-acquired, and
  zeroed the new secret. Release now retires the handle by compare-and-swap
  under the lock, before the wipe; the loser does nothing.

- **The package did not compile for `plan9`.** The termination handler named
  `syscall.Signal`, which Plan 9's `syscall` does not have, so a build there
  failed instead of reaching the documented `ErrNoSecureMemory` stub. The
  inherited-ignore record is now per platform.

- **`SecureBuffer.ReadFrom` returned `io.EOF` for a source with nothing in
  it.** `io.ReaderFrom` does not report EOF as an error, and a source with one
  byte was already a successful partial fill. It now returns `(0, nil)`, and
  the count is the number of bytes stored when a concurrent `Truncate` left
  room for fewer than were read. `NewBufferFromReader` still refuses an empty
  source with `io.EOF`, now by decision and documented.

- **`SecureArena.IsDestroyed` turned true before the slab was wiped.** It
  returned the fail-fast flag `Destroy` raises before taking the lock, so it
  said "destroyed" while `Destroy` was still waiting on a borrow that was
  reading plaintext. It now reports true once the slab is wiped and unmapped,
  as `SecureBuffer.IsDestroyed` does. `Acquire` and new borrows are still
  refused from the moment `Destroy` is called.

- **A failed `Unseal` could leave a buffer flagged sealed over unprotected
  plaintext.** On a buffer that was read-only when sealed, `Unseal` decrypts
  and then re-applies the read-only protection; if that last step failed it
  returned with the sealed flag set and the page read-write, and a `Seal` in
  response returned nil without protecting anything. The failure path now
  seals the buffer again (cipher and page protection) before it returns.

- **An emergency wipe that could not run left the region filed as wiped.**
  The pass moves a region to the janitor's wiped set, with its canary layout
  erased, before it wipes. When write access could not be restored and the
  wipe was skipped, the region stayed there: a later `Destroy` would not
  report an overflow, and the set documented as "already zero" held a live
  secret. A skipped region now goes back to the live set as it was.

- **Windows: a `kernel32` without the WER exclusion exports panicked every
  allocation.** The two calls were made without checking that the export
  resolves, which `LazyProc` answers with a panic. Absence is now what the
  comment always promised: the allocation is reported as not excluded
  (`Capabilities().NoDump` false).

- **Windows: `Seal` on an area of 4 GiB or more encrypted only part of it.**
  `CryptProtectMemory` takes its length as a DWORD and the length was passed
  unchecked, so the cipher covered the size modulo 2^32 and the buffer was
  recorded as ciphertext. Such an area is now refused and `Seal` returns the
  error.

- **Windows: `EnsureMemlockLimit` turned a hard working-set limit soft.** It
  read the process's quota flags and then wrote both limits back with the
  soft flags, so a minimum the application or its launcher had made hard grew
  in size and lost its enforcement. The flags that were read are now written
  back unchanged.

- **`Capabilities.Warnings` no longer warns about fork inheritance on
  Windows, which has no fork**, and the Go-heap line names the real exposure
  (not locked, dumpable, not wiped on free) instead of a collector that
  copies secrets, which Go's does not. `Probe`'s documentation now says that
  a failed probe allocation and an unsupported platform produce the same
  report.

- **Linux: a Scrub window that could not block the preemption signals was
  reported as suppressing them, and ran unpinned.** `AsyncPreemptSuppressed`
  was a build-time constant and the window dropped its thread pin on the
  failure path. A failed mask call (a seccomp filter on `rt_sigprocmask`) now
  keeps the pin, which the register clear depends on, and
  `Capabilities().AsyncPreemptSuppressed` reports false from then on. The
  signal-set helper also takes its word width from the type instead of
  assuming 64 bits, which was wrong on 386 and arm for a signal above 32.

- **`Scrub` and `ScrubErr` swallowed `panic(nil)` under
  `GODEBUG=panicnil=1`.** With that setting the panic recovers as nil, which
  the window read as "fn returned": `Scrub` returned normally and `ScrubErr`
  returned a nil error for a function that never finished. Both builds of the
  window now track whether fn returned and re-raise when it did not.

- **Windows: an unknown page-protection value was applied as read-write.**
  The internal protection mapping sent everything other than "none" and
  "read" to `PAGE_READWRITE` and returned success. It now refuses a value it
  does not know.

- **Tests: the Windows residue scan could lose the kernel's answer**, counting a
  locked page as unlocked, because the `QueryWorkingSetEx` entries were
  stack-allocated and passed by raw address; the call now goes through
  `LazyProc.Call`, a failed query fails the scan, and a failing assertion
  prints each hit's address, region and raw attributes. The three
  `secmem-crypto` allocation-count tests compare measured floors rather than
  single `AllocsPerRun` samples against constants, after one failed on
  runtime noise.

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

## [secmem-lint/v0.5.0] - 2026-10-11

The analyzer reports three escape shapes it missed — a borrowed value
stored in a named result, followed through a type-switch binding, or
assigned outward by a `range` clause — and its reentrancy rule covers the
secmem-crypto key types. No exported API changed; this is a minor rather
than a patch because the new findings can fail a downstream CI run that
passed before. `golang.org/x/tools` moves to v0.51.0.

### Fixed

- **`secmem-lint`: E3 reports borrowed bytes stored in a named result of the
  borrowing closure** (`err = &keyErr{raw: b}; return`), including a store
  made by a deferred literal. Only explicit return operands were checked.

- **`secmem-lint`: a borrowed value is followed through a type-switch
  binding** (`switch t := v.(type)`), so an escape of `t` is reported like
  one of `v`.

- **`secmem-lint`: E3 reports a `range` clause written with `=`** that
  assigns borrowed bytes to an outer variable, field or element
  (`for _, outer = range [][]byte{b} {}`).

- **`secmem-lint`: R1 covers secmem-crypto keys.** `Sign`, `SignMessage`,
  `SharedSecret`, `PublicKey`, `ConstantTimeEqual`, `Decapsulate` and
  `MarshalOpenSSHPrivateKey*` called on the same key inside its own
  `WithSeed` / `WithScalar` / `WithDER` are reported, as are
  `Secret.ConstantTimeEqual` / `WriteTo` / `Destroy` inside
  `Secret.WithBytes`. The method table is keyed by type, and a test fails for
  any exported method of a borrowing type that is not classified.

- **`secmem-lint -strict`: L1 treats every secmem / secmem-crypto type with
  a `Destroy` as owned**, so a parsed `Signer`, an `Argon2Workspace` /
  `Argon2Pool` and a `Secret` that are never destroyed or handed off are
  reported.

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

## [0.7.0] - 2026-10-02

Fixes from the adversarial review, and CI on both supported Go releases.
`redact.Handler` no longer takes a `SecureBuffer` apart through an unexported
field — the path that put secret bytes into a log line and then faulted on the
guard page — and `InstallTerminationWipe` wipes when the process inherited an
ignored signal. Every secret byte written into a `SecureBuffer` is accounted
for, a read-only arena slab and the emergency wipe agree, `ByteAt`, `SetByteAt`
and `Truncate` are tightened, and `release.sh` signs its tag and cleans up. CI
runs every job on go1.27 and the toolchain-dependent ones on go1.26 as well.
Minor: `golang.org/x/sys` moves to v0.48.0, which raises the floor for every
consumer, and the `go` directive is `1.26.0`; no exported API changed.

### Changed

- **CI tests the two Go releases upstream supports.** Every job runs on the
  newest (go1.27.1, up from 1.26.6); the jobs whose answer depends on the
  toolchain — the test suite on Linux and Windows, the runtimesecret build,
  the no-heap-escape gates and the residue scans on both build modes and on
  Windows — also run on the oldest supported release (go1.26.8), which is
  the floor the modules declare, as an `[oldstable]` matrix leg named by a
  fixed label so a patch bump never renames a required check. Lint, the
  vulnerability and secret scans, cross-compilation, API compatibility, the
  examples and the 386/arm64 lanes run once. golangci-lint moves to v2.14.0,
  the first line built with go1.27 (v2.12.2 could not typecheck its standard
  library). The `go` directives stay at 1.26.0.

- **Documentation: what Windows measures, and that RSA and ECDSA stay
  gated.** Every entry point classified *Protected* leaves nothing on
  windows/amd64 either, and the *Protected at rest only* rows leave the same
  copies as a Linux legacy build. Two platform differences are now stated from
  measurement rather than reasoning: locked pages there are readable by any
  process with `PROCESS_VM_READ`, so the scan finds the buffers' own contents
  (there is no `memfd_secret` equivalent), and `Scrub` cannot block Go's
  asynchronous preemption, because Windows has no signal to block — a control
  that spins inside a window with a secret in the registers leaves about
  thirty copies of it in memory the window does not wipe, surviving collection
  and `Destroy`. No real entry point showed that, their operations being too
  short, but it is not ruled out for a long one. `PROTECTION.md` also records
  the decision on RSA and ECDSA: they stay refused on a build that cannot
  erase their copies, because the only fix is forking the standard library's
  fips140 signing paths and `bigmod` into this module — thousands of lines
  where a mistake leaks the key rather than failing a test — and it sets out
  what to do instead (a TPM, HSM or KMS; a short-lived signing process; or
  `AllowHeapTransients()` recorded as a residual for a rarely-used key).

- **CI: the `test-noescape` job runs the no-heap-escape gates through the
  skip audit**, so a rename that empties the `-run` pattern fails the step
  instead of passing as "no tests to run". The header comment now names
  exactly which test steps are audited and which run plain `go test`, and
  why; the skip-allowlist README's lane table gained `test-noescape` and the
  `windows-residue.txt` row.

- **`examples/hardened-ssh-agent`: bounded connections.** Each request has
  30 s to arrive in full (a per-message read deadline, re-armed every message,
  with a matching write deadline) and at most 64 connections are served at
  once, excess connections waiting in the kernel backlog, so a client that
  connects and sends nothing can no longer pin a goroutine indefinitely;
  shutdown closes live connections and returns promptly. The LOCK/UNLOCK
  Argon2id derivations deliberately stay serialised under the keyring lock,
  and the code and README now say what that bounds (one 64 MiB working set,
  one guess per derivation time) and what it costs. A new test file proves
  the deadline, the cap and the shutdown on the wire against the real accept
  loop; the README's threat model gained an availability section.

- **`examples/password-login`: one answer for a refused login.** The example
  returned "no such user" before any Argon2 work, so both the message and the
  timing revealed whether an account existed, in a file whose stated lesson
  is constant-time verification. A refused login now returns the single error
  "login failed" whether the user is unknown or the password is wrong, an
  unknown user costs the same Argon2id derivation (against a fixed dummy
  record), and the reason is available only at debug log level; tests pin
  both properties.

### Fixed

- **`redact`: the Handler no longer takes a `SecureBuffer` or `Secret` apart
  when it finds one in an unexported field.** The reflection walk that renders
  a `KindAny` value follows pointers at every depth, and could not call the
  redacting `Format`/`String` of a value reached through an unexported field,
  so it rendered the value's fields instead. For a struct such as
  `conn{id string; key *secmem.SecureBuffer}` that meant printing the secret's
  bytes as decimal numbers into the log line, then indexing `region.outer`,
  whose first element is the PROT_NONE guard page: an unrecoverable fault on
  a single `slog.Info` call, or — for a secret of about 16 KiB and up, where
  the render cap was reached first — the secret in the sink. The stdlib text
  handler on the same struct logs a pointer address, so the handler
  PITFALLS.md recommends as the backstop was worse than none for this shape.
  A value the walk cannot Interface() whose type (or pointer type) implements
  `fmt.Formatter`, `fmt.Stringer`, `fmt.GoStringer`, `error`,
  `slog.LogValuer`, `encoding.TextMarshaler` or `json.Marshaler` is now
  replaced by `[REDACTED:unexported]` and never descended into; a value it can
  Interface() honours `fmt.Formatter` as well as `error` and `fmt.Stringer`
  (only the latter two were honoured before). And a pointer reached through
  an unexported field is no longer dereferenced at all — it renders as
  `<ptr>`, as fmt renders any nested pointer as an address — so even a
  defined type with the methods stripped (`type mine secmem.SecureBuffer`)
  behind such a field is not taken apart; only a value of such a type held
  directly in a nested struct still is, exactly as fmt would. Regression
  tests log every secmem type from unexported fields through the handler, in
  text and JSON,
  and assert nothing of the secret reaches the sink in either form. The
  render cap now also bounds a single `[]byte`, `String()` or `MarshalText`
  result, where it bounded only their sum.

- **`InstallTerminationWipe` terminates a process that inherited its signal
  as ignored.** The Go runtime respects an inherited `SIG_IGN` for `SIGINT`
  and `SIGHUP`: `Notify` still delivers the signal, so the wipe ran, but
  `Stop` restored the ignore, and the re-raise then succeeded as a system call
  and was discarded by the kernel. The handler concluded the disposition owned
  the exit, and the process ran on with every buffer reading as zeros — the
  state the installer's documentation called worse than not wiping and
  believed only Windows could reach. Any `cmd &` in a non-interactive shell
  script hands its child SIGINT ignored in exactly this way. The installer now
  records, before `Notify`, which of its signals are ignored at install time
  (the only moment `os/signal.Ignored` reports the inherited state) and treats
  such a signal as impossible to re-raise: the default installer exits with
  `forcedExitStatus` (130 on unix, the shell convention for SIGINT, whichever
  of the handler's signals it was; `STATUS_CONTROL_C_EXIT` on Windows), the
  NoExit one warns and stays installed. A unix test re-executes the test
  binary through
  `sh -c 'trap "" INT; exec …'`, confirms the child inherited the ignore,
  signals it after the handler is installed, and requires it to exit with that
  status rather than report survival.

- **Every secret byte written into a `SecureBuffer` is written into a
  registered one.** `NewBuffer` and `NewSyscallSafeBuffer` copied the caller's
  bytes into the region and registered it with the janitor afterwards, so a
  `WipeAllSecrets` landing in between could not see the buffer, while the
  caller's copy had already been wiped. They now register first and copy
  under the exclusive lock; a copy that finds the region already
  emergency-wiped destroys the buffer and returns `ErrWiped`, the same refusal
  every other mutator gives a dead buffer.

- **A read-only arena slab and the emergency wipe compose.** The janitor
  restores write access to wipe and deliberately leaves the slab writable so a
  slot acquired before the wipe can still be released, but the arena's own
  read-only flag stayed set: `ArenaSlot.Release` refused with `ErrReadOnly`
  for a protection no longer in force, so the slot could never be returned,
  and `SecureArena.ReadOnly` was still accepted on the dead slab,
  re-protecting the page the janitor had left writable for that release.
  `ReadOnly` and `ReadWrite` now return `ErrWiped` after the emergency wipe,
  like every other state change on a dead object, and `Release` of a pre-wipe
  slot succeeds. The wiped flag is set only when the wipe actually ran: a pass
  that cannot restore write access leaves the region exactly as it was and
  reports it, so `Release` keeps refusing on a slab that is still read-only
  (pinned through a test seam, since `mprotect` does not fail on a live
  private mapping in practice).

- **`ByteAt` and `SetByteAt` clear the registers on return**, as every other
  accessor does; they were the two that did not, and one secret byte still
  passes through a register. The borrow-path register proof covers them.

- **`Truncate` clamps the borrowed slice's capacity to the new length**, so a
  callback cannot re-slice back over the tail it just wiped. The tail was zero
  and inside the buffer's own allocation, so nothing was exposed; the borrow
  now reaches exactly the live bytes.

- **Documentation: a write through a borrowed slice on a read-only buffer or
  slab faults.** `ErrReadOnly`'s doc said misuse "never crashes", which is
  true of the mutating methods and not of a write made through the slice
  `WithBytes` hands out — no supported OS has sub-page protection, and the
  accessor cannot know what the closure will do. `ReadOnly`, `ErrReadOnly` and
  PITFALLS.md §5 now say so.

- **CI: the nightly fuzz workflow fails when it fuzzes nothing.** The target
  listing ran under `|| true`, so a module that stopped compiling, or a
  failing `go list`, produced a green run with zero fuzzing; discovery
  failures and a run with no target now fail the job.

- **CI: the `argon2-workspace-ran` check cannot pass vacuously.** It grepped
  only for `--- SKIP` lines, so a renamed test matched nothing and passed; it
  now also requires at least one passing test per `-run` pattern
  (`ScrubClearsVectorRegs` only on amd64, the sole architecture whose files
  define it).

- **`release.sh` signs the tag and cleans up after a failed verify.** The
  tag was created with `git tag -a` (unsigned unless `tag.gpgSign` is set)
  and then verified; on failure the script died with the tag in place, and
  every later run died at "already exists locally" until it was deleted by
  hand. It now uses `git tag -s` and deletes the tag before dying. The
  `curl ... || echo "000"` fallbacks, which turned an unreachable proxy into
  HTTP "000000" and the wrong error message, are gone.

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

## [secmem-lint/v0.4.0] - 2026-10-02

*Correction, 2026-12-27:* this release was tagged on 2026-10-03.

The analyzer closes the holes the review found: a local struct or array is no
longer a blanket "inside", the `bytes` and `slices` helpers carry taint and
are sinks, `log/slog.With` and `math/big` setters are sinks, and generic and
method-expression shapes that were silent even under `-strict` are checked.
No exported API changed, but code that vetted clean against v0.3.0 can now
report findings. Minor: analyzer behaviour changed, as for v0.3.0; `x/tools`
moves to v0.50.0.

### Fixed

- **`secmem-lint`: a local struct or array value is no longer a blanket
  "inside".** `inner()` returned true for any local whose type was a struct or
  array before looking at what its fields held, so a write through a slice or
  pointer field or element that aliased outer memory was silent:
  `l := holder{b: sink}; copy(l.b, b)`, `arr[0] = out; copy(arr[0], b)`,
  `q := pholder{p: outp}; *q.p = b`, `m.dst = out; copy(m.dst, b)` — while the
  README promised that an unproven local is reported as outside. A reference
  held in a field or element of a local aggregate is now followed to what was
  stored at that path (an access-path index over assignments, composite
  literals and implicit address-taking — `&s`, a slice of an array `arr[:]`,
  a pointer-receiver method call or method value on `s`), and is inside only
  when every value ever stored there is fresh or a borrowed slice. Values
  written directly, and fields made fresh inside the closure
  (`s.b = make(...)`, `holder{b: make(...)}`), stay clean. A reference
  reached through a pointer, slice or map (`p.buf`, `hs[i].buf`, `*pp`) is
  not followed and is therefore outside, which also makes a fresh heap
  container (`p := &holder{b: make(...)}`) a reported shape where it used to
  be accepted along with `&holder{b: out}`; the README says so and names the
  remedy (hold the scratch in a local value, an array, or a fresh slice held
  directly in a local).

- **`secmem-lint`: the `bytes` and `slices` helpers are covered.** Only
  `bytes.Clone/Join/Repeat` and `slices.Clone/Concat/Repeat` were sinks and no
  `bytes` function carried taint, so `sink = bytes.TrimSpace(b)` — the
  strip-the-newline-off-a-password idiom — and `TrimSuffix`, `Cut`, `Split`,
  `Fields`, `Lines`, the `*Seq` iterators, `slices.Clip`, `Grow`, `Delete*`,
  `Compact*`, `Insert` and `Replace` were silent. Their results now carry
  taint (they return a window onto their argument), and the helpers that
  return a heap copy — `ToUpper`, `ToLower`, `ToTitle`, `Title`, `Map`,
  `Replace`, `ReplaceAll`, `ToValidUTF8`, `Runes` — are sinks.

- **`secmem-lint`: sink-table holes closed.** `log/slog.With` (every other
  slog package function was listed); `math/big.Int.SetBytes` and `SetString`
  (so `&ecdsa.PrivateKey{D: new(big.Int).SetBytes(b)}` is reported — the
  copy the ssh-agent example goes out of its way to avoid);
  `crypto/ed25519.PrivateKey.Sign` and `Seed` (the same FIPS-cache path as
  the `ed25519.Sign` sink); the `encoding/json`, `xml` and `gob`
  `Encoder.Encode` methods (`json.Marshal` was a sink, the encoders were
  not); `sync.Map` and `sync/atomic.Value`/`Pointer` `Store`, `LoadOrStore`,
  `Swap` and `CompareAndSwap` (the concurrency-safe forms of the map store
  already reported); and `context.WithValue` as a retaining constructor. A
  method sink also fires when its receiver is the borrowed slice. A sink's
  result is deliberately not re-tainted, so one leak yields one finding.

- **`secmem-lint`: shapes that were silent even under `-strict`.** A generic
  borrowing function passed by name (`func leak[T ~[]byte](b T)`) had no
  `[]byte` parameters resolved from its declared type parameter and its body
  was never checked; the method-expression spelling
  `(*secmem.SecureBuffer).WithBytes(buf, fn)` was not recognised as a borrow;
  a method value bound more than once left its inline literal unchecked;
  `for c := range seq` over a tainted iterator tainted nothing (the element
  arrives in the range's first variable); reentrancy through an embedded
  buffer matched `e.Len()` but not `e.SecureBuffer.Len()`; `//nolint:all`
  was not honoured; strict L1 never saw `var buf, _ = secmem.NewBuffer(...)`.
  Each is now resolved (a generic's parameters come from the instantiated
  signature at the call, including an explicit `leak[[]byte]`; a method value
  bound only to borrowing accessors has its closure checked with the
  receiver's identity left undecided, and one that is only sometimes a
  borrowing accessor gets a strict diagnostic), and each is pinned by a
  testdata case. The README and package documentation were rewritten so every
  sentence about what is and is not resolved is exactly true.

## [0.6.0] - 2026-09-13

Registers and residue. `Scrub` and `ScrubErr` clear the general-purpose
registers as well as the vector ones, and the borrow and copy paths clear both
when they return — each found by `secmem-crypto`'s new out-of-process residue
test and proven by a register dump. The `Scrub` panic path, a janitor race that
could strand a locked mapping and a stale arena handle are fixed.
`secmem/redact` redacts by attribute key and `secmem/httpauth` refuses to send
a credential over cleartext http. `PROTECTION.md` sets out what each key type
is protected against. Minor, with breaking changes: `redact.NewHandler` takes
options, `redact.Handler` and `redact.Rule` are no longer comparable, and
`httpauth` refuses cleartext injection unless the caller opts in.

### Added

- **Independent oracles for claims that rested on a syscall's return value,
  and a CI that cannot pass over a skipped proof.** On Linux the lock, dump,
  fork and THP flags are now read back from the kernel's own `/proc/self/smaps`
  record on both allocation tiers, and the KSM opt-out is proven under
  `PR_SET_MEMORY_MERGE` in the new root lane, which also repeats the
  `memfd_secret` extraction proof as root with every environmental skip turned
  into a failure. On Windows the process mitigations are read back through
  `GetProcessMitigationPolicy`, and the WER registration through WER's own
  unregister result. The region wipe itself is fuzzed
  (`FuzzWipe_RegionReadsBackZero`: `Truncate`, `WipeAllSecrets`, slot
  release, read back as zero). Every test step runs through
  `internal/skipaudit`, which prints each skip with its reason and fails the
  job on any skip not on the lane's allowlist; the vector-clear proof's
  control is pinned to `Scrub`'s source; the stub platforms are
  compile-checked; and `secmem-crypto` and `secmem-lint` are built and tested
  against their released dependencies on every PR. Test and CI changes only —
  no library code changed. Where a proof does not exist the wording now says
  so: the WER exclusion is reported by the registration call, not verified by
  a dump, and the wipe's cache flush is structural, not measured.

- **`PROTECTION.md`: what each key type is protected against, and by how
  much.** One page with three levels — protected, protected at rest only, not
  protected — for every key type and algorithm entry point, the residue
  scenario that measures each, and what each level leaves open per attack
  (swap, dumps, another process reading memory, an in-process disclosure bug,
  code execution, kernel and physical attacks, accelerators, side channels),
  with the measurement's own limits. Linked from the README, the threat model,
  the adoption guide and the `secmem-crypto` README.

- **`ADOPTION.md`, and two more pitfalls.** An adoption guide for putting the
  library into an existing service: inventory the secrets, classify each as
  INTERNAL (the plaintext never leaves a buffer) or EXTERNAL (it must cross
  out, so the job is one short-lived copy per crossing and a written residual),
  draw the boundary map of crossings against the helpers that handle them, and
  size the locked-memory budget with a formula over buffers, arenas,
  workspaces and transients. `PITFALLS.md` gains a secret inside a decoded
  JSON document (a field type that unmarshals straight into a buffer, and why
  `json.NewDecoder` and `io.ReadAll` defeat it) and writes to globals or
  caches inside a `Scrub` window. Documentation only.

- **`secmem/redact`: `Handler` redacts by attribute KEY, not only by value.**
  `slog.String("password", "hunter2")`, `logger.With("token", t)`,
  `slog.Group("db", slog.String("password", …))` and a `[]byte` or struct
  under a `client_secret` key all reached the sink in full, because the
  handler only ever looked at values and `hunter2` on its own has no
  credential shape. An attribute whose key is in the sensitive set now has
  its whole value replaced with `[REDACTED:key]` whatever its kind — string,
  bytes, number, group (as a whole), Any, or an unresolved `LogValuer`. Keys
  are compared case-insensitively as a whole and as components split on
  `_`, `-`, `.`, `/`, digit runs and CamelCase, so `DB_PASSWORD`,
  `db.password`, `accessToken` and `x-api-key` all match, and a
  multi-component entry such as `api_key` matches across a `WithGroup("api")`
  and a `key` attribute. A `WithGroup` whose name is sensitive redacts every
  attribute beneath it. `DefaultSensitiveKeys` lists the set (password,
  passwd, pwd, pass, passphrase, secret, token, access/refresh/id_token,
  api_key, authorization, auth, bearer, cookie, set_cookie, session,
  private_key, signing_key, credential(s), client_secret and a few more);
  `WithSensitiveKeys` extends it and `WithoutDefaultSensitiveKeys` drops the
  defaults. `NewHandler` takes the options variadically, so existing calls
  compile unchanged; a function value of the old type no longer matches, and
  `Handler` is no longer comparable. `gorelease` reports both as
  incompatible.

- **`secmem/redact`: `Rule.Filter`, and `Rule.Tag` documented as a template.**
  A `Filter func(match string) bool` on a rule vetoes individual matches, for
  heuristics a regex cannot express; the built-in base64 rule uses it. `Tag`
  has always been passed through `ReplaceAllString`, which expands `$1`; that
  is now documented, and the new URL rules rely on it to keep the part of a
  match that is not the credential. The func field makes `Rule` no longer
  comparable: comparing `Rule` values with `==`, or using them as map keys,
  no longer compiles.

- **`secmem/httpauth`: `ForceHTTP1`.** Returns a clone of an `*http.Transport`
  (or of `http.DefaultTransport`) that negotiates HTTP/1.1 only —
  `ForceAttemptHTTP2` off, an empty `TLSNextProto` map, `h2` dropped from the
  TLS config's ALPN list — for callers who want the credential kept out of
  HTTP/2's per-connection HPACK dynamic table. The package doc's residual list
  now states that table precisely: the bundled http2 client inserts every
  header field, `authorization` included, into the 4 KB table without marking
  it sensitive, where it lives until evicted or the pooled connection closes,
  and the encoder's scratch buffer holds it until the next request. The list
  also gains the HTTP/1 header writer's pooled sorter (the `[]string` holding
  the value stays reachable from a `sync.Pool` until the next header write
  anywhere in the process) and `httptrace.WroteHeaderField`. A test proves
  the recipe produces an HTTP/1.1 request against an h2-enabled server.

### Changed

- **`secmem/httpauth`: the credential is no longer sent over cleartext http
  unless the caller opts in.** `Transport.Hosts` compared only the host, so
  with `Hosts=["api.example.com"]` a plain `http://api.example.com/` URL, or
  an https→http redirect on that host, carried the bearer token in the clear.
  A request for an admitted host whose scheme is not https now fails with
  `ErrInsecureScheme` — it is not forwarded bare, because a silent 401 would
  hide the downgrade — unless `Transport.AllowInsecureHTTP` is set or the
  host is listed with an explicit scheme: `"http://localhost:8080"` admits
  cleartext for that host alone, `"https://api.example.com"` admits only TLS,
  and a bare entry admits https (and http only with the flag). The empty
  filter follows the same rule. A request to an unlisted host is still
  forwarded untouched. This breaks any caller that was injecting over plain
  http, which is the point; set `AllowInsecureHTTP` or an `http://` entry to
  keep doing it deliberately. A redirect test with a TLS server bouncing to a
  cleartext one pins the refusal.

- **`secmem/redact`: `Handler` renders `Any` values to one sanitized string.**
  A struct, map, slice, `[]byte`, `fmt.Stringer` or a `LogValuer` resolving
  to any of those used to pass through the handler untouched, carrying its
  secrets to both text and JSON sinks. Such a value is now rendered to a
  `%+v`-like text by a reflection walk — which applies the sensitive-key set
  to struct field names and map keys along the way and treats `[]byte` as
  text — then sanitized and emitted as a single string attribute. The
  structured shape is lost at the sink: a JSON handler writes a string where
  it used to write an object or array, and bytes as text rather than base64.
  Numbers, bools, times, durations and a nil `Any` are untouched.

- **`secmem/redact`: `WithMaxLen` truncates before the rules run.** The cut
  used to come after the rules on each pass, so it bounded the output but
  not the work. It now happens before the first pass (at a rune boundary),
  which is what makes the cap a bound on what a hostile input can cost, and
  again after each pass if the tags grew the result. `Sanitize` stays
  idempotent. The `pem_private_key` rule moves from `CommonProviderRules`
  to `DefaultRules` — the format is vendor-neutral — and the recommended
  order is now `append(CommonProviderRules(), DefaultRules()...)`, because
  the default base64 heuristic no longer needs `=` padding and would
  otherwise tag a real provider token as `base64_secret` first.

- **`Capabilities.Warnings` says what `VirtualLock` does not do.** On
  Windows a locked report now carries one more line: `VirtualLock` pins pages
  into the process working set, not into physical memory, and when the
  memory manager outswaps an idle process's working set as a whole, locked
  pages go to the pagefile with it. The README matrix cell, the package doc
  and the `Mlocked` field doc say the same; the `EnsureMemlockLimit` code
  records why the working-set minimum stays soft (a hard minimum does not
  reach locked pages, which the trimmer already skips).

  *Correction, 2026-12-27:* Microsoft's documentation of `VirtualLock` says that
  a page is not written to the pagefile while it is locked. This entry, and the
  warning it added, described an older reading. `WINDOWS.md` has the sources.

- **Documentation: `runtime/secret` erases at the next garbage
  collection.** Several places said a runtime/secret build made the
  standard-library-backed types "contained one GC cycle late" and that
  building with the experiment was the fix for a busy RSA or ECDSA signer. The erasure happens at the first collection after the
  copies become unreachable — up to two minutes in a quiet process — so a key
  used even once a second has copies on the heap almost all the time; the
  README, the threat model, pitfall 11 and the `secmem-crypto` type docs now
  say that.

- **Documentation corrections.** `DESIGN.md` and `PITFALLS.md` no longer say
  the garbage collector moves heap objects (it is non-moving for the heap, as
  `THREAT-MODEL.md` already said); the off-heap rationale is now the real
  one — heap pages cannot be locked, guarded or protected, the GC does not
  zero what it frees, and stacks *do* move. The cache-flush rationale is
  corrected the same way: caches are coherent, so the flush changes nothing a
  CPU read can see; it shortens the time the old bytes remain in DRAM, which
  matters only to DMA or cold-boot capture — out of the threat model, so the
  flush is defence in depth. The amd64 wipe is described as what it is
  (`REP STOSB` and fences, not non-temporal stores); the package doc no
  longer calls the wipe "architecture-specific assembly" on every platform;
  and the `SecureBuffer` header lists every method that takes the exclusive
  lock instead of claiming only `Destroy` does.

### Fixed

- **The borrow and copy paths clear the registers when they return.**
  `WithBytes`, `WithBytesErr`, `ArenaSlot.WithBytesErr`, `CopyIn`, `CopyOut`,
  `ConstantTimeEqual`, `WriteTo`, `ReadFrom`, `NewBuffer` and
  `NewSyscallSafeBuffer` left whatever the copy or the callback had moved
  through the vector and general-purpose registers in place. `secmem-crypto`'s
  residue test copied a 32-byte secret between two locked buffers with nested
  `WithBytesErr` calls and no `Scrub`, then let the goroutine be preempted after
  they returned: about forty fragments of the secret were saved onto its stack
  on every run, on both build modes. Each of those paths now clears both
  register files (on amd64 and arm64) as the last thing before it returns, and
  the same test finds nothing. A preemption landing while a `WithBytes` callback
  is still running is not covered — only a `Scrub` window blocks that — and
  `ByteAt` and `SetByteAt`, which move one byte, are unchanged. Proven by a
  register dump after each path with a plain-call control, shown to fail with
  the clear removed from `WithBytes` and `CopyIn`. Cost: about 2.6 ns per borrow
  (15.4 to 18.0 ns for a `WithBytes` on a Core Ultra 7 265KF).

- **`Scrub` and `ScrubErr` clear the general-purpose registers too.** On the
  legacy path they cleared only the vector registers, on the stated grounds
  that a clear of the general-purpose ones could not be shown to reach
  anything. `secmem-crypto`'s residue test showed the cost: on linux/arm64 a
  32-byte secret copied between two locked buffers inside a window left one of
  its halves in the registers `memmove` moved it through (R6/R7, R12/R13), and
  the next asynchronous preemption after the window — when the signal is no
  longer blocked — saved them onto a goroutine stack, where they survived GC
  and `Destroy`. The Go ABI has no callee-saved general-purpose registers, so
  nothing live is in them at the call: the window now zeroes every one a callee
  may clobber (all but SP, BP and R14 on amd64; all but R18, R28, R29, R30 and
  RSP on arm64) right after the vector clear, through one `clearRegisters`
  call. Proven like the vector clear, by planting a pattern and dumping the
  registers, with the same pinned no-clear control; shown to fail with the
  clear removed. Reported as `Capabilities.GPRegisterClear` (`gp-clear` in
  `String`), with a warning when neither it nor `RegisterScrub` is in force —
  a new exported field. The `runtime/secret` path calls it too, redundantly.

- **`secmem/redact`: the allowlist was quadratic in the message.** Every
  entropy match re-scanned `message[:matchStart]` with every allowlist
  pattern. On the default configuration 41 KB took 0.85 s, 205 KB 22 s and
  410 KB 145 s. The allowlist is now indexed once per rule application (one
  `FindAllStringIndex` per pattern, then binary search per match): the same
  inputs take 33 ms, 160 ms and 320 ms. An allowlist match still exempts an
  entropy match that begins where it ends, and now also one it contains
  entirely. A scaling test and a 400 KB benchmark pin it.

- **`secmem/redact`: the default rules missed common credential shapes.**
  Verified against the previous rule set: `Authorization: Bearer <JWT>` and
  `Authorization: Basic …` (the auth rule needed `=`/`:` right after `auth`,
  and a JWT has no `=` padding for the base64 rule); `AWS_SECRET_ACCESS_KEY=…`
  (only the non-secret `AKIA…` id was caught); `passwd=`, `pwd=`, `pass=`,
  `passphrase=`, `secret_key=`, `private_key=`, `signing_key=`,
  `credentials=`; `postgres://user:PASSWORD@host`; `?code=` and other
  credential query parameters; `Cookie:`/`Set-Cookie:`; `0x` + 64 hex (`\b`
  does not fall after `x`); unpadded and base64url tokens; `password => x`;
  JSON-escaped `\"password\":\"x\"`; `password%3Dx`; `OPENAI_API_KEY=` (`\b`
  does not fall after `_`); and every body line of a PEM block, because the
  CRLF rule tagged the line breaks before the base64 rule ran and the PEM
  rule only ever matched the header. Each has a rule now — Authorization
  with any scheme, Cookie, URL userinfo and query, the extra key spellings,
  JWT, bare Bearer, a PEM rule that matches header through footer and runs
  before CRLF, a base64 rule that accepts unpadded and base64url runs
  (screened by a mixed-case-plus-digit filter so paths and identifiers stay
  put), and a hex rule that accepts `0x`. `CommonProviderRules` gains
  fine-grained GitHub PATs, GitLab PATs, OpenAI-style `sk-` keys, `ASIA`
  temporary AWS ids and the AWS secret key by name. Tests cover both
  directions: every shape above is redacted, and UUIDs, allowlisted commit
  hashes, module and file paths, long identifiers, `bypass=`, `token_type=`,
  `password_length=` and `Bearer authentication required` survive unchanged.

- **`Scrub` and `ScrubErr` now scrub the frames that were live when the
  callback panicked.** The legacy (non-`runtime/secret`) window ran its
  stack wipe from a deferred call. When the callback panics, the runtime
  runs deferred calls from `gopanic`'s frame, which sits *below* the frames
  still live at the panic; the 32 KiB wipe therefore landed under the
  residue, not on it. Measured: a callback filling 2 KiB at each of four
  recursion levels and panicking from the deepest left 2048/2048 marker
  bytes behind — identical to no `Scrub` at all. The window now runs the
  callback through a helper that recovers the panic, clears the vector file
  and burns the band once those frames are dead, then re-raises — so the
  panic appears to originate from `Scrub`, as `runtime/secret.Do` does.
  `runtime.Goexit` inside the callback remains best-effort and is documented
  as such. Regression test: `TestScrub_ScrubsLiveFramesOnPanic`.

- **A GC cleanup racing `WipeAllSecrets` can no longer strand a locked
  mapping.** The cleanup consulted the registry before taking the region's
  lock, while the wipe passes took the lock first and briefly held the region
  in *neither* set. A cleanup that looked in that window found nothing,
  returned, and was consumed for good; the pass then parked the mapping in
  the wiped set with no path left to reclaim it — a leaked, still-locked
  mapping until process exit. The passes now move the region between sets in
  one registry operation, and the cleanup peeks, locks, then re-resolves
  under its own exclusive lock, the same order the passes use. Regression
  test: `TestJanitorRelease_ConcurrentWithWipePass_ReclaimsMapping`, which
  forces the interleaving.

- **`ArenaSlot.WithBytes` checks the handle's generation under the region
  lock.** The check ran first and the lock was taken afterwards, so a
  borrower that passed it and then waited for the lock (any queued writer
  parks new readers) resumed holding a slice into a slot that had meanwhile
  been released, wiped, re-acquired and written by a new owner — and read or
  overwrote that owner's secret with no error. The check now runs after the
  lock, immediately before the slice is produced. A release that runs
  concurrently with the callback itself remains the single-owner rule's to
  prevent, as documented. Regression test:
  `TestArenaSlot_StaleHandleRefusedUnderLock`, which forces the interleaving.

- **Janitor registration keys are 64 bits wide end to end.** The key was
  minted as `uintptr(counter)`; on a 32-bit target that wraps after 2^32
  registrations, after which a new registration silently overwrote a live
  one and the older buffer's `Destroy` would have wiped and unmapped a
  different live buffer with no lock held. The maps, the owners' fields, the
  cleanup argument and `LockOrder` are `uint64` now, and a registration whose
  key is already in use (or zero) is refused with an error from the
  constructor rather than absorbed.

- **`Probe` no longer fires the "INSECURE fallback in use" warning on
  platforms without secure memory.** The warning fired from the stub
  allocator, which `Probe` uses to report what the platform provides; it now
  fires from the constructor gate, only when `WithInsecureFallback` is
  actually used.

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

## [secmem-lint/v0.3.0] - 2026-09-13

The escape check follows the borrowed bytes through aliases, conversions,
composites and closures, resolves the accessor through more call shapes and
knows many more sinks, and the recommended idioms stop reporting. No exported
API changed, but code that vetted clean against v0.2.0 can now report
findings. Minor: analyzer behaviour changed, as for v0.2.0.

### Added

- **`secmem-lint`: the escape check follows the bytes, not just the
  identifier.** A borrowed slice now taints every local derived from it —
  aliases, elements, conversions (`any(b)`, `[]byte(b)`), composites
  (`holder{b}`, `msg{b}` on a channel, `&myErr{b}` returned), element-wise
  copy loops, closures that capture it, `unsafe.String` / `SliceData` /
  `Pointer`, `reflect.ValueOf`, `bytes.NewReader` — and a finding fires
  where a tainted value reaches memory outside the closure. The accessor call
  is resolved through more shapes too: a closure held in a local assigned
  once, a package-level function passed by name, a method value
  (`f := buf.WithBytes`), an interface receiver with a borrowing-shaped
  method, and a `type raw = []byte` parameter. `-strict` now also reports a
  closure it cannot resolve, so coverage gaps are visible instead of silent.
  The sink table gains `os.WriteFile`, the `Write` methods of `bytes.Buffer`
  / `strings.Builder` / `bufio.Writer` / `os.File`, the `json` / `xml` /
  `gob` decoders, `hex.Dump` / `AppendEncode`, `base64` / `base32`
  `AppendEncode`, `slices.Concat`, `bytes.Join` / `Repeat`, `slog.Any` /
  `String` / `Group` and `Logger.With`, the `testing` log methods, and the
  stdlib / `x/crypto` ciphers, key parsers and KDFs that copy a key into heap
  state. `io.Writer` / `net.Conn` interface values stay unflagged by design.
  Reentrancy resolves aliases (`b2 := buf`) and method values (`l := buf.Len`),
  and covers `ArenaSlot.Release` and the arena's exclusive-lock methods
  (`Destroy`, `ReadOnly`, `ReadWrite`) inside a slot borrow. No API changed,
  but code that vetted clean against v0.2.0 can now report findings, so a CI
  step running the analyzer may start failing on upgrade.

### Changed

- **`secmem-lint`: the recommended idioms no longer report.** `copy` / `append`
  into another borrowed slice (the decrypt-into pattern, nested either way),
  into an array or struct declared inside the closure, or into a local slice
  made with `make` / a literal is not an escape; a func literal that calls the
  buffer but is only assigned or returned runs after the lease and is not
  reentrant; the slice's address as a `uintptr` is not the secret. The README
  and package doc now say exactly what the analyzer resolves and what it does
  not, and the `-strict` flag is documented in the form `go vet` accepts.

## [0.5.0] - 2026-09-07

Two boundary-hardening pieces: `Scrub` and `ScrubErr` clear the vector
registers after every window, and `secmem/httpauth` injects a credential per
request from a `SecureBuffer` instead of keeping it in an `http.Header`.
Adds `Capabilities.VectorRegisterClear` and a package, hence minor.

### Added

- **`Scrub` and `ScrubErr` clear the vector registers after the callback
  returns.** Vectorised crypto keeps its working state in the vector file — an
  AES round key in XMM, a BLAKE2b or ChaCha state in YMM, an Argon2 block row
  in X0–X7 — and nothing in the Go runtime ever clears it, so on the legacy
  path the last values a window computed stayed readable in the registers of
  whichever thread ran it until something else happened to overwrite them. The
  frame wipe cannot reach registers, and `scrub_legacy.go` carried a TODO
  refusing any register scrub without an empirical test that it reaches the
  residue, because the ABI reloads general-purpose registers around the call
  that would clear them. Vector registers are different: the Go ABI treats
  every one as caller-saved scratch (X15 is a fixed zero, and re-zeroing it is
  harmless) and reloads none of them around a call, so a clear destroys
  nothing live and does reach what the callback left. Both `Scrub` paths now
  run one as the first deferred call after `fn` — normal return and panic
  unwind alike, before the frame wipe and before the thread pin is released:
  `VZEROALL` on amd64 (sixteen `PXOR`s without AVX) plus `VPXORQ` over
  Z16–Z31 where AVX-512 is present, since `VZEROALL` does not reach them, and
  `VEOR` over V0–V31 on arm64. On the `runtime/secret` path it is redundant
  belt-and-braces and says so. The clear needs the goroutine on the thread
  that holds the residue, so the window now pins with `runtime.LockOSThread`
  on Windows and Darwin as well, where before nothing was pinned; the pin is
  not a suppression and `AsyncPreemptSuppressed` stays false there — a
  preemption landing before the clear can still copy the register file into
  runtime buffers, which the clear does not reach. Proven, per the TODO's
  rule, by `scrub_vecclear_test.go` with a test-only `internal/regprobe`
  package (its own package because a `_test.s` is assembled into the
  production package): a non-zero pattern is planted in the registers inside
  a window and read back all zero after `Scrub`, `ScrubErr`, and a `Scrub`
  whose `fn` panics; a control that runs the window's exact exit sequence
  without the clear must show the pattern surviving, and a zero there is a
  failure, not a skip. The panic case is bounded honestly: after the clear
  the runtime's own stack walk to the next frame with defers copies its
  bookkeeping through one vector register (`runtime.(*unwinder).initAt`, 16
  bytes of X14 on go1.26), so the proof measures that footprint with a
  panicking control and requires zero everywhere outside it. Executed on
  windows/amd64 with AVX (no AVX-512, so the Z16–Z31 proof skipped there and
  runs on the CI runners that have it); the arm64 clear is compile-checked
  locally and proven only by the CI arm64 job. Not covered, unchanged:
  general-purpose registers on the legacy path. Reported as
  `Capabilities.VectorRegisterClear` (`vector-clear` in `String`), with a
  warning when neither it nor `RegisterScrub` is in force. Adding a field is
  exported API, so the next core release is a minor bump. `secmem-crypto`'s
  Argon2 fork carries its own copy of the amd64 clear from before this
  landed; it can drop it once it requires the core release that includes it.

- **`secmem/httpauth` — an `http.RoundTripper` that injects the credential
  per request from a `SecureBuffer`.** Every cloud SDK and API client takes
  its token as a `string` and keeps it for the client's lifetime, which puts
  the secret on the GC heap — unlocked, unwiped, dumpable — for the life of
  the process. `httpauth.Transport` holds the token in a `SecureBuffer` and
  builds the header value on each request: `NewBearer` for `Authorization:
  Bearer`, `NewHeader` for any header and prefix (`X-API-Key`), `NewBasic`
  for RFC 7617 with the password never becoming a string of its own. The
  value is assembled in wiped scratch inside a `ScrubErr` window, so on a
  runtime/secret build the runtime erases it once unreachable, and the
  header is deleted from the sent request as soon as the base transport
  returns, whether it succeeded or not. The caller's request is never
  modified. The residual, stated in the package doc as plainly as
  `ExposeString` states its own: the per-request string is unavoidable and
  cannot be wiped, only made unreachable early; the bytes in the connection's
  write buffer and TLS records are out of reach. Also documented, and tested
  in both directions: the transport sits below `http.Client`, so the Client's
  rule of dropping `Authorization` on a cross-domain redirect does not cover
  what is injected here — with no host filter the credential follows a
  redirect to the other host. `Hosts` is the answer; the constructors take it
  as their trailing argument so the example form, `NewBearer(tok, nil,
  "api.example.com")`, is the safe one. Adding exported API makes the next
  core release a minor bump.

### Changed

- **Guard-page fault proofs run out-of-process.** Recovering a hardware fault
  in-process trips a Go runtime bug on windows/amd64 with AMX-capable CPUs
  ([golang/go#81238](https://github.com/golang/go/issues/81238)): the OS
  exception frame overruns the goroutine stack and corrupts the heap below it,
  which is what the Windows CI job's two crashes were. Each probe now faults in
  a re-exec'd child and is proven by the runtime's own `unexpected fault
  address` report at the announced address, not by the child merely dying;
  two control cases pin that. Test harness only — `SetPanicOnFault` is armed
  nowhere in library code, so using secmem was never affected. The daily
  Windows soak workflow, which existed to sample the crash, is retired. Scope
  and evidence in `WINDOWS.md`.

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

## [0.4.0] - 2026-09-07

The external security review, closed. Its one HIGH and every MEDIUM landed in
the train PRs; this release also carries the long tail of LOW and INFO findings,
each fix paired with a regression test shown to fail against the unfixed code —
except two where nothing observable from Go exists to test: the `memfd_secret`
close-on-exec flag (the descriptor is closed before the constructor returns)
and the placement of HKDF's Extract step inside its scrub window. Both are
listed under "Deliberately not proven" in `TESTING.md`.
Adds `InstallTerminationWipeNoExit` and `SecureBuffer.LockOrder`, hence minor.

*Correction, 2026-12-27:* the "one HIGH" was not named when this was written,
and which entry it was is not recorded.

### Changed

- **`release.sh` now refuses a stale in-repo dependency instead of passing it.**
  The ordering check only asked whether the required version was *published*.
  The failure it exists to prevent — the permanently inert
  `secmem-crypto/v0.3.0` — required a version that was published perfectly well;
  it was simply the previous one, because the tag was cut before the floor-raise
  PR merged. The gate therefore reported success on exactly the case it was
  written to catch. It now also requires that version to be the newest published
  one, fails closed when the proxy cannot be reached, and honours
  `SECMEM_ALLOW_STALE_DEP=1` for a deliberately older floor.

- **Nightly fuzzing covers every package and preserves failing inputs.** Targets
  were listed in the module root only, so `redact.FuzzSanitize` never ran, and a
  crash or hang input died with the runner — the reason a 2026-09-04
  `FuzzArgon2Params` timeout could not be diagnosed. The workflow now walks all
  packages and uploads any new `testdata/fuzz` input as an artifact.
  `staticcheck` is pinned to `2026.2.1` rather than tracking `latest`.

### Added

- **`InstallTerminationWipeNoExit`** — `InstallTerminationWipe` without the
  forced exit, for callers whose own handler owns termination. Adding exported
  API makes the next core release a minor bump.

- **`SecureBuffer.LockOrder`** — a process-unique, lifetime-stable ordinal.
  A caller that must hold two buffers' locks at once (a constant-time comparison
  of two secrets) can acquire them in ascending ordinal and never deadlock
  regardless of argument order. It lets `secmem-crypto` retire its address-based
  lock ordering, and the "sound while the GC does not relocate heap objects"
  caveat with it, at its next floor raise.

### Fixed

- **`Secret.ConstantTimeEqual` no longer deadlocks on a reversed comparison.**
  It took its two read locks in argument order, so `a.ConstantTimeEqual(b)` and
  `b.ConstantTimeEqual(a)` running concurrently acquired them in opposite
  directions; the writer-preferring lock makes the cycle routine (a `Destroy` or
  an emergency wipe queues a writer), and once wedged both buffers are
  unreachable for `Destroy` and `WipeAllSecrets` too. It now acquires in a fixed
  global order by `janitorKey`, a process-unique counter that assumes nothing
  about object placement — the ordinal `SecureBuffer.LockOrder` now exports.

- **Constructors now wipe the caller's input on failure, not only on success.**
  `NewBuffer`, `NewSyscallSafeBuffer` and `NewSecret` warn that the input is
  zeroed and must not be reused — but every error path returned with the
  plaintext intact. A caller following the warning does not wipe it themselves,
  so an allocation failure left the secret in an ordinary heap slice they
  believed was gone. The wipe is now deferred so future error paths cannot forget
  it. A retry after `ErrNoSecureMemory` therefore has nothing left to copy, and
  does not need one: that error depends only on the platform and on
  `WithInsecureFallback`, both knowable up front via `Probe`.

- **`Scrub`'s "nothing sensitive is on the abandoned copy" was false.** The entry
  wipe orders the stack growth, but `morestack` copies the *whole* stack, so the
  abandoned segment carries whatever the CALLER already had on its stack — a key
  in a local, or residue from an earlier operation — and returns to the stack
  pool unwiped, unreachable from Go. Added to the documented limits rather than
  left as a claim. Also corrects the stale "a no-op on other architectures",
  which has not been true since `scrubframe_arm64.s` landed.

- **`InstallTerminationWipe` now terminates the process on Windows instead of
  wiping and running on.** `os.Process.Signal` there implements only `os.Kill`
  and rejects `os.Interrupt` and SIGTERM, and the console event that triggered
  the handler has already been consumed — so the re-raise was a guaranteed
  no-op. Measured with a real `CTRL_C_EVENT` delivered to a child in its own
  process group: the first Ctrl-C wiped every secret and the process kept
  running, exiting only on a *second* one.

  That left it in the one state `WipeAllSecrets` does not support. The wipe
  deliberately leaves regions mapped so a late read returns zeros rather than
  faulting, a trade justified entirely by imminent termination — and reads
  still **succeed**. A surviving process therefore holds every key buffer
  readable and full of zeros, so an application treating the signal as "begin
  shutdown" can sign with an all-zero key or derive from zeros and be told it
  worked. Worse than either terminating or never wiping.

  secmem now exits with `0xC000013A` (`STATUS_CONTROL_C_EXIT`) — verified
  identical to the status Windows produces for an un-intercepted Ctrl-C, so no
  parent, batch file or CI step can tell a wrapped process from an unwrapped
  one. Unix is unchanged: the re-raise is a real `kill(2)` and already worked.

- **The emergency wipe could zero a different, live buffer without holding its
  lock.** The janitor keyed each registration by its mapping's base address.
  That is unique for a mapping's lifetime but not across lifetimes: free a
  region and the OS may hand the same base to the next allocation, which then
  registers under the identical key. `wipeInPlace` resolves a key, drops the
  janitor lock to wait on that region's lock, then resolves the key *again* — so
  a wipe blocked on a buffer that was destroyed during the wait could wake,
  resolve the key to the buffer now occupying that address, and zero it with
  `lockHeld=true`, i.e. with no lock on it at all. That races the new buffer's
  accessors and its `Seal`, which flips the pages to `PAGE_NOACCESS` mid-write.

  Reachable from the exact API combination the package documents as
  concurrency-safe: `WipeAllSecrets` running while one buffer is destroyed and
  another is allocated. Registrations are now identified by a counter, which
  cannot be reused, and the re-resolution additionally matches on the lock the
  caller actually holds — so the wipe is safe even if the key scheme changes
  again. Found by an external adversarial review; the reporter also flags it as
  a candidate mechanism for the unexplained one-off `windows/amd64` runtime
  corruption, since a stray write into re-handed address space lands in whatever
  the allocator gave that range next.

- **`memfd_secret` descriptors are now close-on-exec.** The fd was created with
  no flags and stayed inheritable across `ftruncate`, the guard reservation and
  the `MAP_FIXED` — so a `fork`+`exec` from any other goroutine in that window
  handed the child a live descriptor to the secret pages, making the strongest
  allocation tier the one that leaked across `exec`. The flag is `O_CLOEXEC`,
  not the `FD_CLOEXEC` the man page names: the kernel tests `flags & O_CLOEXEC`
  and `EINVAL`s anything else, so the wrong bit would have silently dropped
  every allocation to the weaker anon path. An `EINVAL` is retried bare with
  `fcntl(F_SETFD)` instead, so a kernel that disagrees still gets close-on-exec
  and never a tier downgrade.

- **`InstallTerminationWipe` no longer claims to terminate the process on
  Windows.** `os.Process.Signal` there supports only `os.Kill` and rejects both
  `os.Interrupt` and SIGTERM, so the re-raise was a guaranteed no-op whose error
  was discarded: the process ran on past Ctrl-C with every secret already
  zeroed, while the documentation said it exited. The failure is now logged and
  the platform limit is documented. The behaviour is deliberately not escalated
  to a forced `os.Exit`, because the installer promises never to take the exit
  away from a co-installed graceful shutdown.

  *Correction, 2026-12-27:* this describes a step on the way to the release, not
  0.4.0 itself. In 0.4.0 `InstallTerminationWipe` does end the process on
  Windows, as the earlier entry on the same subject says.

- **`redact` credential rules missed the shape structured logs actually emit.**
  The Tier-1 patterns were `field[=:]\s*\S+`, which requires the separator to
  follow the key immediately — so `{"password": "hunter2"}` matched nothing at
  all and went to the sink in full. `\S+` also stops at the first space, so
  `password="hunter 2 correct horse"` was only partly masked, leaving the rest
  of the secret in the message. All five fields are now built by one helper that
  allows a quoted key and consumes a quoted value whole.

- **`redact`'s CWE-117 backstop passed the C1 controls it claimed to strip.**
  `stripNonPrintable` tested `r >= 32 && r != 127`, which lets every C1 code
  point (U+0080–U+009F) through while the doc comment said C0/C1. That includes
  U+009B, the single-character CSI, which a terminal decoding the stream as
  Latin-1/ISO-2022 acts on exactly as it would on the two-byte `ESC [` the ansi
  rule strips — so the backstop was bypassable by spelling the escape
  differently. Invalid UTF-8 bytes are now reported as redacted rather than
  silently becoming U+FFFD.

- **`redact`'s allowlist switched itself off when its label appeared twice.**
  `isAllowlisted` used `FindStringIndex`, which returns the EARLIEST match, and
  compared that match's end against the credential's start. A message mentioning
  the label anywhere earlier therefore failed the comparison and redacted a
  value the allowlist existed to exempt. All occurrences are now considered.

- **`redact.Handler` misfiled `WithAttrs` attributes into groups opened later.**
  It held them and re-added them to every record, so the inner handler emitted
  them at whatever nesting it had reached — meaning
  `log.With("req", id).WithGroup("db").Info(...)` produced
  `{"db":{"req":…}}` instead of `{"req":…,"db":{…}}`, violating the positional
  guarantee in `slog.Handler`'s contract. They are now handed to the inner
  handler at the point they are added, which is where that decision belongs.

- `WipeAllSecrets` no longer lets one borrowed buffer strand another's secret.
  The emergency wipe's second pass blocked on the deferred regions sequentially,
  in map-iteration order. Because `tryWipeInPlace` defers a region whose lock is
  held at the instant it looks — including momentarily — a buffer that was
  merely mid-`WithBytes` during the first pass could be serialized behind a
  genuinely stuck borrow and keep its plaintext for as long as that borrow ran.
  That is precisely the hostage situation the two-pass split exists to prevent,
  reintroduced by the second pass itself. Each deferred region is now waited on
  independently, so ordering cannot matter. Present since the two-pass wipe
  landed, and reachable on any `WipeAllSecrets` call — including from
  `InstallTerminationWipe` — whenever a second buffer was in use at the moment
  the wipe began.

- **`ArenaSlot.Release` no longer reports a spurious canary violation after an
  emergency wipe.** `WipeAllSecrets` zeroes the whole slab, canary strips
  included, and leaves it mapped; `Release` re-verified the strip without
  checking the arena's wiped flag, so every release after an emergency wipe
  returned `ErrCanaryViolation` — documented as a memory-safety bug report — for
  an overflow that never happened. It now skips the check (not the wipe) once the
  arena is wiped, as the janitor side already did.

- **`Seal` fails closed when the cipher rollback also fails (Windows).** On an
  mprotect failure Seal rolled the in-place cipher back; if that decrypt also
  failed it returned unsealed with the contents still ciphertext, so accessors
  handed out ciphertext as the secret and a retried Seal double-encrypted. It now
  stays sealed — the only state whose invariants still hold, and `Unseal`
  recovers it — and never runs the cipher over already-encrypted contents.

- **`EnsureMemlockLimit` no longer truncates the request or lowers a raised
  limit.** On windows/386 a request above 4 GiB wrapped through `uintptr` and was
  still reported as met; and two concurrent callers could each read the old limit
  and have the smaller one clobber the larger raise. The request is now bounds-
  checked against `uintptr`, the value returned is what was actually set, and the
  read-check-set is serialized.

- **The Linux frame-release step is no longer inert.** `madviseBeforeFree`
  advised `MADV_DONTNEED` on a still-mlocked region, which the kernel refuses
  with `EINVAL`, so the documented "release frames" step — and the
  unwiped-release fallback that leaned on it — did nothing. It now uses
  `MADV_DONTNEED_LOCKED`, accepted on both the anonymous and `memfd_secret`
  tiers; the per-tier guarantee is documented, and a failure on the
  unwiped-release path is surfaced rather than swallowed.

- **`scrubframe_arm64.s` carries the build constraint its amd64 counterpart
  has**, so `go vet` no longer fails on the linux/arm64 `runtimesecret`
  configuration, where the assembly was compiled without its Go declaration.

- **CPU feature detection checks the maximum CPUID leaf before querying leaf 7.**
  On a processor whose maximum basic leaf is below 7 the unguarded query returned
  another leaf's data, which could be read as a false `CLFLUSHOPT` flag and
  select a wipe path the CPU does not support.

- **The preempt window refuses to restore on the wrong OS thread.** If the
  scrubbed `fn` unbalanced `runtime.LockOSThread`, the goroutine could migrate
  mid-window and the restore would unmask signals on the wrong thread, leaving the
  original thread's `SIGURG`/`SIGPROF` blocked for the process lifetime — no
  async preemption, invisible to the profiler. The contract is now documented and
  a violation is detected rather than silently leaking.

- **The termination-wipe handler stays installed after a survived signal.** It was
  one-shot: with `InstallTerminationWipeNoExit` on Windows, or a co-installed
  handler on Unix, the process survives the first signal — but the wipe handler
  had already exited, so a secret created afterward would not be wiped on a second
  signal. It now re-arms when the process is left running. With
  `InstallTerminationWipeNoExit` on Windows that means a second Ctrl-C wipes
  again rather than ending the process on the default disposition —
  termination is the caller's, as NoExit promised.

- **Darwin gets a zero-on-release backstop for the teardown that never reaches
  the wipe.** A region released while still mlocked — the janitor's
  release-unwiped branch, or the kernel tearing down a process that died before
  the janitor ran — is now advised `MADV_ZERO_WIRED_PAGES` at allocation, so the
  kernel zeroes its frames on unwire. `freeSecretMem` no longer munlocks first:
  munmap unwires as part of deletion and is the only unwire that honours the
  advice (an explicit munlock clears the flag without zeroing). The limits are
  documented in the code from the XNU sources: full coverage for a writable
  region on macOS 26+, one page per entry on older kernels, and nothing for a
  sealed or read-only region on new kernels — no Darwin mechanism zeroes frames
  behind a mapping the process cannot write.

## [secmem-lint/v0.2.0] - 2026-09-07

The analyzer stopped certifying code it never examined: eight false-negative
classes closed, and receivers and parameters matched by object rather than by
name. Minor: analyzer behaviour changed.

### Fixed

- **`secmem-lint` no longer certifies code it never examined.** Eight
  false-negative classes, every one of which reported clean rather than
  reporting a limitation:

  - Assignment escapes matched only a bare identifier, so `s.field = b`,
    `m[k] = b`, `out[i] = b` and `*p = b` were all silently clean — stashing a
    borrowed slice in a struct field being the most natural way to leak one.
    Targets are now classified by shape, with a local struct or array value
    still correctly treated as staying inside the lease.
  - Logging **methods** could never match. The sink table is keyed by
    `import/path.Func`, so `sl.Info(b)`, `l.Printf("%s", b)` and
    `slog.Default().Warn(…, b)` all resolved their receiver to a variable or a
    call result rather than to a package name. Now matched by receiver type, so
    an unrelated `Info` method is still not swept in.
  - `append(dst, b[:n]...)` escaped unflagged, because only a bare identifier
    was matched where the rest of the file already used `refersToParam`.
  - `panic(b)` was not flagged, though the value lands in the runtime traceback
    and in any `recover()`.
  - Sink table omissions: `log.Panicln` (both its siblings were present),
    `log/slog.Log`, `log/slog.LogAttrs`, `fmt.Append`, `fmt.Appendf`,
    `fmt.Appendln`.
  - The reentrancy set omitted `SetByteAt`, which takes the **exclusive** lock
    and is therefore an unconditional self-deadlock, and the `rLock`
    inspectors `Len`, `MappedLen`, `IsSealed`, `IsDestroyed` — a nested read
    acquire deadlocks as soon as a writer queues between the two, because the
    lock is writer-preferring.

  All fifteen new fixture cases were verified to fail against the previous
  analyzer, so none of them is a vacuous assertion.

  The improved analyzer immediately caught a real instance in this repo's own
  shipped example: `ExampleScope` called `buf.Len()` from inside
  `buf.WithBytesErr`, taking the read lock a second time from within the borrow.
  Fixed to use `len(b)`, which the borrowed slice already carries and which
  needs no lock — the pattern the example should have been demonstrating.

- **`secmem-lint` matches receivers and parameters by object, not by name.**
  The reentrancy check silently did nothing when the buffer lived in a struct
  field or any non-identifier receiver, and the goroutine-capture check flagged
  shadowed variables that merely shared a parameter's name. Both were one
  defect — matching AST shape instead of `types.Object` — and are fixed together.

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

## [0.3.0] - 2026-08-16

The result of the library's first adversarial audit. Every finding below was
reached from the source rather than reported in the field, so nothing here is
known to have bitten anyone — but two of them are the kind that would never have
announced themselves: a compiler barrier that was not one, and an emergency wipe
that leaked the mappings it wiped.

`ErrWiped`, `Capabilities.FrameScrub`, and `Capabilities.AsyncPreemptSuppressed`
are the only API additions and nothing was removed, so the change is backward
compatible (confirmed by `gorelease`). Behavior changes that the type surface
does not show are listed under **Changed** — read that section before upgrading.

### Fixed

- **The portable wipe's compiler barrier was not a barrier.** `secureWipe` on
  every architecture without wipe assembly — everything except amd64 and arm64
  — zeroed via `subtle.ConstantTimeSelect(1, 0, b[i])`. With a constant selector
  that whole expression folds to a constant `0` at compile time, leaving exactly
  the plain zeroing loop over never-read-again memory that it was written to
  protect from dead-store elimination. Go's compiler does not currently remove
  that loop, so this is a latent hole rather than a known leak, but "does not
  currently" is not a guarantee and the package's entire promise rests on the
  zeros reaching memory. The wipe now takes its zero byte from a package-level
  atomic (not a compile-time constant), reads every byte back into an
  accumulator, and publishes the accumulator to a second atomic, so the stores
  are provably observed. Verified in the GOARCH=386 disassembly: both loops and
  both atomics survive.
- **`WipeAllSecrets` no longer leaks the mappings it wipes.** It deliberately
  leaves regions mapped so a late read returns zeros instead of faulting on
  freed memory — but nothing ever completed the unmap, so the address space and
  the locked pages were held until process exit. Wiped regions are now retained
  separately, and a later explicit `Destroy` — or the GC cleanup once the
  wrapper is unreachable — finishes the reclaim. That is safe where the
  emergency path is not: both run with no accessor in flight.
- **One slow borrow no longer holds the whole emergency wipe hostage.** Wiping a
  region takes its exclusive lock, so a buffer parked inside a `WithBytes`
  callback cannot be wiped until that callback returns — correct, since zeroing
  memory a callback is reading is a data race. But the single blocking pass
  meant one slow borrow delayed every *other* secret in the process, in registry
  map order. The wipe now runs a non-blocking pass first and blocks only on what
  is left, so a stuck borrow delays only its own buffer.
- **A `Destroy` racing the emergency wipe no longer strands the mapping.** The
  blocking wipe pass removed a region from the registry *before* taking its
  lock, leaving a window in which the key was in neither the live set nor the
  wiped set. A `Destroy` already queued on that same lock reached the janitor
  inside that window, found nothing to free, reported success, and never
  unmapped; the retain that landed afterwards then filed the region where
  nothing collects it. The GC-cleanup path was worse, since its cleanup is
  stopped and never runs again. The lock is now held across the whole take /
  wipe / retain sequence. Reached by the exact API pair `WipeAllSecrets`
  documents as safe to use concurrently.
- **`memfd_secret` mappings now apply `MADV_DONTFORK`, and report whether it
  took.** The L4 mapping is `MAP_SHARED`, so a forked child did not inherit a
  copy-on-write snapshot of the secret pages — it shared the live ones. `noFork`
  was reported `false` without anything having been attempted. It is now
  attempted and the outcome reported honestly per allocation.
- **windows/386 did not compile.** The WER dump-exclusion size bound was written
  `int(^uint32(0))`, whose constant overflows `int` on a 32-bit word. Widened to
  `uint64`, and the cross-compile matrix gained the windows/386 row that would
  have caught it — nothing else in it is both Windows and 32-bit.

### Added

- `ErrWiped` — returned by every mutating method after `WipeAllSecrets` has
  emergency-wiped the object, and by `SecureArena.Acquire`. Previously those
  calls succeeded, which let a process that kept running write a *fresh* secret
  into a region the emergency wipe had already reported as handled. Reads still
  work and return the zeros. It wraps `ErrDestroyed`, so existing
  `errors.Is(err, ErrDestroyed)` checks keep working unchanged; test for
  `ErrWiped` only to tell "the process emergency-wiped this" apart from "the
  owner destroyed this".
- **Asynchronous-preemption suppression inside `Scrub` windows (Linux).** Go's
  non-cooperative preemption is signal-delivered, and `runtime.asyncPreempt`
  saves the entire user register file — general purpose and vector — onto the
  goroutine stack at an arbitrary instruction boundary. Land one inside a cipher
  round and a copy of live key material is written to the stack at an offset
  nothing chose and nothing tracks. `Scrub` now blocks SIGURG for the duration
  of its window, so that spill cannot happen. Cooperative preemption is
  untouched, so the collector still reaches the goroutine through ordinary calls
  — but a window whose callback contains an unbounded loop with no function
  calls offers no cooperative preemption point either and will stall `suspendG`;
  keep callbacks short and call-bearing, which the borrowing contract already
  asks for. Unavailable on Windows (preemption there rewrites thread context
  rather than delivering a signal, and nothing in userspace can mask that) and
  on Darwin (no `PthreadSigmask` in `x/sys/unix`).
- **arm64 scrub-frame assembly.** `Scrub`'s stack-band burn was amd64-only and
  silently did nothing elsewhere; arm64 now has a real implementation.
- `Capabilities.FrameScrub` and `Capabilities.AsyncPreemptSuppressed` — report
  whether the two mechanisms above are real on the running platform rather than
  leaving callers to infer it. Both feed `Warnings()`.
- **THREAT-MODEL.md gains a stack-residue section** enumerating what `Scrub`
  reaches, what it does not, and — stated separately — which of the gaps are
  constraints of the Go runtime or the OS rather than defects. KERNELS.md and
  TESTING.md record the verified kernels and the contention measurements behind
  the lock rework.

### Changed

- **`SecureArena` per-slot bookkeeping dropped from 90 to 16 bytes** — measured
  at 4096 × 32-byte slots, where the Go-heap index went from 1.88× the locked
  slab it describes to 0.34×. For a type whose stated purpose is hundreds of
  short-lived per-session keys, the metadata previously cost nearly twice the
  secrets. Three changes got there: `slotMeta` now carries one `atomic.Uint64`
  generation that encodes liveness in its low bit (even = free, odd = live)
  instead of a separate flag padded to a cache line; the free list is an
  intrusive `int32` link inside `slotMeta` rather than a separate `[]int`; and
  the canary zones are a fixed-size descriptor regenerated on demand rather than
  a materialized `[][2]int` costing 16 bytes per slot.
- **The arena borrow path is now lock-free.** Slot liveness is one atomic load
  and compare against the handle's generation, with no mutex on the read side.
- **`SecureArena.Acquire` and `LiveCount` are O(1)**, not a scan over every
  slot. A consequence worth knowing: after any `Release`, `Acquire` hands out
  the most recently freed slot rather than the lowest free index. A fresh arena
  still hands out 0, 1, 2, … Nothing documented the old order, but code that
  depended on it will observe the change.
- **`NewArena` now rejects `count > math.MaxInt32`** with an error, rather than
  overflowing the intrusive free link quietly.
- **The buffer read-write lock has an atomic read fast path.** The read side
  sits under every `SecureBuffer` access and every `ArenaSlot` borrow, and it
  previously took a mutex in both directions. Measured, that was ~85% of the
  cost of an arena borrow at 16 cores, and aggregate throughput *fell* as cores
  were added — goroutines borrowing entirely disjoint secrets were serializing
  on it. Readers now enroll with a single atomic add and take no mutex unless a
  writer is involved. Writers stay on the mutex-and-cond slow path, so every
  blocking state remains durably blocked under `testing/synctest`. Writer
  preference is unchanged.
- **`WipeAllSecrets` documents that it can block**, which it always could. A
  borrowing callback that never returns blocks it forever; the alternative would
  be zeroing memory a callback is actively reading. The two-pass wipe contains
  the cost to the offending buffer. If your shutdown path must be bounded, run
  it in its own goroutine and exit on a timer — the first pass will have done
  its work regardless.
- **`EnsureMemlockLimit` documents that it disarms an implicit guard.** A
  bounded `RLIMIT_MEMLOCK` is incidentally what stops an oversized `NewArena`
  from killing the process: `NewArena` requests its locked slab before its
  Go-heap slot index precisely because a refused slab returns an error while a
  refused heap allocation is `runtime.throw`, which no `defer` and no `recover`
  survives. Raising the budget raises that ceiling with it; raising it to
  unlimited removes it. If you raise it and then size arenas from something
  outside your control, bound the count yourself.
- **The `RLIMIT_MEMLOCK` guidance is now measured rather than folklore.** The
  ceiling is `RLIMIT_MEMLOCK / pagesize` buffers exactly, and current
  systemd-based distributions default it to 8 MiB — 2048 buffers at 4 KiB
  pages, measured on stock Ubuntu 26.04/amd64 and Armbian/arm64 — not the
  historical 64 KiB kernel default that allowed about a dozen. Read the runtime
  limit rather than designing against either number.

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

## [0.2.0] - 2026-07-19

A bug-fix release for the core `secmem` module, and the reason to upgrade
promptly: v0.1.0 could **crash the process** on a documented API sequence.
`ErrReadOnly` is the only API addition, so the change is backward compatible
(confirmed by `gorelease`).

### Fixed

- **Read-only buffers and arenas no longer fault the process on a mutating
  call.** `ReadOnly()` sets the region to `PROT_READ`, but the mutating methods
  did not check for it, so a `SecureBuffer.CopyIn`, `SetByteAt`, `Truncate`, or
  `ReadFrom` — or an `ArenaSlot.Release`, which wipes the slot — issued after
  `ReadOnly()` wrote to the read-only page and crashed the process with SIGSEGV.
  They now return the new `ErrReadOnly` at the API boundary instead, honoring
  the "misuse returns an error, never crashes" contract. `Release` refuses
  without wiping — the slot stays acquired, and `ReadWrite` then `Release`, or
  `Destroy`, completes the wipe. Surfaced by the new lifecycle fuzzers.
- **Read-only state now survives a `Seal`/`Unseal` cycle on every platform.**
  The Windows seal cipher (`CryptProtectMemory`) encrypts in place, so `Seal()`
  on a read-only `SecureBuffer` failed there while succeeding on Linux. `Seal`
  now lifts the read-only protection for the encrypt and `Unseal` restores it,
  so a read-only buffer sealed for dormancy is still read-only when it wakes —
  the physical page protection always matches the flag.

### Added

- `ErrReadOnly` — the sentinel returned by the mutating methods and
  `ArenaSlot.Release` when the buffer or arena is in the read-only
  (`PROT_READ`) state. Call `ReadWrite` before mutating.
- `FuzzBufferLifecycle` and `FuzzArenaLifecycle` — state-machine fuzzers that
  drive a buffer or arena through arbitrary operation sequences against a
  model, asserting that misuse always returns the right sentinel and never
  panics or faults. They found the read-only faults fixed above.
- `DESIGN.md` — why the layered protections are arranged as they are — and
  `PITFALLS.md` — the common secure-memory mistakes and their correct forms.

## [secmem-lint/v0.1.0] - 2026-07-14

First tagged release of the `secmem-lint` module — a `go/analysis` analyzer
(and `cmd/secmem-lint` vet tool) enforcing secmem's borrowing-closure
discipline at compile time: the slice borrowed from `WithBytes`/`WithBytesErr`
(and `WithScalar`/`WithSeed`/`WithDER` in `secmem-crypto`) must not escape the
closure. Default checks cover `string()` conversion, append-spread, copy /
channel / goroutine / assign-to-outer escape, and dangerous stdlib sinks;
`-strict` adds the same-buffer-reentrancy (R1) and secret-in-plain-string (N1)
checks. Its own module (`golang.org/x/tools` only), so it adds nothing to
either library module's dependency graph.

*Correction, 2026-12-27:* it does not enforce the rule at compile time. It is a
`go vet` tool that detects a list of common mistakes; the compiler accepts all
of them.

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

## [0.1.0] - 2026-07-16

First tagged release of the core `secmem` module.

### Added

- `SecureBuffer` — off-heap, page-locked secret storage with borrowing-closure
  access (`WithBytes`/`WithBytesErr`), copy-out/in, sealing, read-only
  protection, and deterministic wipe on `Destroy`.
- `WipeAllSecrets` and `InstallTerminationWipe` — opt-in emergency wiping. The
  library installs **no** signal handler by default (importing it never touches
  process-global signal state); a consumer either calls `WipeAllSecrets` from
  its own shutdown handler or opts into `InstallTerminationWipe`, a cooperative
  termination-signal handler that deregisters only its own channel and never
  resets or ignores other handlers.
- `SecureArena` — a single locked slab of fixed-size slots for many small,
  short-lived secrets at O(1) OS overhead, with ABA-guarded acquire/release.
- `Secret` — a leak-safe value type that renders as `[REDACTED]` through
  `fmt`, `encoding/json`, and `log/slog`.
- `Capabilities` and `Probe` — honest, per-allocation and per-platform
  reporting of which protections are actually in force, with `Warnings()` and a
  one-line `String()`.
- Guard pages and an overflow canary bracketing every allocation; a linear
  over/under-flow faults or is caught on destroy. On Linux this includes the
  `memfd_secret` `MAP_FIXED`-into-a-reservation construction.
- `Scrub` / `ScrubErr` — register, stack, and heap residue erasure via
  `runtime/secret` where available (`GOEXPERIMENT=runtimesecret`), with a
  best-effort stack-frame wipe elsewhere.
- Fail-closed policy on platforms with no lockable off-heap memory:
  constructors return `ErrNoSecureMemory` unless `WithInsecureFallback()` is
  passed.
- Process-hardening helpers: `HardenProcess` (dumpable=0 and no-new-privs on
  Linux; Arbitrary Code Guard and strict handle checks on Windows),
  `DisableCoreDumps`, and `EnsureMemlockLimit`.
- Platform dump/copy hardening applied by the allocator: `MADV_DONTDUMP` /
  `MADV_DONTFORK` / `MADV_NOHUGEPAGE` / `MADV_UNMERGEABLE` on Linux; WER dump
  exclusion and a kernel-keyed sealed-state cipher (`CryptProtectMemory`) on
  Windows.
- `secmem/redact` subpackage — a configurable `Sanitizer` and an `slog.Handler`
  wrapper for boundary-level log scrubbing (credential masking and CWE-117
  injection neutralization). Standard library only.
- `KERNELS.md` — a log of the Linux kernels the suite has been executed on, with
  the guard-fault, `memfd_secret`-isolation, and canary proofs recorded per row.
  Now includes real **arm64** (Ampere Altra) and a spread of amd64 kernels
  (5.10 → 7.x) run on disposable cloud hardware.
- `ENVIRONMENTS.md` — how secmem behaves across root / non-root / rootless and
  constrained `RLIMIT_MEMLOCK`, and why `memfd_secret` availability is a kernel
  `CONFIG_SECRETMEM` property rather than a version guarantee.

  *Correction, 2026-12-27:* both the build option and the version matter. Before
  Linux 6.5 a kernel with `CONFIG_SECRETMEM=y` still has the call switched off
  unless it is booted with `secretmem.enable=y`. `ENVIRONMENTS.md` has the
  details.
- `TESTING.md` — the verification companion to the guarantee matrix: every
  security claim mapped to the test that proves it, or the stated reason it
  cannot be (the fused wipe+munmap, the structural constant-time argument).
- CI now runs the `GOEXPERIMENT=runtimesecret` variant (so the
  register/stack/heap erasure integration tests actually execute) and executes
  the suite on 32-bit x86 rather than only compiling it; a
  `testing.AllocsPerRun` gate enforces no-heap-escape on the borrow/copy/
  compare paths.

### Fixed

- `SecureBuffer`, `SecureArena`, and `ArenaSlot` now redact themselves under
  every formatting and logging path (`fmt`'s `%v`/`%+v`/`%s`/`%x`, `Println`,
  error-wrapping, `log/slog`) — matching `Secret`'s existing behavior. Without
  this, `fmt`'s default struct printer reflected into the guarded region and
  crashed the process with an unrecoverable hardware fault rather than
  printing anything; the crash, not a plaintext leak, was the actual failure
  mode on every path tested. Found in a pre-release audit; regression tests
  cover all three types, both the pointer and (where a value copy is not
  itself a `go vet` copylocks violation) a dereferenced value.

[0.8.0]: https://github.com/deadpoets/secmem/compare/v0.7.0...v0.8.0
[secmem-crypto/v0.10.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.0
[secmem-lint/v0.5.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.5.0
[Unreleased]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.5...HEAD
[secmem-crypto/v0.12.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.12.0
[secmem-lint/v0.7.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.7.1
[1.0.0-rc.5]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.4...v1.0.0-rc.5
[0.8.3]: https://github.com/deadpoets/secmem/compare/v0.8.2...v0.8.3
[1.0.0-rc.4]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.3...v1.0.0-rc.4
[0.8.2]: https://github.com/deadpoets/secmem/compare/v0.8.1...v0.8.2
[1.0.0-rc.3]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.2...v1.0.0-rc.3
[secmem-crypto/v0.11.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.11.0
[secmem-lint/v0.7.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.7.0
[1.0.0-rc.2]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.1...v1.0.0-rc.2
[secmem-crypto/v0.10.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.2
[secmem-lint/v0.6.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.2
[0.8.1]: https://github.com/deadpoets/secmem/compare/v0.8.0...v0.8.1
[1.0.0-rc.1]: https://github.com/deadpoets/secmem/compare/v0.8.0...v1.0.0-rc.1
[secmem-crypto/v0.10.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.10.1
[secmem-lint/v0.6.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.1
[secmem-lint/v0.6.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.0
[secmem-crypto/v0.9.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.9.0
[0.7.0]: https://github.com/deadpoets/secmem/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/deadpoets/secmem/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/deadpoets/secmem/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/deadpoets/secmem/compare/v0.3.0...v0.4.0
[secmem-crypto/v0.7.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.7.0
[secmem-crypto/v0.6.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.6.0
[secmem-crypto/v0.5.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.5.0
[secmem-crypto/v0.4.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.4.0
[secmem-lint/v0.3.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.3.0
[secmem-lint/v0.2.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.2.0
[secmem-crypto/v0.8.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.8.0
[secmem-lint/v0.4.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.4.0
[secmem-crypto/v0.3.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.2
[secmem-crypto/v0.3.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.1
[secmem-crypto/v0.3.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.3.0
[0.3.0]: https://github.com/deadpoets/secmem/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/deadpoets/secmem/compare/v0.1.0...v0.2.0
[secmem-crypto/v0.2.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.2.0
[secmem-lint/v0.1.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.1.0
[secmem-crypto/v0.1.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-crypto%2Fv0.1.0
[0.1.0]: https://github.com/deadpoets/secmem/releases/tag/v0.1.0
