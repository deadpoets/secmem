# secmem-crypto

Cryptography on keys held in a
[`secmem.SecureBuffer`](https://pkg.go.dev/github.com/deadpoets/secmem#SecureBuffer):
off the Go heap, in pages the operating system has locked, wiped on release.
Signing, key agreement, ML-KEM, AEAD, key derivation, and reading and writing key
files.

Most operations leave no copy of the key behind. RSA and ECDSA signing cannot
avoid it, and those types are refused by default on builds where nothing erases
the copies. [docs/protection.md](https://github.com/deadpoets/secmem/blob/main/docs/protection.md) has the result per key type and per
attack.

```sh
go get github.com/deadpoets/secmem/secmem-crypto
```

Requires Go 1.26 or later; `MLDSASigner` needs Go 1.27.

**Which core it works with.** Each release names the oldest core it accepts. Go
selects that one, or a newer one that your program asks for. `v1.0.0-rc.6` counts as
newer than every `v0.8` release. CI runs the tests of this module on two cores: the
required one, on linux/amd64, and the core's source at the same commit, on every
platform.

| secmem-crypto | Requires core | Also tested with core |
|---|---|---|
| v0.13.0 | v0.8.4 | v1.0.0-rc.6 |
| v0.12.0 | v0.8.3 | v1.0.0-rc.5 |
| v0.11.0 | v0.8.1 | v1.0.0-rc.3 |
| v0.10.2 | v0.8.1 | v1.0.0-rc.2 |
| v0.10.1 | v0.8.0 | v1.0.0-rc.1 |

Other pairs are allowed by the version rules and were not tested.

This page describes v0.13.0. What changed since v0.12.0:

- **Added:** key files for ML-DSA, ML-KEM and X25519 (`ParseDecapsulationKey`,
  `ParseX25519Key`), `MarshalPKCS8PrivateKey` and its passphrase forms, and `Seal`
  and `Unseal` on every key type (v0.12.0 has them on `MLDSASigner` only).
- **Breaking:** `X25519Key.ConstantTimeEqual` also returns an error;
  `NewX25519Key` refuses a sealed buffer; `WipeEd25519Scalar` is gone; and only
  this module can implement `Signer`.
- **Changed:** encrypted OpenSSH files are written with 24 bcrypt rounds instead
  of 16.

**Use something else when** the key can live in an HSM, a TPM or a cloud key
service; when you need FIPS-validated cryptography, which this is not; or when you
sign continuously with RSA or ECDSA, as a server with an ordinary public TLS
certificate does.

> **Not independently audited.** This module contains its own implementation of
> Ed25519 signing and modified copies of other people's cryptographic code, and no
> third party has reviewed it. See
> [The parts that should make you look twice](#the-parts-that-should-make-you-look-twice),
> [SECURITY.md](https://github.com/deadpoets/secmem/blob/main/SECURITY.md) and [docs/threat-model.md](https://github.com/deadpoets/secmem/blob/main/docs/threat-model.md).

## Why this module exists

Go's crypto APIs generally want key material as an ordinary `[]byte` or a struct
on the heap. Handing them a secret copies it out of protected memory. The
collector does not wipe what it frees, a heap dump contains it, and secmem's wipe
cannot reach it. Where the standard library can do the job without that, use the
standard library.

## What is in it

The **class** says what an operation leaves behind:

- **contained**: when the call returns, no copy of the secret is left outside
  locked memory, on any build. This is what the project's own memory scan finds;
  it is not a certification of any kind. Most of these put nothing secret on the
  heap at all; the ones that must (an AES key schedule, for example) wipe it
  before returning, and a test fails if the wipe stops finding it.
- **runtimesecret-only**: the standard library copies the secret into heap objects
  this module cannot reach. On linux/amd64 or linux/arm64 built with
  `GOEXPERIMENT=runtimesecret` the runtime erases them at the first garbage
  collection after they become unreachable, which can be two minutes in a quiet
  process. On every other build nothing erases them. A key used even once a second
  has a copy on the heap almost all the time, on both.

| Entry point | What it does | Class |
|---|---|---|
| `Ed25519Signer` | a `crypto.Signer` that signs in place | **contained** |
| `MLDSASigner` (Go 1.27+) | an ML-DSA-44/65/87 (FIPS 204) `crypto.Signer` | **contained** |
| `ECDSASigner`, `RSASigner` | `crypto.Signer`s that rebuild the key through the standard library for each signature; [refused on most builds](#rsasigner-and-ecdsasigner-on-a-legacy-build) without `AllowHeapTransients()` | **runtimesecret-only** |
| `AsSSH` | an `ssh.Signer` over any of the signers `x/crypto/ssh` supports; never offers SHA-1 `ssh-rsa` | that of the signer |
| `X25519Key` | X25519 key agreement (RFC 7748) | **contained** |
| `MLKEM768Key`, `MLKEM1024Key` | ML-KEM decapsulation keys (FIPS 203) | **contained** |
| `Encapsulate768`, `Encapsulate1024` | the sender's side of ML-KEM | **contained** |
| `ParsePrivateKey`, `ParsePrivateKeyWithPassphrase` | [open a signing key file](#key-files-it-reads) | **contained** (the parser; an RSA or EC key is then its type's class) |
| `ParseDecapsulationKey`, `ParseX25519Key` and their `WithPassphrase` forms | the same for ML-KEM and X25519 keys, which do not sign | **contained** |
| `MarshalPKCS8PrivateKey`, `…WithPassphrase`, `…WithPassphraseParams` | [write a PKCS#8 file](#key-files-it-writes) from any key type but RSA and ECDSA | **contained** |
| `MarshalOpenSSHPrivateKey`, `…WithPassphrase`, `…WithPassphraseParams` | write an OpenSSH file from an `Ed25519Signer` | **contained** |
| `WithAESGCM` | lends AES-GCM to a callback, then wipes the key schedule | **contained** (between uses) |
| `OpenInto`, `SealFrom` | decrypt into, or encrypt from, a buffer | **contained** (the plaintext) |
| `HKDFInto`, `HMACInto`, and `HKDFSHA256Into`, `HMACSHA256Into` and (from v0.14.0 on) their SHA-384 and SHA-512 forms | RFC 5869 and RFC 2104 into a buffer | **contained** over SHA-2 and SHA-3; other hashes are **runtimesecret-only** and refused as RSA is |
| `Argon2Into`, `Argon2IntoContext`, `Argon2IDKeyInto`, `Argon2DeriveInto` | Argon2 (RFC 9106) into a buffer; the working memory is on the heap during the call | **contained** |
| `Argon2Workspace`, `Argon2Pool` | the same with the working memory locked, and reused | **contained** |
| `BcryptPBKDFInto` | OpenSSH's bcrypt_pbkdf, for that format; for a new design use Argon2 | **contained** |
| `GenerateDicewarePassphrase` | a random passphrase from the EFF long wordlist | **contained** |

From v0.14.0 on, every key type has `Capabilities()`, which reports what protections
the memory of the key got, and prints as `[REDACTED]` through `fmt` and `log/slog`.

### Signing keys

- **`Ed25519Signer`** makes one heap allocation per signature, the signature, for
  messages up to 4 KiB. A longer message puts the nonce's pre-image on the heap,
  wiped before return.
- **`MLDSASigner`** keeps the 32-byte seed in one buffer and the expanded key,
  about 88 KiB, in a second. The standard library's own `Sign` runs on it there.
  Its per-signature secrets reach 66 KiB down the stack, past the 32 KiB that
  `Scrub` covers, so `Sign` wipes a 96 KiB band itself.
- **`ECDSASigner` and `RSASigner`** wipe the copies they can reach: the
  `big.Int` limbs and, for RSA, the standard library's FIPS-form key. The rest
  are listed in the type documentation and in the [table
  below](#what-each-signer-actually-buys-you).

### Key agreement and ML-KEM

- **`X25519Key`** runs the standard library's ladder, copied into
  `internal/x25519`, on the scalar in the buffer, and writes the shared secret
  into the buffer it returns. Its public key is computed once, at construction.
- **`MLKEM768Key` and `MLKEM1024Key`** hold the 64-byte seed and run a
  [modified copy](#a-copy-of-the-standard-librarys-ml-kem-decapsulation) of the
  standard library's expansion and decapsulation. **Decapsulation is therefore not
  performed by Go's FIPS 140-3 module.** For CNSA 2.0 use the 1024 set.
- **`Encapsulate768` and `Encapsulate1024`** run the standard library's code and
  wipe the heap slice it returns, which holds both the shared key and the
  randomness that recovers it from the public ciphertext.

### Sealing an idle key

Every key type has `Seal` and `Unseal`, and so do the `Signer` and
`DecapsulationKey` interfaces. A sealed key is unreadable to the process itself
until `Unseal`: the page is no-access and a changed byte is refused. (Encryption
of a sealed buffer outside Windows needs core v1.0.0-rc.6, which `go get` does not
select by itself.) The
public half keeps working. Everything else returns an error wrapping
`secmem.ErrSealed`. Both calls are idempotent, so there is no `IsSealed`: call
`Unseal` before use.

Seal a key that is idle for seconds or longer, not one in constant use. A pair
costs about 0.06 ms, or 0.2 ms with the encryption, against 0.03 ms for an Ed25519
signature. For ML-DSA-65, whose expanded key is large, it is 0.4 ms, or 2.5 ms.
(Measured on a 2025 desktop.)

### AEAD

- **`WithAESGCM`** wipes both round-key arrays of the `aes.Block`, their copy in
  the GCM object, and its GHASH table, on return, error or panic. It finds them by
  reflection and checks the layout before expanding the key. The lent AEAD panics
  with `ErrAEADOutOfScope` if used after the callback. Build it per use: sealing
  1 KiB costs about 2.4 µs against 0.2 µs on a kept AEAD (`BenchmarkAESGCM`).
- **`OpenInto` and `SealFrom`** keep the plaintext off the heap. The AEAD's key is
  wherever the `cipher.AEAD` you pass keeps it: on the heap for as long as the
  object lives, unless it came from `WithAESGCM`. `OpenInto` returns an error if
  the AEAD did not write in place. `SealFrom` allocates the ciphertext unless `dst`
  has room for it.

### Key derivation

- **`HKDFInto` and `HMACInto`** over SHA-2 or SHA-3 keep the hash state on the
  stack, and their working memory on the stack up to about 1 KiB and in a locked
  buffer beyond. The only allocation is the hash instance used to identify the
  hash.
- **`Argon2Into`** and its variants hold their working memory (64 MiB by default)
  on the heap during the call, where it can be paged out or dumped, and wipe it
  before returning. `Argon2Workspace` and `Argon2Pool` keep it in a locked buffer
  and fail if the lock budget is too small. The `Context` forms stop waiting when
  the context ends, and abandon a running derivation at the next of its four
  slices per pass.

### Key files it reads

The file is decoded into a locked buffer and read in place, so the key is copied
once, into the buffer the key type keeps. The file's public key is checked against
the derived one.

| Format | Keys | Encryption it opens |
|---|---|---|
| OpenSSH | Ed25519, ECDSA, RSA | bcrypt_pbkdf with aes128, aes192 or aes256 in CTR or CBC mode, or `chacha20-poly1305@openssh.com` |
| PKCS#8 | Ed25519, ECDSA, RSA, ML-DSA (Go 1.27+), ML-KEM, X25519 | PBES2 with PBKDF2 (HMAC-SHA1 through SHA-512/256) or scrypt, and aes-128, -192 or -256-cbc |
| SEC 1 | ECDSA | none |
| PKCS#1 | RSA | none |

- **Cost limits.** The file names the cost of its own key derivation, so there
  are caps: `MaxOpenSSHKDFRounds`, `MaxPBKDF2Iterations`, `MaxScryptMemory` (64
  MiB) and `MaxScryptWork`. A file over one is refused before any derivation. A
  file at the cap takes about one to five seconds with PBKDF2, depending on the
  hash, and about ten seconds with bcrypt_pbkdf, on a 2025 desktop. The limits may change in a minor release: use the constants, not their values.
- **scrypt files lock memory**: the whole working set, 16 MiB at openssl's
  defaults, for the length of the call.
- **Refused as unsupported**: the AES-GCM ciphers in both formats, and OpenSSH's
  3des-cbc. **Refused for good**: legacy PEM encryption, PBES1, the PKCS#12
  schemes, and PBES2 over DES, 3DES or RC2. See [What this will not
  support](#what-this-will-not-support).
- During a passphrase parse the AES key schedule is on the heap, because
  `crypto/aes` allocates it. It is found by reflection and wiped; if it cannot be
  found the call fails.
- An RSA or EC file is refused on a legacy build without `AllowHeapTransients()`.

### Key files it writes

- **PKCS#8, unencrypted**: byte for byte what `crypto/x509` writes for Ed25519,
  X25519 and ML-DSA, and openssl's seed-only form for ML-DSA and ML-KEM.
- **PKCS#8, with a passphrase**: PBES2 with PBKDF2-HMAC-SHA-256 at
  `PKCS8KDFIterations` (600 000), a fresh salt, and AES-256-CBC. The `Params` form
  can use PBKDF2-HMAC-SHA-512 at 220 000 iterations instead (`PKCS8PBKDF2SHA512`,
  from v0.14.0 on), or scrypt (`PKCS8Scrypt`: N=16384, r=8, p=5), so that each guess
  at the passphrase costs 16 MiB. The scrypt call locks a little over 16 MiB, and
  fails if it cannot. The format does not authenticate the file: a change to it is not always
  noticed.
- **OpenSSH**: Ed25519 only, unencrypted or under bcrypt_pbkdf. The `Params` form
  takes the cost (ssh-keygen's `-a`), capped where the readers cap it.
- `PKCS8KDFIterations` and `OpenSSHKDFRounds` may be raised in a minor release. The
  file names its own cost, so every version reads the others' files, up to the
  limits above.

The file is assembled and encrypted in locked memory and returned in a buffer.
The AES key schedule is wiped as above.

## What each signer actually buys you

This table says what the class is worth, per type, on the two kinds of build.
"Legacy" is any build without `runtime/secret` — Windows, macOS, and Linux
without `GOEXPERIMENT=runtimesecret` — where the core's `Scrub` wipes a 32 KiB
stack band and the registers, and nothing erases heap objects. (That is on amd64
and arm64, and on 386 with core v1.0.0-rc.7 or later, not with v0.8. On other
architectures `Scrub` erases nothing.) "runtimesecret" is linux/amd64 or linux/arm64 with the experiment,
where the runtime also erases every heap object allocated inside the window at
the first collection after it becomes unreachable. All counts are for go1.26;
the residue scan that proves each row's class runs in CI on go1.26 and go1.27.

On a legacy build, a garbage collection during an operation can move the
goroutine's stack and leave what was on the old one unwiped. The ML-KEM and
ML-DSA types and `Encapsulate768` prevent it; the others rely on core 0.8.3
or later, or 1.0.0-rc.5 or later. This module requires 0.8.4. See
[docs/protection.md](https://github.com/deadpoets/secmem/blob/main/docs/protection.md#a-collection-during-an-operation).

| Type / function | Protected at rest | Per-operation copies, legacy build | Per-operation copies, runtimesecret build | Verdict, legacy | Verdict, runtimesecret |
|---|---|---|---|---|---|
| `Ed25519Signer` | 32-byte seed | none on the heap. Two stack copies of the seed inside `sha512.Sum512` and the scalars, points and nonce pre-image (≤ 4 KiB message) on the stack, all in the Scrub band; the pre-image of a longer message on the heap, wiped | same | The seed is protected for its whole life | same |
| `ECDSASigner` | the scalar (28–66 bytes) | **wiped:** the `big.Int` D limbs. **not wiped:** the scalar's bytes in a fresh `[]byte`, in two `bigmod.Nat`s (one from the parse, one in the signature arithmetic), and in two FIPS-form keys — one dropped after the parse, one kept in `crypto/ecdsa`'s package-level cache until the collector evicts it, one to two GC cycles after `Sign` | the same objects, erased by the runtime at the first collection after they become unreachable; the cached one a collection after its eviction | The at-rest custody is real (the durable copy is locked, guard-paged, wiped on `Destroy`, and covered by `WipeAllSecrets`), but every signature leaves several unwiped copies of the scalar on the heap, one of them for a GC cycle or more. On a legacy build the buffer changes *where* the scalar is at rest, not whether it is in the heap dump of a process that signs | At rest; the copies of the last signatures are on the heap until the next collection, which for a key that signs often means almost always |
| `RSASigner` | the whole DER (1–2 KB) | **wiped:** all the `big.Int` limbs and the FIPS-form key (d, p, q with their Montgomery constants, dP, dQ, qInv). **not wiped:** the parse's `big.Int.Bytes()` copies of D, P, Q and Qinv, `Validate`'s comparison copies, and the signature's modular-arithmetic scratch (Montgomery tables built from p and q). `math/big`'s pooled scratch is not used for two-prime keys | the same, erased at the first collection after they become unreachable | As ECDSA, at a larger scale: the whole private key is rebuilt on the heap per signature and the copies nothing wipes are the size of the key. Same verdict — real at rest, not during use | same as ECDSA |
| `X25519Key` | 32-byte scalar | none on the heap: the clamped scalar and the ladder's field elements on the stack, in the Scrub band; the shared secret written into its buffer | same | contained | contained |
| `MLKEM768Key`, `MLKEM1024Key` | 64-byte seed | none on the heap; the expanded key, the recovered message, the hash states and the polynomials stay on the stack, which is wiped | same | contained | contained |
| `Encapsulate768`, `Encapsulate1024` | the shared key it returns | none on the heap: the slice holding the shared key and the encryption randomness is wiped whole; the message and the digest that absorbs it are on the stack, which is wiped | same | contained | contained |
| `MLDSASigner` | 32-byte seed, and the expanded key (~88 KiB) in a second buffer | none on the heap; the per-signature secrets stay on the stack, inside the 96 KiB band `Sign` wipes | same | contained | contained |
| `HKDFInto`, `HMACInto` | the output (the secret is the caller's to hold in a buffer) | SHA-2 / SHA-3: none on the heap — the padded key, the pseudorandom key and the digest states are on the stack in the Scrub band or in a locked buffer. Other hashes: refused unless opted in; then the key XORed into both pads and both digest states, in heap objects | SHA-2 / SHA-3: same. Other hashes: erased once unreachable | contained over SHA-2 and SHA-3 | contained over SHA-2 and SHA-3 |
| `Argon2Into` | output only | a heap workspace holding everything, wiped by the fork before return; dumpable and pageable during the call | same | contained, with a window during the call; use `Argon2Workspace` to close it | same |
| `Argon2Workspace`, `BcryptPBKDFInto`, `OpenInto`, `SealFrom`, the parsers | output / working set in locked memory | none unwiped on the heap (the passphrase parser's AES key schedule is wiped by reflection before return; a `BcryptPBKDFInto` salt over 60 bytes spills to a heap buffer that is wiped) | none | contained | contained |
| `WithAESGCM` | the AES key | during the callback, the round keys in the `aes.Block` and the GCM object on the heap; after it, none — all wiped before return | same | contained between uses; the schedule is on the heap only while the callback runs | same |

### RSASigner and ECDSASigner on a legacy build

On Windows, macOS or plain Linux, does keeping the durable key in a
`SecureBuffer` buy anything measurable, given the per-operation copies? The
two types share the answer: each rebuilds the private key through the
standard library on every signature.

- **What it buys:** the key at rest is in locked, guard-paged, dump-excluded
  memory; `Destroy` and `WipeAllSecrets` reach it; nothing reaches it by
  accident through a stray reference. A process that loads a key and signs
  rarely — a CA, a release-signing service — spends most of its life in that
  state.
- **What it does not buy:** any process that signs continuously has, at any
  moment, an unwiped copy of the key on the heap from the last
  operation, and for ECDSA a cached copy that lives until the collector runs
  its cleanup. A heap dump taken during or shortly after a signature has the
  key in it, buffer or no buffer.

So on a legacy build both types refuse by default. `NewRSASigner`,
`GenerateRSASigner`, `NewECDSASigner` and `GenerateECDSASigner` return an
error wrapping `ErrHeapTransients`, and so do `ParsePrivateKey` and
`ParsePrivateKeyWithPassphrase` for an RSA or EC key file. A caller who
accepts the residual says so where the key is built:

```go
signer, err := secmemcrypto.ParsePrivateKey(file, secmemcrypto.AllowHeapTransients())
```

The refusal is checked before the key is handed to the standard library, so a
refused call makes none of the copies it exists to prevent, and a buffer passed
to a refused constructor stays the caller's. On a `GOEXPERIMENT=runtimesecret`
build nothing is refused and the option has no effect. Ed25519 and X25519 keys
are never refused on any build, because this module operates on both in place.

When to opt in:

- **Reasonable:** load a key, use it rarely — a signing key for releases.
  The key spends almost all of its life with the locked copy as the only
  copy.
- **Not reasonable:** use it continuously — a TLS listener, a busy SSH agent,
  a token-issuing service. That process has the key on the heap at almost
  every moment, and the option only hides that. Build with the experiment,
  move the key to Ed25519 (for CNSA 2.0, to ML-DSA-87), or keep it in an HSM or KMS.

This gate is permanent. Fixing RSA and ECDSA properly would mean forking the
standard library's `crypto/internal/fips140` signing paths and the `bigmod`
arithmetic under them into this module.
[docs/protection.md](https://github.com/deadpoets/secmem/blob/main/docs/protection.md#rsa-and-ecdsa-stay-gated) says why that is not
done and what to do instead.

The post-quantum types, `MLKEM768Key`, `MLKEM1024Key` and `MLDSASigner`, leave
no such copy and are never refused.
`HKDFInto` and `HMACInto` are gated per call rather
than per type: over SHA-2 and SHA-3 they run in place and are never refused,
and over any other hash they refuse on a legacy build unless given
`AllowHeapTransients()`.

## FIPS 140-3 mode

This module is not validated, and much of it is its own code rather than the
standard library's. When Go's FIPS 140-3 mode is on (`GODEBUG=fips140=on` or
`only`, or a `GOFIPS140` build), every entry point that would do cryptography
outside Go's module returns `ErrFIPSMode`. Go cannot report this itself:
`fips140=only` sees only what goes through the standard library.

| Refused | Not refused: the standard library does the cryptography |
|---|---|
| `Ed25519Signer`, `X25519Key`, `MLKEM768Key`, `MLKEM1024Key`, `MLDSASigner`: every constructor and generator | `RSASigner`, `ECDSASigner` |
| `ParsePrivateKey` for an Ed25519 or ML-DSA file; `ParsePrivateKeyWithPassphrase`, `ParseDecapsulationKey`, `ParseX25519Key` and the passphrase forms of the last two for any file | `ParsePrivateKey` for an RSA or ECDSA file |
| `HMACInto`, `HKDFInto` and their forms named after a hash | `Encapsulate768`, `Encapsulate1024` |
| Argon2 and `BcryptPBKDFInto` | `WithAESGCM`, except under `fips140=only`, where Go refuses a caller-chosen nonce |

`AllowOutsideFIPSModule()` lifts the refusal for one call, for a use that does
not have to be validated. With FIPS mode off nothing changes. A call that is
not refused is not thereby compliant; that depends on the module version, the
platform and the rest of the program.

## Options, and platforms without lockable memory

Every function in this module that allocates a `SecureBuffer` — the
constructors, generators and parsers, `Encapsulate768`, `Encapsulate1024`,
`GenerateDicewarePassphrase`, the Argon2 workspace and pool, and the
derivations that take a locked scratch buffer (`BcryptPBKDFInto`, and
`HMACInto` / `HKDFInto` and their forms named after a hash, for inputs too long for the
stack) — takes `...Option`. There are three:

- `AllowHeapTransients()`, [above](#rsasigner-and-ecdsasigner-on-a-legacy-build).
- `AllowOutsideFIPSModule()`, under
  [FIPS 140-3 mode](#fips-140-3-mode). The `Argon2…Into` functions take options
  for this one only.
- `BufferOptions(opts ...secmem.Option)` passes core options to every buffer
  the call allocates. A key remembers the ones it was built with, so the
  buffers its methods return later — `X25519Key.SharedSecret`,
  `MLKEM768Key.Decapsulate`, `MLKEM1024Key.Decapsulate`, the `Marshal…PrivateKey`
  forms — are allocated the same way, with no option at that call.

Any core option passes through — for example `secmem.WithInsecureFallback()`
or `secmem.WithUnauthenticatedSeal()`. `WithInsecureFallback` is the one that
changes where this module works, and it matters on exactly the platforms the
core describes: those with no lockable off-heap
memory (anything but Linux, macOS and Windows). **Without it this module is
secure-memory-only there**: every allocating call fails with an error
wrapping `secmem.ErrNoSecureMemory`, which is the core's default and the
right one. With it,

```go
key, err := secmemcrypto.GenerateEd25519Signer(
	secmemcrypto.BufferOptions(secmem.WithInsecureFallback()))
```

the same calls succeed on plain heap memory, and nothing in the class column
above holds: those buffers report `Capabilities().Insecure`. On Linux, macOS
and Windows the option changes nothing. A buffer you allocate yourself and
hand in — a seed, an output — is governed by the options you gave the core
for it.

## The parts that should make you look twice

Seven pieces of this module do what a security reviewer is right to be
suspicious of. One implements a signature scheme. Three are modified copies of
`golang.org/x/crypto` code: Argon2, bcrypt_pbkdf and scrypt. Three are copied from
the standard library: ML-KEM key expansion and decapsulation, ML-DSA key
expansion, and the X25519 ladder. The ladder is verbatim apart from its
field-package import; the others have a section each below. `NOTICE` has the
provenance of all of them.

### An in-place Ed25519 signer

`ed25519direct.go` implements RFC 8032 signing **in place** rather than calling
`crypto/ed25519.Sign`. Writing your own Ed25519 is normally the wrong answer.
The reason here:

`crypto/ed25519`'s FIPS-140 code path caches a private key in a package-level
structure keyed by a `weak.Pointer`. That cache is not reachable by any wipe
this library can perform. On memory outside the Go heap it does not work at all:
`ed25519.Sign` with a key that lives in a `SecureBuffer` ends the process with a
fatal runtime error, which `recover` cannot catch.

The implementation follows RFC 8032 §5.1.6 and is verified against the RFC's own
test vectors, cross-checked signature-for-signature against `crypto/ed25519`
output for identical inputs, and fuzzed through a state-machine lifecycle
harness. It uses `filippo.io/edwards25519` for the group arithmetic — the same
primitive the standard library uses — so what is reimplemented here is the
message-assembly and scalar-handling around it, not the curve maths.

If you do not want to make that trade, use `crypto/ed25519` with an ordinary key
and accept the heap copy.

### A copy of the standard library's ML-KEM decapsulation

`internal/mlkem/` is a modified copy of the key expansion and decapsulation in
Go's `crypto/internal/fips140/mlkem` (BSD-3-Clause; licence and patent grant
alongside it, provenance in `NOTICE`, every change listed in the package doc).
The standard library returns the message it recovers in a heap slice nothing
outside it can wipe, and with the public key that message gives the shared
key. The copy keeps it on the stack; the arithmetic is unchanged.

It is held to the original: the functions copied verbatim are pinned
text-identical to the toolchain's, and keys, shared keys and implicit-rejection
keys are compared with `crypto/mlkem`'s over 100 seeds per parameter set. The
modified functions may differ from the toolchain's only by the listed
substitutions, and a change to them upstream fails the tests. What the copy
gives up is Go's FIPS 140-3 validation, which covers the frozen module versions
a program selects with `GOFIPS140`, not a copy. In FIPS mode the constructors
therefore refuse (see [FIPS 140-3 mode](#fips-140-3-mode)). If you need a
validated module to perform the decapsulation, use `crypto/mlkem` in a program
built with `GOFIPS140=certified` (which has ML-KEM but, with Go 1.27, no ML-DSA:
that needs `GOFIPS140=v1.26.0`) and accept the heap copy, or add
`GOEXPERIMENT=runtimesecret`, which erases it. Encapsulation is not copied;
`Encapsulate768` and `Encapsulate1024` run the standard library's.

### A fork of `golang.org/x/crypto/argon2`

`internal/argon2/` is a modified copy of x/crypto v0.56.0's Argon2
(BSD-3-Clause; licence and patent grant alongside it, provenance in `NOTICE`,
every change listed in the package doc). Upstream leaves its whole working state
behind — the 64 MiB matrix, the pre-hash H0, a scratch block on each worker
goroutine's stack, and a BLAKE2b digest holding the raw password — and no
wrapper can reach it: a `Scrub` window does not cover the worker goroutines
Argon2 starts (before Go 1.27, neither does `runtime/secret`). The fork keeps
every piece of that state in one workspace, wipes it before returning, hashes
the password in through that workspace a block at a time (so no input is too
long for it), computes the remaining BLAKE2b steps on the stack, and runs each
worker inside its own `Scrub` window.

The output is byte-identical to upstream. That is pinned by the RFC 9106 §5
vectors for all three variants, a differential table and fuzz target against
x/crypto, and an identity test that compares the forked assembly and the
verbatim-copied functions against the resolved x/crypto module, so a
dependency bump that changes them fails CI. The changes were not proposed
upstream: they depend on secmem's wipe and scrub windows, and the upstream
issues asking for K/X and a caller-supplied buffer are closed or on hold.

If you would rather not depend on a fork, `golang.org/x/crypto/argon2` still
works with a `SecureBuffer` output via a copy; what you give up is the wipe
of the working state, which is what the fork exists for.

### A fork of `golang.org/x/crypto/ssh/internal/bcrypt_pbkdf` (and `blowfish`)

`internal/bcryptpbkdf/` is a modified copy of x/crypto v0.56.0's bcrypt_pbkdf —
the KDF that protects OpenSSH private-key files — together with the Blowfish it
is built on (same licence, provenance and change list as above). Upstream is an
internal package nothing can reach, and it leaves the passphrase in a heap
SHA-512 digest, a 4 KiB Blowfish key schedule derived from it on the heap for
every bcrypt step, and the derived key and IV in a slice the caller cannot wipe.
The fork keeps all of that in one caller-owned workspace — a `SecureBuffer` in
this module — re-keys the schedule in place, hashes with one-shots, and writes
into the caller's slice. Because the fork exists anyway, the algorithm is
exposed as `BcryptPBKDFInto` for callers who need bcrypt_pbkdf itself and would
otherwise have to vendor x/crypto's internal package. Argon2 is the better
choice where the format does not dictate this one. It is about 550 lines; the
Feistel round, key schedule and constant tables are verbatim and identity-tested
against the resolved x/crypto, and the output is pinned by OpenBSD's reference
vectors, a differential test against `x/crypto/blowfish`, and interop both ways
with ssh-keygen and x/crypto/ssh. What the fork cannot fix is the AES key
schedule, which `crypto/aes` allocates itself; that is wiped by reflection
through the type's unexported fields, with a tripwire test and a call that fails
closed when the layout it expects is not there.

### A copy of the standard library's ML-DSA key expansion

`crypto/mldsa.NewPrivateKey` builds the expanded key in a heap object it then
copies and drops, seed and secret vectors included, and nothing outside the
standard library can reach it. `internal/mldsa` is that expansion (go1.27),
changed to write into the caller's buffer. Signing is not copied. The first
key a process builds is preceded by a check that both expansions of a fixed
public seed agree byte for byte, and construction fails if they do not. The
expansion runs outside the Go Cryptographic Module, so under FIPS 140-3 a key
built here counts as imported into it, and in FIPS mode the constructors refuse.

### A fork of `golang.org/x/crypto/scrypt`

`internal/scrypt/` is a modified copy of the memory-hard step of x/crypto
v0.57.0's scrypt — the Salsa20/8 core, BlockMix and ROMix (same licence,
provenance and change list as above). It is what opens a PKCS#8 file written
by `openssl pkcs8 -scrypt`. Upstream's `Key` allocates the array scrypt
exists to fill — 128·r·N bytes, 16 MiB at openssl's defaults, every block of
it derived from the passphrase — and its two working blocks on the heap,
runs both PBKDF2 calls through heap HMAC states, and clears none of it. The
fork lays that array, the working blocks and Salsa20/8's chaining block over
a region the caller owns — a `SecureBuffer` in this module, locked for the
derivation and wiped before the parse returns — and leaves the two PBKDF2
calls to this module's in-place PBKDF2, in the same region. It is about 230
lines, most of them verbatim and identity-tested against the resolved
x/crypto; the output is pinned by RFC 7914's vectors for each piece and for
the whole, a differential test against `x/crypto/scrypt`, and files a real
openssl wrote. It is not exported as a KDF: for a password KDF chosen fresh,
use Argon2.

## Pure Ed25519 only

Ed25519ph and Ed25519ctx requests are **refused**, not silently signed as pure
Ed25519. A signature over the wrong scheme is worse than no signature.

## ML-DSA: pure and hedged only

`MLDSASigner` signs pure ML-DSA, with an optional context string
(`*mldsa.Options`) or an externally computed μ (`crypto.MLDSAMu`), exactly as
`crypto/mldsa` does. HashML-DSA is refused because the standard library does
not implement it. Signing is always hedged: deterministic ML-DSA is not
offered, because a fault induced during a deterministic signature can give the
key away. NIST approves all three parameter sets; CNSA 2.0 names only
ML-DSA-87. [docs/cnsa.md](https://github.com/deadpoets/secmem/blob/main/docs/cnsa.md) says
which other algorithms here are on that list.

`ParsePrivateKey` and `ParsePrivateKeyWithPassphrase` open ML-DSA keys from
PKCS#8 files (RFC 9881) that hold the 32-byte seed: alone, as Go writes them,
or with the expanded key, as `openssl genpkey` does by default. The two are
compared in locked memory, and a file whose halves are different keys is
refused; `crypto/x509` refuses the second form altogether. A file with the
expanded key alone is refused, because the seed cannot be recovered from it.
`ParseDecapsulationKey` and `ParseDecapsulationKeyWithPassphrase` do the same
for ML-KEM-768 and ML-KEM-1024 (RFC 9935), which `crypto/x509` does not read at
all. They are separate functions because an ML-KEM key does not sign, and so are
`ParseX25519Key` and `ParseX25519KeyWithPassphrase`.

`MarshalPKCS8PrivateKey` writes an ML-DSA or ML-KEM key back as its seed alone.
OpenSSL 3.5 and later reads that. A program that can only read the expanded form
cannot, and there is no option to write it.

## What this will not support

Some refusals here are gaps, and some are decisions. They look the same to a
caller unless the library says which is which. A refusal that will never become
support wraps `ErrRetiredAlgorithm`, and one that is merely unimplemented does
not. Test for it when you need to tell "convert the file" from "wait for a
release".

**Legacy PEM encryption** — the `Proc-Type: 4,ENCRYPTED` / `DEK-Info:` headers
openssl wrote before PKCS#8, and ssh-keygen before the OpenSSH format — is
refused permanently, whatever cipher the `DEK-Info` line names. The key comes
from a single pass of MD5 over the passphrase and an 8-byte salt
(`EVP_BytesToKey`): there is no cost parameter, so an offline guess costs one
MD5, and the ciphertext is unauthenticated CBC, so it is malleable and offers a
padding oracle to anything that reports a decryption failure. `ssh-keygen -p -f
key` and `openssl pkey -in key -out key` both rewrite one into a format this
package reads, and the error says so.

The AES containers this package does open — `aes128`, `aes192` and `aes256` in
CTR or CBC mode under `bcrypt_pbkdf` — carry no authenticator either. Two things
make them acceptable where the legacy form is not. The KDF is slow by design:
bcrypt with a cost the file names and `ssh-keygen -a` raises, so an offline
guess costs what the owner chose rather than one MD5. And the parser gives the
malleability nothing to work with. Everything it can decide without the
passphrase — the container's structure, the KDF parameters, and from the
cleartext public-key block the key type and whether this build may hold it — it
decides before the derivation runs, so a refused file costs nothing and none of
it is decrypted. After decryption the outcome is one bit: whether the block
failed at the check integers, a length, the padding, the public half against the
private, or the standard library's consistency checks on an RSA key,
`ParsePrivateKeyWithPassphrase` returns the same error, wrapping
`x509.IncorrectPasswordError` and reading the same for a wrong passphrase as for
a corrupt file. Someone who can hand the holder a modified file and read the
error learns that it did not open, and nothing about where in the block their
change landed. The residual is success: a change confined to the comment, which
no reader validates, still yields the key — here exactly as in OpenSSH. The one
authenticated OpenSSH cipher this package opens,
`chacha20-poly1305@openssh.com`, has none of this to answer for: a wrong
passphrase and a modified file both fail at the tag before anything is
decrypted, and that failure is reported as the same error, so the answer reads
the same whichever cipher the file names.

Two other refusals are decisions of the same kind but do not carry the
marker, because there is no file to convert and nothing to wait for: `AsSSH`
never offers SHA-1 `ssh-rsa`, and `Sign` returns a plain error for Ed25519ph
and Ed25519ctx (above). `ErrRetiredAlgorithm` is for input this package
refuses to read; those two are things it refuses to produce.

**RSA under 2048 bits and ECDSA on P-224 are refused.** Generating, wrapping
and parsing one all fail, with no option to allow it: 1024-bit RSA has been
below NIST's floor for signatures since 2014, and P-224 sits exactly on that
floor with no margin. The errors from the RSA constructors
and the parsers wrap `ErrRetiredAlgorithm`; `ErrUnsupportedCurve` is what the
ECDSA constructors return. RSA from 2048 bits and ECDSA on P-256 and up stay,
but not indefinitely: a large quantum computer would break them, and Ed25519 and
X25519 too. NIST IR 8547 plans to stop allowing RSA, ECDSA and EdDSA signatures, and
RSA and elliptic-curve key exchange, after 2035 at every size. (It does not name
X25519.) NIST said in December 2026 that it will soon release an earlier timeline.

**There is no export for ECDSA and RSA keys**, and none will be added: this module
refuses to operate on those types by default. Every other key type has one.

**A non-standard AES block makes the passphrase paths refuse.** The round-key
wipe resolves the unexported schedule inside `crypto/aes`'s concrete block
type. Where that type is something else — a BoringCrypto build, or s390x's
unexpanded block — the wipe cannot locate the schedule, and the affected paths
return an error instead of continuing. That is deliberate and will stay:
the alternative is proceeding with a key schedule on the heap that this module
cannot wipe, which is the exact thing these paths exist to prevent. A build
that needs those paths needs the standard library's AES.

## Versioning

This module stays at `0.x`, also after the core reaches `v1`: a new minor version can
break its API, and the changelog says so. The core's README says [what version 1
promises](https://github.com/deadpoets/secmem/blob/main/README.md#what-version-1-promises).

This module is versioned and tagged independently of the core, as
`secmem-crypto/vX.Y.Z`. Its exported API hands back `*secmem.SecureBuffer`
values, so raising its `secmem` floor raises the minimum for every consumer —
which is why a dependency-only change here is a minor bump rather than a patch.

`secmem-crypto/v0.3.0` is **retracted**: it was tagged from a commit predating
its own `go.mod` floor raise and still requires `secmem` v0.2.0. Use v0.3.1 or
later. See [CHANGELOG.md](CHANGELOG.md).

## Dependencies

`filippo.io/edwards25519`, `golang.org/x/crypto` and `golang.org/x/sys` (the
CPU-feature check for the Argon2 fork's SSE path), plus the core module. Pure
Go, `CGO_ENABLED=0`. Third-party material embedded under other licences (the
EFF wordlist, the Argon2, bcrypt_pbkdf and scrypt forks, the X25519 ladder
copied from `crypto/ecdh`, the ML-DSA key expansion copied from
`crypto/internal/fips140/mldsa`, and the ML-KEM decapsulation copied from
`crypto/internal/fips140/mlkem`) is itemised in `NOTICE`.
