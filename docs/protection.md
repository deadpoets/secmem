# What is protected, per key type and per attack

This is the summary: which secmem entry point protects which key, how far,
and which attacks remain open when you use it. The per-platform mechanics are
in the [README's platform matrix](../README.md#the-platform-guarantee-matrix),
the non-goals in [threat-model.md](threat-model.md), and the evidence behind
each row in [testing.md](testing.md).

## The three levels

Every level is a claim about one thing: where the key, and every value derived
from it that would recover it, can be found in the memory of a running process.
[How the levels are measured](#how-the-levels-are-measured) describes the test.

**Protected.** Outside an operation, the key exists only in memory secmem
locks: nothing outside it after construction, between operations, after garbage
collection, or after `Destroy`, on both kinds of build. During an operation the
key is in the stack and registers of the goroutine running it (for `WithAESGCM`,
also in two heap objects for the length of the callback), and those are wiped
when the operation returns. Whether that also holds when a garbage collection
lands *during* an operation depends on the core release in use: see
[A collection during an operation](#a-collection-during-an-operation).

**Protected at rest only.** The durable copy is protected as above, but every
operation leaves copies of the key outside locked memory that secmem cannot
reach to wipe. What happens to them depends on the build:

- *Legacy build* — Windows, macOS, or Linux without
  `GOEXPERIMENT=runtimesecret`: nothing erases them. They stay until the memory
  is reused, and the residue test finds them after several collections and after
  `Destroy`.
- *runtime/secret build* — linux/amd64 or linux/arm64 with the experiment: the
  runtime erases them, but only at the first garbage collection after they
  become unreachable, not when the operation returns. In a process that
  allocates little, that can be up to two minutes (the runtime forces a
  collection when none has run for that long). A key used even once a second
  therefore has a copy outside locked memory almost all the time.

The constructors for these types refuse on a legacy build with
`ErrHeapTransients` unless the caller passes `AllowHeapTransients()`.

**Not protected.** The key is on the ordinary Go heap for as long as the object
holding it is alive, and afterwards until the memory is reused.

## By key type and algorithm

"Left outside locked memory after use" is what the residue test finds with the
victim frozen between operations; the scenario named is the one that measures
it.

| Entry point | Level | Left outside locked memory after use | Residue scenario |
|---|---|---|---|
| `Ed25519Signer` (sign, generate, `NewEd25519Signer`) | **Protected** | nothing: not the seed, the expanded secret, the private or nonce scalar, or the nonce digest | `Ed25519Signer`, `Ed25519Signer/sealed-between-uses` |
| `ParsePrivateKey`, `ParsePrivateKeyWithPassphrase` for an Ed25519 file | **Protected** | nothing: not the seed, the passphrase, the bcrypt output (key and IV: 48 bytes for the aes256-ctr file the AES scenario uses, 64 for chacha20-poly1305) or the PBKDF2 output (32 bytes for the aes-256-cbc PKCS#8 file), scrypt's intermediates for the `openssl pkcs8 -scrypt` file (the first PBKDF2's output, which is also the first block of scrypt's memory array; the same blocks after mixing; the derived key), either AES schedule, or the Poly1305 key and its clamped half | `ParsePrivateKey/Ed25519-PKCS8`, `ParsePrivateKeyWithPassphrase/Ed25519-OpenSSH`, `ParsePrivateKeyWithPassphrase/Ed25519-OpenSSH-chacha`, `ParsePrivateKeyWithPassphrase/Ed25519-PKCS8-PBES2`, `ParsePrivateKeyWithPassphrase/Ed25519-PKCS8-scrypt` |
| `ParsePrivateKey`, `ParsePrivateKeyWithPassphrase` for an ML-DSA file (Go 1.27+) | **Protected** | nothing: neither the seed nor any secret part of the expanded key, as the signer holds it or as the file has it. The scan opens an unencrypted file in OpenSSL's default form; an encrypted one goes through the decryption the row above measures | `ParsePrivateKey/ML-DSA-65-PKCS8` |
| `ParseDecapsulationKey`, `ParseDecapsulationKeyWithPassphrase` | **Protected** | nothing: none of what the `MLKEM768Key` row lists, nor the secret polynomials as the file has them. The scan opens an unencrypted file in OpenSSL's default form; an encrypted one goes through the decryption measured above | `ParseDecapsulationKey/ML-KEM-768-PKCS8` |
| `ParseX25519Key`, `ParseX25519KeyWithPassphrase`; the `Marshal` methods with `PKCS8Scrypt` | **Protected** | nothing: not the scalar, clamped or not, the passphrase, the decrypted structure, scrypt's intermediates, its output or the AES schedule. The scan writes an X25519 key under scrypt (at N=1024, to run often enough) and opens the file again | `X25519Key.MarshalPKCS8PrivateKeyWithPassphraseParams+ParseX25519KeyWithPassphrase` |
| `MarshalPKCS8PrivateKey`, `MarshalPKCS8PrivateKeyWithPassphrase`; the `Params` form with `PKCS8PBKDF2SHA512` | **Protected** | nothing: not the seed, its base64 form, the passphrase, the PBKDF2 output or the AES schedule. The code is the same for every key type; the scan exports an ML-KEM-768 key | `MLKEM768Key.MarshalPKCS8PrivateKey`, `MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase`, `MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphraseParams/SHA-512` |
| `MarshalOpenSSHPrivateKey…` | **Protected** | nothing: not the seed or the passphrase (the salt is random, so the derived key is not searched) | `MarshalOpenSSHPrivateKeyWithPassphrase/Ed25519` |
| `X25519Key` | **Protected** | nothing: not the scalar, the clamped scalar, or the shared secret | `X25519Key`, `X25519Key/sealed-between-uses` |
| `HKDFInto`, `HMACInto` over SHA-2 or SHA-3 (and `HKDFSHA256Into`, `HMACSHA256Into` and their SHA-384 and SHA-512 forms) | **Protected** | nothing: not the secret, the key XORed into either pad, the pseudorandom key, either digest state, or the output | `HKDFSHA256Into`, `HMACSHA256Into`, `HKDFSHA384Into`, `HKDFSHA512Into`, `HMACSHA384Into`, `HMACSHA512Into`, `HKDFInto/SHA-512-long-secret`, `HMACInto/SHA3-256-long-info` |
| `HKDFInto`, `HMACInto` over any other hash | **Protected at rest only** (refused on a legacy build without the opt-in) | the key's pads and digest states in `crypto/hmac`'s heap objects | not scanned: it is the `crypto/hmac` path, which left exactly these behind when the SHA-256 scenarios ran on it before `HMACInto` moved in place |
| `WithAESGCM` | **Protected** between uses | nothing: not the key, either round-key schedule, or the GHASH table | `WithAESGCM+SealFrom+OpenInto` |
| `OpenInto`, `SealFrom` | **Protected** for the plaintext | the plaintext: nothing. The AEAD key: wherever the `cipher.AEAD` passed in keeps it | `SealFrom+OpenInto/plaintext` |
| A `cipher.AEAD` or `cipher.Block` you build yourself | **Not protected** | the expanded key schedule and GHASH table, for the object's lifetime and after | not a secmem entry point; the `WithAESGCM` scenario with its wipes removed — the same objects, left alone — finds the key and both schedules hundreds of times |
| `Argon2Into`, `Argon2IDKeyInto`, `Argon2DeriveInto` | **Protected** after the call | nothing: not the password, H0, or the output. During the call the working set is a heap allocation, pageable and dumpable, wiped before return | `Argon2IDKeyInto` |
| `Argon2Workspace`, `Argon2Pool` | **Protected** | nothing; the working set is locked memory | `Argon2Workspace` |
| `BcryptPBKDFInto` | **Protected** | nothing: not the password or the output | `BcryptPBKDFInto` |
| `MLKEM768Key`, `MLKEM1024Key` — the decapsulation key and each shared key | **Protected** | nothing: not the seed halves, s, σ, the recovered message, the encryption randomness, the SHAKE state that absorbed z, or the shared key. The stack that held them reads back as zero (`TestMLKEM_LeavesNoStackResidue`), and the collector does not move it (`TestHeldStack_StaysPut`, `TestKeyResidue_UnderCollections`) | `MLKEM768Key`, `MLKEM1024Key`, `MLKEM768Key/sealed-between-uses` |
| `Encapsulate768`, `Encapsulate1024` | **Protected** | nothing: not the message, the shared key, or the encryption randomness returned beside it, which with the public ciphertext recovers the shared key; the collector does not move the stack they were on (`TestEncapsulate_StackStaysPut`, `TestKeyResidue_UnderCollections`) | `Encapsulate768/shared-key`, `Encapsulate1024/shared-key` |
| `MLDSASigner` (Go 1.27+) | **Protected** | nothing, from construction on: not the seed, ρ′, K, or any polynomial of s1, s2 or t0. The per-signature secrets (the masking vector y, c·s1, c·s2) cannot be searched for, being random; they stay on the stack inside the 96 KiB band `Sign` wipes, which `TestMLDSASign_LeavesNoStackResidue` reads back as zero, on a stack `TestHeldStack_StaysPut` shows the collector does not move | `MLDSASigner/ML-DSA-44`, `MLDSASigner/ML-DSA-65`, `MLDSASigner/ML-DSA-87`, `MLDSASigner/sealed-between-uses` |
| `ECDSASigner`, `GenerateECDSASigner`, EC key files | **Protected at rest only** (refused on a legacy build without the opt-in) | the private scalar, in several standard-library objects per signature | `ECDSASigner/P-256` |
| `RSASigner`, `GenerateRSASigner`, RSA key files | **Protected at rest only** (refused on a legacy build without the opt-in) | d, p, q, dP, dQ, qInv and the FIPS-form key's limbs, per signature | `RSASigner/2048` |
| `GenerateDicewarePassphrase` | **Protected** by construction | not scanned: the passphrase is random, so the parent cannot know what to search for. It is assembled in the buffer's own memory with no intermediate string, the random bytes that choose the words are read into that memory too (a test shows a draw allocates nothing), and word selection reads every entry of the list whatever index is drawn. **Up to v0.12.0 a legacy build leaves those random bytes on the heap**; fixed in v0.13.0 | — |
| `SecureBuffer`, `Secret`, `ArenaSlot` holding a key your code uses | **Protected** at rest; after use, as protected as your code | what your callback copied out. The borrow and copy paths clear the registers when they return, so a copy that stays inside locked memory leaves nothing; a preemption *during* a long callback is only prevented inside `Scrub` | `WithBytesErr/copy-then-preempted`, `control/preempted-copy-in-scrub` |
| `ExposeString`, `CopyOut` into a heap slice, `WriteTo` | **Not protected**, by design | the copy you asked for — these are the egress paths | — |

Where the secmem-crypto README's tables classify an entry point as
*contained*, this table says **Protected**; *runtimesecret-only* is
**Protected at rest only**.

## By attack

What each level leaves open. "During use" is the operation itself: the key in
the stack and registers of the goroutine running it, for as long as it runs.

| Attack | Protected | Protected at rest only | Not protected |
|---|---|---|---|
| **Swap or pagefile** | The durable copy is locked (`mlock`, `VirtualLock`). On Windows a sealed or closed page loses its lock: a sealed one can be paged out as ciphertext, a closed `WithClosedAtRest` one as plaintext. The stack during use can be paged | as Protected, and the per-use heap copies can be paged until erased | the key can be paged at any time |
| **Hibernation, or a virtual machine snapshot** | not protected: the image is a copy of RAM, locked pages included. Linux refuses to hibernate while `memfd_secret` memory exists; that does not apply to a snapshot | not protected | not protected |
| **A core dump or crash dump** | The durable copy is excluded where the platform allows it (Linux `MADV_DONTDUMP`, and `memfd_secret` pages cannot be read at all; Windows registers it for WER exclusion; macOS cannot) and `HardenProcess` disables dumps on Linux. A dump that includes a sealed buffer has ciphertext, but a full dump also has the prekey that opens it, except on Windows, where the last layer's key is the kernel's. A dump taken during use contains the key in the stack | as Protected, plus the per-use copies: in any dump on a legacy build; until the next collection on a runtime/secret build | in the dump |
| **Another process reading this one's memory** (`/proc/<pid>/mem`, `ptrace`, `process_vm_readv`, a debugger) | On linux/amd64 and arm64 with `memfd_secret` live, a read of the durable copy fails, even for root. One who may attach with `ptrace` can instead make the process run code that reads the key, which nothing here stops; `HardenProcess` keeps unprivileged processes from attaching. Elsewhere any reader allowed to trace the process can read it (`HardenProcess` stops unprivileged tracers on Linux); if it is sealed the reader gets ciphertext, and off Windows can open it by reading the prekey too. After use there is nothing else to find; during use the key is in the stack | as Protected, plus the per-use copies, readable as long as they last | readable by any permitted reader |
| **A memory-disclosure bug in the process** (an over-read through `unsafe` or cgo, a reused buffer) | The durable copy is in its own mapping, bracketed by guard pages that trap a linear overrun from adjacent memory; nothing else is left to disclose after use. Three further mechanisms narrow it: on Linux and Windows the destroy quarantine keeps a destroyed range no-access for a while (bounded by `SetQuarantineLimits`), so a slice retained past `Destroy` faults instead of reading the next allocation, and a sealed buffer, or an opt-in `WithClosedAtRest` one between uses, is no-access | as Protected, plus the per-use heap copies, which sit among ordinary heap objects | in reach of any heap over-read |
| **Code running inside the process** | not protected: such code can call the signer or `WithBytes` itself | not protected | not protected |
| **The kernel, a hypervisor, cold boot, DMA** | not protected: `memfd_secret` removes the pages from the kernel's direct map, which stops passive reads, not ring-0 code or physical capture | not protected | not protected |
| **An on-die accelerator on a unified-memory SoC** | not protected: locking constrains the CPU's view, not a GPU's or NPU's | not protected | not protected |
| **A bit flipped in dormant memory** (Rowhammer, a DRAM soft error) | detected while the buffer is sealed: `Unseal` refuses with `ErrIntegrity` and the altered key is never used, which matters because a signature under a key with one known bit changed leaks that bit. Not detected in the in-use window, or in a buffer that is never sealed. Not prevented; see threat-model.md | same: the durable copy is the same `SecureBuffer` | not protected |
| **Timing and cache side channels** | not addressed by secmem, and not measured: the arithmetic of the signing and key-agreement algorithms is the standard library's, or `filippo.io/edwards25519`'s, called or copied unchanged, and inherits their constant-time properties. secmem's own code over key bytes — the HMAC pad XOR, X25519 clamping, comparison through `crypto/subtle`, Diceware word selection (shown to read every entry) — is written not to branch or index on their values. Some algorithms index memory by secret data by design: Argon2d, Argon2id after its first half pass, scrypt, and the Blowfish S-boxes inside bcrypt_pbkdf. The PEM text of a key file is decoded with `encoding/base64`, which uses lookup tables | same | same |

## RSA and ECDSA stay gated

This is a decision, not a gap waiting to be filled. The copies that leak those
keys are made inside the standard library's own `crypto/internal/fips140`
code, which rebuilds the private key on the heap for every signature; nothing
exported can reach them. The only fix would be to fork that code — the ECDSA
and RSA signing paths and the `bigmod` arithmetic under them — into this
module: several thousand lines where a mistake can leak the key without failing
a test. That will not be done, so these types stay refused on a build that cannot
erase the copies.

What that means if you need RSA or ECDSA:

- **Preferred:** keep the key where it is never in this process's memory — a
  TPM, an HSM, a KMS, or a signing service. secmem's own guarantees stop at
  the process boundary; those move the key outside it.
- **Acceptable:** a short-lived process that loads the key, signs, and exits,
  so the copies die with it and the window is seconds rather than the life of
  a service.
- **A deliberate residual:** pass `AllowHeapTransients()` for a key that is
  loaded once and used rarely — a release-signing key, say. Write it down as a
  residual. The buffer still gives real at-rest custody: the durable copy is
  locked, guard-paged, wiped on `Destroy` and excluded from dumps. What it
  does not give is protection during and after each signature.
- **Not reasonable:** a service that signs continuously on a build without
  `GOEXPERIMENT=runtimesecret`. It has an unwiped copy of the key on the heap
  at almost every moment, and opting in only silences the error that says so.
  A runtime/secret build is better but not a fix: the copies are erased at the
  next garbage collection, and a busy signer makes new ones faster than that.

Ed25519 and X25519 have in-place implementations here and are never refused,
so where the protocol allows a choice, they are the choice that this library
can actually protect. (Neither is in CNSA 2.0; ML-DSA-87 and ML-KEM-1024 are, and
are protected too: see [cnsa.md](cnsa.md).)

## A collection during an operation

The garbage collector moves a goroutine that uses less than a quarter of its
stack to a smaller one, and frees the old stack without erasing it. If that
happens while an operation has key material on the stack, the wipe at the end
cleans the new stack and the old one keeps what it held until it is reused.

- **`runtime/secret` builds** are not affected: the runtime erases the old stack.
- **Legacy builds on amd64 and arm64** are not affected with core 0.8.3,
  1.0.0-rc.5 or later. (On 386 that needs core 1.0.0-rc.7 or later; no 0.8
  release has it. On other architectures `Scrub` erases nothing: see
  [threat-model.md](threat-model.md#what-remains-and-which-parts-are-constraints-rather-than-defects).)
  `secmem.Scrub`, which every operation here runs in, keeps more
  than a quarter of the stack in use while its window is open, so the collector leaves it alone. `MLKEM768Key`, `MLKEM1024Key`, `Encapsulate768`,
  `Encapsulate1024` and `MLDSASigner` need more stack than `Scrub` covers and do
  the same themselves, whatever the core release.
- **With an older core, the other types are affected on a legacy build**:
  Ed25519, X25519, HKDF, HMAC, Argon2, and parsing key files. With the collector
  running without pause and every operation on a new goroutine, the residue scan
  finds Ed25519 scalars and nonces, X25519 scalars, HMAC states and derived keys
  within a second. An ordinary program collects far less often, so the chance
  per operation is small, but a long-running signer performs many. Upgrade the
  core: `go get github.com/deadpoets/secmem@latest`.
- **Your own code** is covered inside `Scrub`, not outside it: a secret on the
  stack in a bare `WithBytes` callback can be left behind this way.

## Build the program with inlining on

The levels above hold for a normal build. With inlining turned off
(`-gcflags=-l`, and the `-gcflags='all=-N -l'` a debugger uses), objects the
compiler otherwise keeps on the stack move to the heap, among them the standard
library's hash states and Ed25519's scalars. They hold key material, and nothing
wipes them. This applies to every type here that works on the stack: Ed25519,
X25519, ML-KEM, ML-DSA, HKDF and HMAC. Do not run a debugger's build on real
keys. The allocation tests fail in such a build, which is how it was measured.

## How the levels are measured

`secmem-crypto`'s out-of-process residue test (`residue_test.go` and its
per-OS halves, with `residue_scenarios_test.go`) runs each entry point in a
victim process that received known key material straight into a
`SecureBuffer`, freezes it after construction, after use, after garbage
collection and after `Destroy`, and reads every readable page of it, counting
matches outside the memory the kernel reports as locked. On Linux it freezes
the victim with `SIGSTOP`, reads it through `/proc/<pid>/mem` and takes the
locked mappings from `smaps`; on Windows it suspends every thread of the
victim, reads it with `VirtualQueryEx` and `ReadProcessMemory`, and asks
`QueryWorkingSetEx` per page whether the kernel has that page locked in
physical memory — the kernel's answer in both cases, never the victim's. It searches for
every encoding it can derive that recovers the key: raw and little-endian
integers, the RSA FIPS-form limbs and Montgomery constants, the Ed25519 scalars
in `edwards25519`'s internal layout and the nonce digest, the HMAC pads and
chaining values, the ML-KEM secret polynomial and SHAKE state, the ML-DSA seed, ρ′, K and
polynomials of s1, s2 and t0, the AES round
keys and GHASH table, the Poly1305 key and its clamped half, Argon2's H0, and
each output. Every scan must also find a
heap canary the victim keeps alive, so a scan that sees nothing fails. Controls
show the scan finding a heap copy, a copy made outside `Scrub`, and a copy the
runtime saved when it preempted the goroutine, and on Windows a control that a
locked page is reported locked and a heap page is not — without which the scan
could call everything locked and find nothing anywhere. CI runs it on
linux/amd64 and linux/arm64 on both kinds of build, and on windows/amd64, with
no skip allowed.

Its limits, which are the limits of the levels above:

- **macOS is not measured.** It runs the same Go code as a Linux legacy build,
  so the legacy column is what to expect there, but the scan has not been run
  on it. Linux and Windows are measured.
- **Windows is measured, and differs in two ways.** Every entry point the table
  calls *Protected* leaves nothing there either, and the *Protected at rest
  only* rows leave the same copies as a Linux legacy build. But: locked pages
  are readable by any process with `PROCESS_VM_READ` (there is no `memfd_secret`
  equivalent), so the scan finds the buffers' own contents and counts them as
  locked hits — the row "another process reading this one's memory" is weaker
  there, as it says. And `Scrub` cannot block Go's asynchronous preemption on
  Windows, because there is no signal to block, so a preemption inside a window
  saves the register file where the window does not reach. The general-purpose
  registers go onto the goroutine's own stack, which the window does burn. The
  vector registers do not: `asyncPreempt` writes them to a per-P scratch buffer,
  and the runtime copies that into a block it allocates off-heap
  (`runtime/preempt_xreg.go`, go1.26 and go1.27). Neither is cleared once the
  state has been restored — the scratch lives in the P, which never dies, and
  the block is off-heap, so even a runtime/secret build does not erase it,
  because its erasure is of heap objects the collector finds unreachable. Only
  the next preemption on that P overwrites them. A control that deliberately
  spins inside a window with a secret in registers leaves about thirty such
  copies, and they survive collection and `Destroy`. It happens to real entry
  points: `X25519Key`'s `SharedSecret`, microseconds of work, was caught by it
  about once in a hundred runs of that scenario under load. Nothing in this
  module can prevent it, because the memory is the runtime's. If that matters
  for your process, run it with `GODEBUG=asyncpreemptoff=1`, which removes the
  mechanism altogether, and keep windows short. The scan's own Windows victims
  run that way for every scenario except the three that exist to observe a
  preemption, so that what it reports is this module rather than the platform,
  while the platform's cost stays measured by those three.
- **What it cannot search for.** ML-DSA's per-signature secrets (random,
  since signing is hedged), which an in-process test measures instead by
  reading the dead stack below `Sign` back as zero; the ECDSA nonce (random per signature), the
  RSA signature's intermediate Montgomery tables, Argon2's memory blocks, the
  Blowfish schedule inside bcrypt_pbkdf, and the key a passphrase export derives
  from a fresh random salt. A value nobody can predict is not searched.
- **Between operations, not during.** Each scan freezes the victim between
  operations. The in-use window is real, and the table above names it rather
  than measuring it.
- **The standard library it ran against** — go1.26 and go1.27, both in CI —
  decides what the *Protected at rest only* rows leave behind. A later
  release can change it; the test asserts that those copies exist, so a
  release that removes them turns it red and prompts this page to be
  rewritten. The scan runs on the two Go releases upstream supports, so a
  row's class is proved on both; the counts quoted elsewhere are go1.26's.

## Choosing

- **Signing:** Ed25519 and ML-DSA (`MLDSASigner`, Go 1.27+) are protected;
  ECDSA and RSA are not beyond at-rest custody
  ([why](#rsa-and-ecdsa-stay-gated)). For CNSA 2.0 use ML-DSA-87. Keys that must
  be ECDSA or RSA — a WebPKI certificate, UEFI Secure Boot's RSA-2048, a TPM
  policy key — belong in an HSM, a TPM, or a KMS, or in a short-lived process
  that loads the key, signs, and exits.
- **Key agreement:** X25519, ML-KEM-768 and ML-KEM-1024 are protected. For CNSA
  2.0 use ML-KEM-1024.
- **Where a validated module is required:** the ML-KEM, ML-DSA, Ed25519 and X25519
  types here are not one. They run wholly or partly outside Go's FIPS 140-3 module,
  so in FIPS mode they refuse unless given `AllowOutsideFIPSModule`. Use
  `crypto/mlkem` in a program built with `GOFIPS140=certified`, or `crypto/mldsa`
  in one built with `GOFIPS140=v1.26.0` (with Go 1.27, `certified` is version
  v1.0.0, which has no ML-DSA). See [cnsa.md](cnsa.md#if-you-need-a-validated-module).
- **Derivation:** HKDF and HMAC over SHA-2 or SHA-3, Argon2 and bcrypt_pbkdf
  are protected.
- **Encryption:** use `WithAESGCM` per use, with `OpenInto` and `SealFrom` for
  the plaintext. A `cipher.AEAD` kept for a session keeps its key on the heap.
- **Your own code on a key:** do it inside `Scrub`, and do not copy the bytes out
  of the borrow.
