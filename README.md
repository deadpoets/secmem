# secmem

[![Go Reference](https://pkg.go.dev/badge/github.com/deadpoets/secmem.svg)](https://pkg.go.dev/github.com/deadpoets/secmem)
[![CI](https://github.com/deadpoets/secmem/actions/workflows/ci.yml/badge.svg)](https://github.com/deadpoets/secmem/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/deadpoets/secmem)](https://goreportcard.com/report/github.com/deadpoets/secmem)

secmem is a Go library that holds secrets (private keys, tokens, passwords) in
memory. A `SecureBuffer` keeps the bytes off the garbage-collected heap, in
pages the operating system has locked against swapping, and, where the platform
allows, out of core dumps and hidden from other processes. Your code reads the
bytes inside a callback, and `Destroy` wipes them.

**What it protects against:** a secret left behind in freed heap memory, written
to swap, captured in a core dump, or read by another process or a stray read in
your own. How far depends on the platform: see [the
matrix](#the-platform-guarantee-matrix).

**What it does not protect against:** code running inside your process, a
compromised kernel, a capture of all of RAM, hibernation on most platforms, a
copy your own code makes of the secret, or the moment of use itself. When a
process is killed outright, nothing is wiped.
[docs/threat-model.md](docs/threat-model.md) has the full list.

**Not independently audited.** One person maintains secmem, the tests are the
project's own, and we know of nobody else who uses it in production. See
[SECURITY.md](SECURITY.md).

Pure Go (`CGO_ENABLED=0`), depending only on `golang.org/x/sys`. Requires
Go 1.26 or later.

## When not to use secmem

- **The key can live in a KMS** (a cloud key service), **an HSM** (a hardware key
  module) **or a TPM** (the security chip in most PCs). Then it never enters your
  process, which is stronger than anything a library can do inside it.
- **You sign with RSA or ECDSA**, as nearly every public TLS certificate needs.
  Go's standard library copies those keys to the heap for each signature, so
  `secmem-crypto` refuses them on a normal build.
  [docs/protection.md](docs/protection.md#rsa-and-ecdsa-stay-gated) has the choices.
- **The attacker can run code in your process**, or in the kernel. That code can
  read what yours can. Moving the key to a small separate process helps; a memory
  library does not.
- **The secret has to be a `string`**, as in most database drivers and SDKs, or
  comes from an environment variable. That copy cannot be wiped.
- **The program is a short command-line tool.** It holds the secret for seconds.
- **You need FIPS-validated cryptography.** `secmem-crypto` is not validated.
  [docs/cnsa.md](docs/cnsa.md) says what that means for CNSA 2.0.

It fits a long-running service or agent, best on Linux, that holds bearer tokens,
symmetric keys, or Ed25519, X25519 or post-quantum keys.

## Honesty first

A security library that overstates its guarantees is worse than none. So:

- A protection that cannot be provided on a platform is **reported** through
  [`Capabilities`](https://pkg.go.dev/github.com/deadpoets/secmem#Capabilities),
  never silently skipped. Call
  [`Probe`](https://pkg.go.dev/github.com/deadpoets/secmem#Probe) once at
  startup to see what is in force.
- A platform with no lockable off-heap memory **fails loudly**
  (`ErrNoSecureMemory`) rather than degrading to unprotected heap — unless you
  opt in explicitly with `WithInsecureFallback()`.
- Every `✓` below is backed by a test, or is named in
  [docs/testing.md](docs/testing.md#deliberately-not-proven--and-why)'s list of what is
  not proven. The guard pages actually fault; the lock, dump, fork, THP and KSM
  flags are read back from the kernel's `/proc/self/smaps`; the `memfd_secret`
  isolation is attacked from inside the process, from another process, and as
  root. A test that skips in CI fails the job unless the skip is on that
  runner's allowlist.

## Install

```sh
go get github.com/deadpoets/secmem
```

`go get` installs the latest stable release, currently in the `v0.8` line. A
`v1.0.0` release candidate has to be asked for by version:

```sh
go get github.com/deadpoets/secmem@v1.0.0-rc.6
```

**These documents describe the `main` branch.** Their examples compile against
`v1.0.0-rc.6` unless they say otherwise. What you may have installed differs:

- **On `v0.8`** there is no `Capabilities.ProbeErr`, `WithClosedAtRest`,
  `WithoutMemfdSecret` or destroy quarantine; `HardenProcess` takes a context;
  `NewBufferFromReader` also returns a byte count; and the `httpauth`
  constructors take the hosts as plain arguments. **Always name the hosts there.**
  With none, `v0.8` sends the credential to every host the client contacts,
  including one a redirect points to.
- **New in `v1.0.0-rc.6`, `secmem-crypto` `v0.13.0` and `secmem-lint` `v0.8.0`, and
  can break a program that upgrades:**
  - `Secret.ConstantTimeEqual` and `X25519Key.ConstantTimeEqual` return an error
    as well as the result.
  - `httpauth` refuses a request to a listed host on a port that is not listed, and
    `WithHosts` refuses entries that could never match.
  - `redact.NewSanitizer` panics on a rule without a pattern.
  - In `secmem-crypto`, `WipeEd25519Scalar` is gone, `NewX25519Key` refuses a
    sealed buffer, and only the module itself can implement `Signer`.
  - Two new `secmem-lint` rules are on by default, so a clean run may now report.
- **New in the same releases, and only adds:**
  - `Seal` encrypts on every platform. `v0.8` and earlier candidates encrypt on Windows
    only; elsewhere they make the pages no-access and detect changes.
  - `Secret.Buffer` and `Secret.WithBytesErr`.
  - In `secmem-crypto`: `Seal` and `Unseal` on every key type, key files for
    ML-DSA, ML-KEM and X25519, and writing PKCS#8 files.
- **Fixed in `v0.8.4` and `v1.0.0-rc.6`:** `ReadFrom` and `NewBufferFromReader`
  accepted a secret cut short by a dropped connection. On anything older, upgrade.
- **Fixed in `v0.8.5` and `v1.0.0-rc.7`:** `reflect.DeepEqual` on equal secrets ended
  the process, `redact` left part of a list in the log, and `httpauth` could send the
  credential to a host whose name differs in a Greek sigma.
- **New in `v1.0.0-rc.7`, and can change what a program does:** `CopyIn` refuses input
  that does not fit, where it cut it; a zero field in `QuarantineLimits` means the
  default, where it turned the quarantine off; `IsDestroyed` is true after
  `WipeAllSecrets`; and `HardenProcess` tries every step and joins the errors, where it
  stopped at the first.
- **Fixed only in `v1.0.0-rc.7`, not in `v0.8`:** among others, `Scrub` on 386 erases
  the stack and the registers.

The changelogs of [the core](CHANGELOG.md), [secmem-crypto](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md)
and [secmem-lint](https://github.com/deadpoets/secmem/blob/main/secmem-lint/CHANGELOG.md) say what is in which release. The first two
list the security fixes with the versions they affect.

## Quick start

```go
// Once, at startup: report what this machine provides.
for _, w := range secmem.Probe().Warnings() {
    log.Print("secmem: ", w)
}

buf, err := secmem.NewBuffer(rawKey) // rawKey is wiped, on error too
if err != nil {
    return err
}
defer buf.Destroy() // wipes and releases the memory

err = buf.WithBytesErr(func(borrowed []byte) error {
    // borrowed is valid only inside this closure: do not store or copy it.
    return sign(borrowed, msg)
})
```

`sign` is yours, and what it does with the bytes matters: most of the standard
library's crypto copies a key to the heap. [`secmem-crypto`](https://github.com/deadpoets/secmem/tree/main/secmem-crypto) has
operations that do not. [docs/pitfalls.md](docs/pitfalls.md) lists the common mistakes.

To read a key of a known length from a file, use `NewBufferFromReaderExact` (from
`v1.0.0-rc.7` on). For a passphrase use `NewBufferFromReader`. It cuts input that is
longer than the size you give, without an error:
[pitfall 13](docs/pitfalls.md#13-reading-a-secret-into-a-buffer-that-is-too-small)
shows how to notice.

For values you hold and might log, wrap them in a
[`Secret`](https://pkg.go.dev/github.com/deadpoets/secmem#Secret): it renders as
`[REDACTED]` through `fmt`, `encoding/json`, and `log/slog`. `Secret.Buffer` (in
`v1.0.0-rc.6`) gives the buffer inside it to functions that take one. For
scrubbing free-form log text, the
[`redact`](https://pkg.go.dev/github.com/deadpoets/secmem/redact) subpackage
provides a `slog.Handler` wrapper.

## The platform guarantee matrix

`✓` enforced · `⚠` best-effort (failure is reported, not fatal) · `✗` not
provided · **LOUD** works only on plain heap, and only if you opt in. Terms are
explained in [docs/design.md](docs/design.md#words-used-in-these-documents); what none of
this protects against is in [docs/threat-model.md](docs/threat-model.md).

| Protection | linux/amd64·arm64 (≥5.14, secretmem live †) | linux (older / 32-bit / secretmem inert) | darwin | windows | other (compile-checked, not executed) |
|---|---|---|---|---|---|
| Off the Go heap | ✓ memfd_secret | ✓ mmap | ✓ mmap | ✓ VirtualAlloc | **LOUD** heap only |
| Not written to swap (locked); says nothing about hibernation | ✓ | ✓ mlock | ✓ mlock | ✓ VirtualLock, while the buffer is open ‡ | ✗ |
| Kernel isolation: reads through `/proc/<pid>/mem`, `process_vm_readv`, `ptrace` and core dumps do not get the pages, even as root § | ✓ memfd_secret | ✗ (falls to mlock) | ✗ | ✗ | ✗ |
| Excluded from crash dumps | ⚠ MADV_DONTDUMP | ⚠ MADV_DONTDUMP | ✗ | ⚠ WER exclusion (reported by the registration call, not verified by a dump) | ✗ |
| Not inherited across fork | ⚠ MADV_DONTFORK | ⚠ MADV_DONTFORK | ✗ | n/a | ✗ |
| No THP/KSM secret copies | ✓ madvise | ✓ madvise | n/a | n/a | ✗ |
| Wiped on `Destroy` | ✓ asm + cache flush (the wipe is tested, [the flush is not](docs/testing.md#deliberately-not-proven--and-why)) | ✓ (amd64/arm64 asm; else ⚠ barriered store loop) | ✓ asm | ✓ asm (amd64; arm64 is built, never executed: see [docs/windows.md](docs/windows.md)) | ⚠ barriered store loop, no flush |
| Guard pages + overflow canary | ✓ | ✓ | ✓ | ✓ | ✗ (heap fallback) |
| Stack-frame scrub inside [`Scrub`](https://pkg.go.dev/github.com/deadpoets/secmem#Scrub) | ✓ asm | ✓ asm on amd64/arm64/386; ✗ stub elsewhere | ✓ asm | ✓ asm (amd64/arm64/386) | ✗ stub |
| Go's preemption cannot save registers during [`Scrub`](https://pkg.go.dev/github.com/deadpoets/secmem#Scrub) (signal blocked) | ✓ SIGURG+SIGPROF | ✓ SIGURG+SIGPROF | ✗ no `pthread_sigmask` binding | ✗ unmaskable (`SetThreadContext`) | ✗ |
| Vector registers cleared after `Scrub` | ✓ asm | ✓ asm on amd64/arm64/386; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64/386) | ✗ |
| General-purpose registers cleared after `Scrub` | ✓ asm | ✓ asm on amd64/arm64/386; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64/386) | ✗ |
| Registers cleared when a borrow or copy (`WithBytes`, `CopyIn`, `CopyOut`, …) returns | ✓ asm | ✓ asm on amd64/arm64/386; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64/386) | ✗ |
| Heap objects allocated inside `Scrub` erased, at a later garbage collection and not on return | ✓ with `GOEXPERIMENT=runtimesecret` | ✓ if set (amd64/arm64) | ✗ | ✗ | ✗ |
| Encrypted while sealed, off Windows from `v1.0.0-rc.6` on ([`Seal`](https://pkg.go.dev/github.com/deadpoets/secmem#SecureBuffer.Seal)) | ✓ HMAC-SHA-512 keystream, 16 KiB prekey | ✓ | ✓ | ✓ and CryptProtectMemory over it | ⚠ `Seal` itself is advisory |
| Sealed bytes authenticated — a bit flipped while dormant (Rowhammer, soft error) is refused by `Unseal` | ✓ HMAC-SHA-512, 16 KiB prekey | ✓ | ✓ | ✓ (over the ciphertext) | ⚠ tag over heap bytes; `Seal` itself is advisory |
| Destroy quarantine: a slice kept past `Destroy` faults instead of reading the next allocation, for as long as the range is held ([`SetQuarantineLimits`](https://pkg.go.dev/github.com/deadpoets/secmem#SetQuarantineLimits)) | ✓ | ✓ | ✗ | ✓ | ✗ |
| No-access except while in use ([`WithClosedAtRest`](https://pkg.go.dev/github.com/deadpoets/secmem#WithClosedAtRest)) | **opt-in** | **opt-in** | **opt-in** | **opt-in** (a closed page is unlocked: see [docs/windows.md](docs/windows.md)) | ✗ |
| Process hardening ([`HardenProcess`](https://pkg.go.dev/github.com/deadpoets/secmem#HardenProcess)) | ✓ dumpable=0, no-new-privs on every thread (calling thread only with cgo) | ✓ | ✗ returns `errors.ErrUnsupported` | ✓ ACG + strict handles | ✗ returns `errors.ErrUnsupported` |
| Fails loudly, never silently degrades | ✓ | ✓ | ✓ | ✓ | ✓ (**LOUD** opt-in) |

CI runs the suite on Linux (amd64, arm64, 386), macOS and Windows (amd64).
[docs/kernels.md](docs/kernels.md) and [docs/windows.md](docs/windows.md) record the runs on other
kernels, distributions and hardware. The other platforms are only compiled.

[`Scrub`](https://pkg.go.dev/github.com/deadpoets/secmem#Scrub) runs a function
that works on a secret, then wipes the stack and registers it used. Its rows are
separate because they degrade separately;
[docs/threat-model.md](docs/threat-model.md#stack-residue-what-scrub-reaches-and-what-it-does-not)
sets out what each reaches and what is left. What each key type leaves in memory
after use is measured from a separate process: [docs/protection.md](docs/protection.md) has
the result per key type and per attack.

† `memfd_secret` is a Linux system call that gives memory the kernel removes from
its own map of RAM. The kernel's version does not say whether it works. The kernel
has to be built with `CONFIG_SECRETMEM=y`, and before Linux 6.5 it also has to be
booted with `secretmem.enable=y`: Debian 12 and Rocky Linux 9 have it built in and
switched off. On arm64 it further needs `rodata=full` or an equivalent.
[docs/linux-environments.md](docs/linux-environments.md#is-memfd_secret-live-and-how-to-turn-it-on)
shows how to check it and turn it on. Where it is not live, secmem uses `mmap` and
`mlock`, and
[`Capabilities`](https://pkg.go.dev/github.com/deadpoets/secmem#SecureBuffer.Capabilities)
says so for each buffer.

§ Reads only. A process that may attach to yours with `ptrace` can also make it
run code, and that code can read the key as your own does. Root can do this.
`HardenProcess` stops an unprivileged process from attaching.

‡ Microsoft documents that a page locked with
[`VirtualLock`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock)
is not written to the pagefile while it stays locked. Making a page no-access
drops the lock, so a sealed buffer can be paged out, as ciphertext, and a closed
`WithClosedAtRest` buffer as plaintext. [docs/windows.md](docs/windows.md) has the details
and the lock budget, which is small by default.

On a unified-memory SoC (Tegra, Apple Silicon, AMD APUs, most ARM SBCs) note
also that locking a page constrains the CPU's view of it, not an on-die
GPU/NPU sharing the same DRAM — see [`docs/threat-model.md`](docs/threat-model.md).

A buffer built with `WithUnauthenticatedSeal` has neither the seal cipher nor the
tag: off Windows, its sealed bytes are plaintext.

Guard pages, the canary, the destroy quarantine and the seal tag find bugs and
faults; they do not hide anything. They trap an overrun or a slice kept too long,
or report a changed bit, and do nothing against someone who can already read the
memory. Hiding is the job of `memfd_secret` and of the seal cipher. The cipher
protects a dormant secret from a partial or lossy read of memory. It does not
protect it from a complete copy, which also holds the prekey, so it is not
cold-boot protection.

## Modules

- **`secmem`** (this module) — `SecureBuffer`, `SecureArena`, `Secret`,
  `Capabilities`/`Probe`, `Scrub`, and the process-hardening helpers. Depends
  only on `golang.org/x/sys`.
- **`secmem/redact`** — `Sanitizer` and an `slog.Handler` for boundary-level
  log scrubbing. Standard library only.
- **`secmem/httpauth`** — an `http.RoundTripper` that injects a credential
  header per request from a `SecureBuffer`, so an HTTP client never holds the
  token as a long-lived string. It will not be built without being told which
  hosts receive the credential, and refuses to send it over cleartext unless
  told to. Standard library and the core package only.

Two further modules live in this repository and are versioned and tagged
independently, so neither adds anything to the core's dependency graph:

- **[`secmem-crypto`](https://github.com/deadpoets/secmem/tree/main/secmem-crypto)** — signing, key agreement, ML-KEM, AEAD,
  KDFs and key files for keys held in a `SecureBuffer`. Most of it leaves no copy
  of the key behind; RSA and ECDSA cannot avoid it, and are refused by default
  except on a `GOEXPERIMENT=runtimesecret` build. It contains its own Ed25519
  signer and modified copies of standard library and `golang.org/x/crypto` code,
  and its README explains why. Depends on the core,
  `filippo.io/edwards25519`, `golang.org/x/crypto` and `golang.org/x/sys`.
- **[`secmem-lint`](https://github.com/deadpoets/secmem/tree/main/secmem-lint)** — a `go vet` tool that finds common ways the
  slice handed to `WithBytes` escapes its callback, every `ExposeString` call,
  and exits such as `log.Fatal` that skip a deferred `Destroy`. It detects a
  documented set of shapes, not every possible escape. Depends only on
  `golang.org/x/tools`.

## Documentation

API documentation and runnable examples are on
[pkg.go.dev](https://pkg.go.dev/github.com/deadpoets/secmem).
[`examples/`](https://github.com/deadpoets/secmem/tree/main/examples) has two complete programs: a password login and an SSH
agent.

| Document | Read it for |
|---|---|
| [docs/protection.md](docs/protection.md) | what is protected, per key type and per attack |
| [docs/threat-model.md](docs/threat-model.md) | what is not protected, and why |
| [docs/cnsa.md](docs/cnsa.md) | which algorithms are in CNSA 2.0, and what secmem does not claim |
| [docs/adoption.md](docs/adoption.md) | putting secmem into an existing service, and sizing the lock budget |
| [docs/pitfalls.md](docs/pitfalls.md) | the mistakes that quietly defeat it |
| [docs/design.md](docs/design.md) | why each mechanism exists |
| [docs/testing.md](docs/testing.md) | how each claim is tested, and which are not |
| [docs/linux-environments.md](docs/linux-environments.md) | root, non-root and containers on Linux |
| [docs/kernels.md](docs/kernels.md) | the Linux kernels the suite has run on |
| [docs/windows.md](docs/windows.md) | how Windows differs, and the builds the suite has run on |
| [CHANGELOG.md](CHANGELOG.md) | what changed in each release of the core; [secmem-crypto](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md) and [secmem-lint](https://github.com/deadpoets/secmem/blob/main/secmem-lint/CHANGELOG.md) have their own |

## Contributing

Bug fixes and hardening are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes, not
in a public issue. Participation is governed by the [Code of
Conduct](CODE_OF_CONDUCT.md).

## License

Copyright 2026 Chris Fink. Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
