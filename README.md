# secmem

[![Go Reference](https://pkg.go.dev/badge/github.com/deadpoets/secmem.svg)](https://pkg.go.dev/github.com/deadpoets/secmem)
[![CI](https://github.com/deadpoets/secmem/actions/workflows/ci.yml/badge.svg)](https://github.com/deadpoets/secmem/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/deadpoets/secmem)](https://goreportcard.com/report/github.com/deadpoets/secmem)

Harden secrets in memory — keep private keys, tokens, and passwords off the Go
garbage-collected heap, in OS-locked pages excluded from swap and, where the
platform allows, from core dumps and from other processes. Bytes are wiped on
release by an architecture-specific routine and reached only through a
borrowing closure, so the plaintext never outlives its use.

Pure Go (`CGO_ENABLED=0`), depending only on `golang.org/x/sys`.

> Built as internal tooling for a set of the author's own projects, then
> extracted and generalized. Governance is BDFL: bug fixes, hardening, and
> speedups-without-regression are all welcome.

## Honesty first

Every guarantee is stated per platform, together with what it does **not**
protect against. A security library that overstates its guarantees is worse
than none. So:

- A protection that cannot be provided on a platform is **reported** through
  [`Capabilities`](https://pkg.go.dev/github.com/deadpoets/secmem#Capabilities),
  never silently skipped. Call
  [`Probe`](https://pkg.go.dev/github.com/deadpoets/secmem#Probe) once at
  startup to see what is in force.
- A platform with no lockable off-heap memory **fails loudly**
  (`ErrNoSecureMemory`) rather than degrading to unprotected heap — unless you
  opt in explicitly with `WithInsecureFallback()`.
- Every `✓` below is backed by a test, or is named in
  [`TESTING.md`](TESTING.md)'s "Deliberately not proven" list. The guard pages
  actually fault; the lock, dump, fork, THP and KSM flags are read back from
  the kernel's own `/proc/self/smaps` record on both allocation tiers; the
  `memfd_secret` isolation is checked against `/proc/<pid>/mem` and
  `process_vm_readv` from inside the process, from a separate process, and as
  root; the region wipe (truncate, emergency, slot release), redaction, and
  no-panic promises are fuzzed. A test that skips in CI fails the job unless
  the skip is on a per-runner allowlist, so a proof cannot stop running
  unnoticed. See [`KERNELS.md`](KERNELS.md) for the kernels the suite has been
  executed on.
- **secmem has not had an independent third-party security audit.** Every claim
  here is self-verified by the suite that runs in CI, and self-verification is
  not an audit — [`TESTING.md`](TESTING.md) lists what is measured and, in its
  "Deliberately not proven" section, what is not. See
  [`SECURITY.md`](SECURITY.md).

## Install

```sh
go get github.com/deadpoets/secmem
```

## Quick start

```go
buf, err := secmem.NewBuffer(rawKey) // rawKey is wiped after the copy
if err != nil {
    return err
}
defer buf.Destroy() // always defer immediately

err = buf.WithBytesErr(func(borrowed []byte) error {
    // borrowed is valid ONLY inside this closure — never store it.
    return sign(borrowed, msg)
})
```

For values you hold and might log, wrap them in a
[`Secret`](https://pkg.go.dev/github.com/deadpoets/secmem#Secret): it renders as
`[REDACTED]` through `fmt`, `encoding/json`, and `log/slog`. For scrubbing
free-form log text, the [`redact`](https://pkg.go.dev/github.com/deadpoets/secmem/redact)
subpackage provides a `slog.Handler` wrapper.

## The platform guarantee matrix

`✓` enforced · `⚠` best-effort (failure is reported, not fatal) · `✗` not
provided · **LOUD** opt-in only. This table is the threat model's spine; see
[THREAT-MODEL.md](THREAT-MODEL.md) for what none of it protects against.

| Protection | linux/amd64·arm64 (≥5.14, secretmem live †) | linux (older / 32-bit / secretmem inert) | darwin | windows | other (compile-checked, not executed) |
|---|---|---|---|---|---|
| Off the Go heap | ✓ memfd_secret | ✓ mmap | ✓ mmap | ✓ VirtualAlloc | **LOUD** heap only |
| No swap (locked) | ✓ | ✓ mlock | ✓ mlock | ⚠ VirtualLock ‡ | ✗ |
| Kernel isolation (defeats passive reads — ptrace, `/proc/<pid>/mem`, crash dumps — including by root: the in-tree proof runs unprivileged, and CI repeats it as root) | ✓ memfd_secret | ✗ (falls to mlock) | ✗ | ✗ | ✗ |
| Excluded from crash dumps | ⚠ MADV_DONTDUMP | ⚠ MADV_DONTDUMP | ✗ | ⚠ WER exclusion (reported by the registration call, not verified by a dump) | ✗ |
| Not inherited across fork | ⚠ MADV_DONTFORK | ⚠ MADV_DONTFORK | ✗ | n/a | ✗ |
| No THP/KSM secret copies | ✓ madvise | ✓ madvise | n/a | n/a | ✗ |
| Guaranteed wipe on destroy | ✓ asm + cache flush (the zeros are read back; the flush is structural, not measured) | ✓ (amd64/arm64 asm; else ⚠ barriered store loop) | ✓ asm | ✓ asm (amd64; arm64 is built, never executed: see [WINDOWS.md](WINDOWS.md)) | ⚠ barriered store loop, no flush |
| Guard pages + overflow canary | ✓ | ✓ | ✓ | ✓ | ✗ (heap fallback) |
| Stack-frame scrub inside [`Scrub`](https://pkg.go.dev/github.com/deadpoets/secmem#Scrub) | ✓ asm | ✓ asm on amd64/arm64; ✗ stub elsewhere | ✓ asm | ✓ asm (amd64/arm64) | ✗ stub |
| No async register dump into the window (preemption signal blocked) | ✓ SIGURG+SIGPROF | ✓ SIGURG+SIGPROF | ✗ no `pthread_sigmask` binding | ✗ unmaskable (`SetThreadContext`) | ✗ |
| Vector registers cleared after the window, on the working thread | ✓ asm | ✓ asm on amd64/arm64; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64) | ✗ |
| General-purpose registers cleared after the window, on the working thread | ✓ asm | ✓ asm on amd64/arm64; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64) | ✗ |
| Registers cleared when a borrow or copy (`WithBytes`, `CopyIn`, `CopyOut`, …) returns | ✓ asm | ✓ asm on amd64/arm64; ✗ elsewhere | ✓ asm | ✓ asm (amd64/arm64) | ✗ |
| Register + heap scrub ([`Scrub`](https://pkg.go.dev/github.com/deadpoets/secmem#Scrub)) — heap objects erased at the next garbage collection, not on return | ✓ with `GOEXPERIMENT=runtimesecret` | ✓ if set (amd64/arm64) | ✗ | ✗ | ✗ |
| Encrypted while sealed ([`Seal`](https://pkg.go.dev/github.com/deadpoets/secmem#SecureBuffer.Seal)) | ✓ HMAC-SHA-512 keystream, 16 KiB prekey | ✓ | ✓ | ✓ and CryptProtectMemory over it | ⚠ `Seal` itself is advisory |
| Sealed bytes authenticated — a bit flipped while dormant (Rowhammer, soft error) is refused by `Unseal` | ✓ HMAC-SHA-512, 16 KiB prekey | ✓ | ✓ | ✓ (over the ciphertext) | ⚠ tag over heap bytes; `Seal` itself is advisory |
| Destroy quarantine — a destroyed range is held no-access for a while, so a slice retained past `Destroy` faults instead of aliasing the next allocation (bounded FIFO, [`SetQuarantineLimits`](https://pkg.go.dev/github.com/deadpoets/secmem#SetQuarantineLimits)) | ✓ | ✓ | ✗ | ✓ | ✗ |
| Closed between uses ([`WithClosedAtRest`](https://pkg.go.dev/github.com/deadpoets/secmem#WithClosedAtRest)) — no-access except while a borrow or access method is using it | **opt-in** | **opt-in** | **opt-in** | **opt-in** (a closed page is unlocked: see [WINDOWS.md](WINDOWS.md)) | ✗ |
| Process hardening ([`HardenProcess`](https://pkg.go.dev/github.com/deadpoets/secmem#HardenProcess)) | ✓ dumpable=0, no-new-privs on every thread (calling thread only with cgo) | ✓ | ✗ | ✓ ACG + strict handles | ✗ |
| Fails loudly, never silently degrades | ✓ | ✓ | ✓ | ✓ | ✓ (**LOUD** opt-in) |

The suite has been executed on **linux/amd64** (cloud and local VMs, WSL2)
and **linux/arm64** (Ampere Altra VMs on OCI, and single-board Cortex-A53 and
Tegra hardware), spanning kernels 5.10 through 7.x (see
[`KERNELS.md`](KERNELS.md)). On arm64, the `memfd_secret` L4 path, the guard-page fault, the
`/proc/self/mem` isolation proof, and the architecture-specific wipe assembly
all pass.

The `Scrub` rows are separate because they degrade separately. On Linux
the window blocks Go's preemption signal for its duration, so
`runtime.asyncPreempt` cannot spill the whole register file onto the stack
partway through a cipher round; on amd64 and arm64 it then zeroes the vector
register file — where vectorised crypto keeps its working state — and the
general-purpose registers — where scalar code and short copies leave theirs —
before the window closes. Nothing in the Go runtime clears either, and the
next preemption would otherwise save them onto a stack; the borrow and copy
paths clear them on return for the same reason. What each reaches
— and the residue that is a constraint of the Go runtime or the OS rather than
something this library can fix — is set out in
[THREAT-MODEL.md](THREAT-MODEL.md#stack-residue-what-scrub-reaches-and-what-it-does-not).
The stack-frame scrub is asserted by planting markers down the stack and reading
the abandoned frames back as zero, on linux/amd64 and linux/arm64; the signal
block is asserted against the kernel's own `SigBlk` for the calling thread, on
linux/arm64 (Tegra 234, kernel 6.8.12; RK3328, kernel 6.18.35) and linux/amd64
(kernel 7.0.0); the vector clear is asserted by planting a pattern in the
registers inside a window and reading them back zero after it, with a control
that must show the pattern surviving when the clear is left out, and the
general-purpose and borrow-path clears the same way, per register. What each
key type leaves in memory after use is measured from a separate process on
linux/amd64, linux/arm64 and windows/amd64 — where the scan also measures what
the absence of a preemption block costs;
[`PROTECTION.md`](PROTECTION.md) has the result per key type and per attack.

† Whether `memfd_secret` is live is **not** decided by the kernel version, and
not even by `CONFIG_SECRETMEM` alone. It needs the kernel to be able to split
the linear map at page granularity; on arm64 that means `rodata=full` (or
`DEBUG_PAGEALLOC`, or KFENCE). A measured counter-example: an NVIDIA Jetson
Orin Nano on kernel 6.8.12 ships `CONFIG_SECRETMEM=y` and still returns
`ENOSYS`, because `CONFIG_RODATA_FULL_DEFAULT_ENABLED` is off — see
[`KERNELS.md`](KERNELS.md). Where it is inert, secmem reports "fallback" and
uses `mmap`+`mlock`, honestly, per allocation. Read
[`Capabilities`](https://pkg.go.dev/github.com/deadpoets/secmem#SecureBuffer.Capabilities)
at runtime; do not infer the tier from a config symbol or a `uname`.

‡ `VirtualLock` is weaker than `mlock`: it pins pages into the process
**working set**, not into physical memory. While the process is running they
stay resident and are exempt from working-set trimming, but when the memory
manager outswaps an idle process's working set as a whole, locked pages go to
the pagefile with it (Microsoft's `VirtualLock` remarks; Raymond Chen,
"VirtualLock only locks your memory into the working set"). No user-mode
setting closes that; `Capabilities.Warnings` says so on Windows, and
[`WINDOWS.md`](WINDOWS.md) covers the working-set budget.

On a unified-memory SoC (Tegra, Apple Silicon, AMD APUs, most ARM SBCs) note
also that locking a page constrains the CPU's view of it, not an on-die
GPU/NPU sharing the same DRAM — see [`THREAT-MODEL.md`](THREAT-MODEL.md).

Guard pages, the canary and the destroy quarantine are a **memory-safety
bug-catcher, not a confidentiality control** — they trap an accidental
over/under-flow or a slice retained past `Destroy`, and do nothing against a
privileged reader of process memory (that is `memfd_secret`'s job). The seal tag is the same kind of thing for the dormant
window: it detects a changed bit, it does not hide one. Hiding is
the seal cipher's job. It protects a dormant secret from a partial or lossy
read of memory, and not from a complete image, which also has the prekey; it is
not cold-boot protection. All three are detailed in the godoc and the
threat model, which has a section on Rowhammer.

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

- **[`secmem-crypto`](secmem-crypto/)** — signing, AEAD, key agreement and KDFs
  that keep their key material inside a `SecureBuffer` for the whole operation
  rather than copying it out first. Includes an in-place RFC 8032 Ed25519
  signer, because `crypto/ed25519`'s FIPS-140 cache panics on mmap'd memory —
  the reasoning is set out in that module's README, up front, since "rolled
  their own Ed25519" is a claim that deserves scrutiny. Carries a wiping
  fork of `golang.org/x/crypto/argon2` for the same kind of reason. Adds
  `filippo.io/edwards25519`, `golang.org/x/crypto` and `golang.org/x/sys`.
- **[`secmem-lint`](secmem-lint/)** — a `go/analysis` analyzer (and
  `go vet -vettool` binary) that checks the borrowing-closure discipline at
  compile time: the slice handed to `WithBytes` (or to a closure passed
  through a borrowing wrapper) must not escape the closure. It also flags
  every `ExposeString` call, which makes an unwipeable heap string. It detects a documented set of escape shapes, not every possible one; its
  README lists exactly what it resolves. Depends only on `golang.org/x/tools`.

## Documentation

Full API docs, per-symbol runnable `Example`s, and per-symbol guarantees are on
[pkg.go.dev](https://pkg.go.dev/github.com/deadpoets/secmem). For end-to-end
programs, [`examples/`](examples/) holds a password register/login flow and a
working, hardened SSH agent — each composing the library under real I/O,
concurrency, and shutdown. Start with the
package overview, then [`PROTECTION.md`](PROTECTION.md) for what each key
type is protected against, [`THREAT-MODEL.md`](THREAT-MODEL.md) for the limits,
[`ADOPTION.md`](ADOPTION.md) for putting it into an existing service (the
secret inventory, the boundary map, and sizing the lock budget),
[`PITFALLS.md`](PITFALLS.md) for the mistakes that quietly defeat it,
[`TESTING.md`](TESTING.md) for how each claim is proven (or why it can't be),
[`ENVIRONMENTS.md`](ENVIRONMENTS.md) for behavior under root / non-root /
containers, [`KERNELS.md`](KERNELS.md) for the Linux kernels the suite has run
on, and [`WINDOWS.md`](WINDOWS.md) for Windows editions/builds.

## Contributing

Bug fixes, hardening, and speedups-without-regression are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md) for the workflow. Contributed PRs need an
approving review from the maintainer; every PR, the maintainer's included, has
to pass the full required-check matrix before it can land. Found a
vulnerability? See
[SECURITY.md](SECURITY.md) — please don't file it as a public issue.
Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Copyright 2026 Chris Fink. Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
