# Linux kernel verification log

Every Linux kernel the test suite has been run on, with the result. The parts of
secmem that matter most depend on kernel behaviour, so this log records what was
executed rather than what should work. `memfd_secret` is the system call that
hides memory from every other process; "secretmem" is the kernel's name for the
feature.
[linux-environments.md](linux-environments.md#is-memfd_secret-live-and-how-to-turn-it-on)
says how to turn it on. Rows older than v1.0.0-rc.3 tested an earlier way of
building the `memfd_secret` mapping.

The newest rows are for v1.0.0-rc.7, on amd64 and arm64. CI also runs the suite on GitHub's Ubuntu runners, amd64 and arm64, for
every change.

## What a row means

A row is recorded only when the complete gauntlet ran on real hardware or a
real VM (never cross-compiled-and-assumed), against the released library code:
both library modules under `-race`, the `GOEXPERIMENT=runtimesecret` variant,
the no-heap-escape gates, and `-asan`. A row marked **incomplete** is the exception:
the text below its table says what was left out. **Proofs n/3** counts the executed
security proofs beyond unit tests:

1. **guard-fault** — reading one byte past either edge of the secret area
   hardware-faults ([guard_canary_test.go](../guard_canary_test.go))
2. **memfd-isolation** — the secret in the guarded secretmem mapping is unreadable
   via `/proc/self/mem` while a control read of ordinary heap succeeds
   ([memfd_isolation_linux_test.go](../memfd_isolation_linux_test.go)); only
   countable where secretmem is live — on fallback kernels it skips loudly
   and the row shows 2/3
3. **canary** — an in-mapping overflow is detected on Destroy/Release
   ([guard_canary_test.go](../guard_canary_test.go))

**secretmem** = whether `memfd_secret(2)` worked on that machine, so that the
isolated tier itself was exercised and not only the fallback to `mmap` and
`mlock`, whose guards and canaries every row verifies.

## v1.0.0-rc.7 — verified kernels

Run with `.github/scripts/kernel-gauntlet.sh` and go1.27.5 before the release was
tagged: amd64 at `031971b`, arm64 at `2e54fae`. The library code is the same in both.
Between them, two of the core's tests were changed to need less memory. `secmem-crypto`
was tested against the core of the same commit.

| Date | Kernel | Arch | Environment | secretmem | Result |
|---|---|---|---|---|---|
| 2026-12-28 | 7.0.0-44-generic | amd64 | Local Hyper-V VM (Secure Boot, lockdown `integrity`), Ubuntu 26.04.1, Intel Core Ultra 7 265KF, limited to 4 CPUs | live | PASS · 3/3 |
| 2026-12-28 | 6.18.26.1-microsoft-standard-WSL2 | amd64 | WSL2, Ubuntu 26.04.1, Intel Core Ultra 7 265KF, limited to 4 CPUs | live | PASS · 3/3 |
| 2026-12-28 | 7.0.0-56-generic-64k (64 KiB pages) | arm64 | OCI Ampere VM (Neoverse N1), Ubuntu 26.04.1, limited to 1 CPU | live | no failures, **incomplete** (see below) · 3/3 |
| 2026-12-28 | 6.8.12-1021-tegra | arm64 | NVIDIA Jetson Orin Nano (Cortex-A78AE), Ubuntu 24.04.4, limited to 4 CPUs | fallback | no failures, **incomplete** (see below) · 2/3 |

**amd64**: every stage passed on both machines, the key residue scan and the root stage
included. The WSL2 row was made in two runs at the same commit. In the first, the
`secmem-crypto` stages skipped two or three tests each, because an ordinary user there
may lock 64 MiB. They were run again with that limit lifted, as CI does, together with
the root stage.

**arm64**: both machines are shared with other work, so the runs had no root access and
a limit on memory. What that left out:

- The root stage, on both.
- The tests of `secmem-lint`, on both. They need up to 2.8 GB with the race detector, and
  the linter only reads source code. CI runs them for every change.
- On the 64 KiB machine, 14 to 16 tests in each of the four `secmem-crypto` stages. An
  ordinary user there may lock 8 MiB, and these need more. They are the ones that derive
  a key with scrypt or with Argon2 at its full size. They ran on the Jetson and passed.

All other stages passed, the key residue scan included. The 64 KiB row was made in two
runs at the same commit: the first was stopped after its first stage, which had passed.
The Jetson has no working `memfd_secret`, for
[the reason below](#arm64-config_secretmemy-is-not-enough--can_set_direct_map-gates-it),
so the tests that need it skipped there.

## v1.0.0-rc.6 — verified kernels

Run with `.github/scripts/kernel-gauntlet.sh` and go1.27.5 on a checkout of the
tag (`9cefa34`, which `secmem-crypto/v0.13.0` and `secmem-lint/v0.8.0` also tag).

| Date | Kernel | Arch | Environment | secretmem | Result |
|---|---|---|---|---|---|
| 2026-12-28 | 7.0.0-44-generic | amd64 | Local Hyper-V VM (Secure Boot, lockdown `integrity`), Ubuntu 26.04.1, Intel Core Ultra 7 265KF, 4 vCPU | live | PASS · 3/3 |
| 2026-12-28 | 6.18.26.1-microsoft-standard-WSL2 | amd64 | WSL2, Ubuntu 26.04.1, Intel Core Ultra 7 265KF, limited to 4 CPUs | live | PASS · 3/3 |

**Each row was made in two runs.** On the tag, two `secmem-crypto` stages failed
on both machines, because of the tests and not the library:

- `runtimesecret`: two tests skipped, as they should with that experiment, but
  the allowlist did not name them.
- `-asan`: one test that reads the stack directly does not work under `-asan`, and
  two FIPS tests skipped because Go has no FIPS mode there.

[#232](https://github.com/deadpoets/secmem/pull/232) corrected the tests and the
allowlists. Both stages then passed on both machines at `44ae068`, whose library
code is identical to the tag's. The key residue and root stages on WSL2 were also
run at `44ae068`, because the first run there was stopped before them.

The default limits on locked memory, 8 MiB on the VM and 64 MiB on WSL2, were
lifted only for the stages where CI lifts them. The remaining skips are ones the
allowlists name.

## v1.0.0-rc.3 — verified kernels

Run on a checkout of the tag (`88fd9fc`, which `secmem-crypto/v0.11.0` and
`secmem-lint/v0.7.0` also tag) with `.github/scripts/kernel-gauntlet.sh` and
go1.27.4. The script runs each stage the way CI runs its lane and fails a
stage on any skip that lane's allowlist does not name. Beyond the gauntlet
defined above it also runs the out-of-process key residue scan and the
isolation, extraction and madvise proofs as root.

| Date | Kernel | Arch | Environment | secretmem | Result |
|---|---|---|---|---|---|
| 2026-11-23 | 7.0.0-44-generic | amd64 | Local Hyper-V VM (Secure Boot, lockdown `integrity`), Ubuntu 26.04.1, Intel Core Ultra 7 265KF, 8 vCPU | live | PASS · 3/3 |

7.0.0-44-generic is the first row on a kernel that charges `memfd_secret`
pages when they are first faulted and answers a fault over `RLIMIT_MEMLOCK`
with `SIGBUS`; an over-limit mapping probed on this machine maps and then
faults. The run used the distribution's default limit, 8 MiB soft and hard,
lifted only for the stages where CI lifts it. All twelve stages passed, and
the only skips were the ones the Linux allowlist names: three in the core,
one in `secmem-crypto`.

## v0.2.0 — verified kernels

Validated against `f7fdf4e`, the library tree v0.2.0 tags; the only later
commits are docs-only (this file and the changelog), so the run reflects
exactly the shipped code. Every row ran the full gauntlet — core,
`secmem-crypto`, and `secmem-lint` under `-race`, `GOEXPERIMENT=runtimesecret`,
the no-heap-escape gates, and `-asan` — plus the three counted proofs.

| Date | Kernel | Arch | Environment | secretmem | Result |
|---|---|---|---|---|---|
| 2026-07-19 | 7.0.0-1009-azure | amd64 | Local Hyper-V VM, Ubuntu 26.04, Intel Core Ultra 7 265KF | live | PASS · 3/3 |
| 2026-07-19 | 6.18.35-rockchip64 | arm64 | Libre Computer Renegade, RK3328 4× Cortex-A53 (in-order), Armbian | live | PASS · 3/3 |
| 2026-07-19 | 6.17.0-1011-oracle | arm64 | OCI Ampere A1.Flex (Neoverse N1, out-of-order), Ubuntu 24.04 | live | PASS · 3/3 |

The read-only fix this release centers on is exercised where it matters: the
concurrent protection-transition stress races `ReadOnly`/`Seal` against
mutators, and it passes under `-race` on the **in-order** Cortex-A53 as well as
on amd64's stronger TSO ordering — the arm64 weak memory model being where a
protection-state race would actually surface.

## v0.1.0 — verified kernels

Tags `v0.1.0` (commit `2faf99c`) and `secmem-crypto/v0.1.0` (commit `06960fb`);
the core library tree is byte-identical at both commits — the intervening
commits touch only CI, the changelog, and `secmem-crypto`'s `go.mod` — so the
run reflects exactly the shipped code.

| Date | Kernel | Arch | Environment | secretmem | Result |
|---|---|---|---|---|---|
| 2026-07-17 | 6.17.0-1011-oracle | arm64 | OCI Ampere A1.Flex (Neoverse N1, out-of-order), Ubuntu 24.04 | live | PASS · 3/3 |
| 2026-07-17 | 6.18.35-rockchip64 | arm64 | Libre Computer Renegade, RK3328 4× Cortex-A53 (in-order), Armbian | live | PASS · 3/3 |
| 2026-07-17 | 7.0.0-1009-azure | amd64 | Local Hyper-V VM, Ubuntu 26.04, Intel Core Ultra 7 265KF | live | PASS · 3/3 |

All three rows ran the full gauntlet — core and `secmem-crypto` under `-race`,
`GOEXPERIMENT=runtimesecret`, the no-heap-escape gates, and `-asan`, plus the
three proofs — against the released library code. The two arm64 rows now span
the microarchitecture range: an out-of-order server core (Ampere Neoverse N1)
and an in-order mobile core (Cortex-A53), so the weak-memory-model `-race` /
`-asan` paths and the arm64 `DC CIVAC` wipe are exercised both where the core
reorders aggressively and where it issues in program order. One amd64-only,
legacy-path
stack-scrub test (`TestScrub_ScrubsShallowCallTree`) is excluded under `-asan`:
the sanitizer's frame redzones move the raw-`uintptr`-observed local out of the
fixed band the wipe assembly clears, so the read and the wipe stop aliasing —
an instrumentation artifact, not a wipe failure (it passes on every non-asan
build and under `-race`; the production `runtimesecret` path never compiles
it). The wipe itself is unchanged from the tag.

## Pre-release validation (2026-07-11 → 07-13, summarized)

Twelve rows — the full table is in this file's git history — covered amd64
kernels 5.10 → 7.0.8 plus a custom 7.1.3 mainline build (Hetzner cx23 across
Debian 11/12, Rocky 9, Ubuntu 24.04, Fedora 44; WSL2; a local Hyper-V VM) and
arm64 6.8 → 6.17 on OCI Ampere A1.Flex (Ubuntu 22.04/24.04, Oracle Linux 9/10
UEK). All PASS.

Debian 12 (6.1), Rocky Linux 9 (5.14) and Oracle Linux 10 (UEK 6.12) ran on the
fallback tier. **Corrected 2026-12-27:** this page used to say that the first two
kernels ship without `CONFIG_SECRETMEM`. Both have it, but before Linux 6.5 it is
off unless the kernel is booted with `secretmem.enable=y`. Booted that way in QEMU,
with a small test program and not the suite, both kernels provide `memfd_secret`.
Their results stay valid for the tier they ran on. Why Oracle Linux 10 fell
back, when Oracle Linux 9's UEK of the same version did not, was not established.

## arm64: `CONFIG_SECRETMEM=y` is not enough — `can_set_direct_map()` gates it

On arm64 a second condition applies, measured 2026-08-06 on an **NVIDIA
Jetson Orin Nano (Tegra 234, Cortex-A78AE, kernel 6.8.12-1021-tegra)**:

| Fact | Value |
|---|---|
| `CONFIG_SECRETMEM` | **`y`** |
| `CONFIG_ARCH_HAS_SET_DIRECT_MAP` | `y` |
| `CONFIG_RODATA_FULL_DEFAULT_ENABLED` | **not set** |
| `CONFIG_DEBUG_PAGEALLOC` / `CONFIG_KFENCE` | not set |
| `rodata=` on cmdline | absent |
| `memfd_secret(2)` | **`ENOSYS`** |

`memfd_secret` works by removing pages from the kernel's linear map, so it
needs that map to be splittable at page granularity. On arm64
`can_set_direct_map()` is true only when `rodata_full` is on, or
`DEBUG_PAGEALLOC` is on, or KFENCE needs it. This kernel has none of the three,
so secretmem disables itself at init and the syscall reports `ENOSYS` **even
though `CONFIG_SECRETMEM=y`**.

The practical consequences:

- **Do not infer `memfd_secret` from `CONFIG_SECRETMEM`, or from `uname -r`.**
  6.8.12 is comfortably past 5.14 and the symbol is compiled in; the path is
  still unavailable. Only the syscall's own answer settles it, which is what
  `Probe()` and `SecureBuffer.Capabilities()` report.
- **Vendor SoC kernels are the likely place to hit this.** Turning off
  `rodata_full` buys larger block mappings in the linear map; a vendor tuning
  for boot time and TLB pressure may well take that trade without considering
  secretmem. Stock Armbian (6.18.35, RK3328) and Ubuntu 26.04 (7.0.0, amd64)
  both had it live.
- **It compounds with unified memory.** The SoCs most likely to ship such a
  kernel are also the ones sharing DRAM with an iGPU/NPU — see the UMA bullet
  in [threat-model.md](threat-model.md). The platform that most needs the
  strongest tier is the one least likely to have it.

## Cross-architecture run — 2026-08-06

Three boxes, chosen so `RLIMIT_MEMLOCK` and architecture vary independently
rather than together. Correctness only; no benchmark numbers were taken (see
[testing.md](testing.md) for why they would not have been meaningful here).

| Box | Arch · kernel | `RLIMIT_MEMLOCK` | secretmem | Suite | `-race` |
|---|---|---|---|---|---|
| Jetson Orin Nano (Tegra 234, Cortex-A78AE) | arm64 · 6.8.12-1021-tegra | 943 MiB | **fallback** (see above) | PASS | PASS |
| Libre Renegade (RK3328, Cortex-A53) | arm64 · 6.18.35-rockchip64 | 8 MiB | live | PASS | not run (board kept idle for other work) |
| Hyper-V guest, Ubuntu 26.04 | amd64 · 7.0.0-1010-azure | 8 MiB | live | PASS | PASS |

What the design isolates, stated as the comparison it came from:

- **Same arch, 118× different limit** (Renegade vs Jetson): 2048 buffers vs
  >3000 and still going. The buffer ceiling is not architectural.
- **Same limit, different arch** (Renegade vs the amd64 guest): byte-identical
  results — 2048 buffers, `ENOMEM`, full budget returned.
- **Limit as a controlled variable within one box** (Jetson, lowered
  in-process): 8 MiB → exactly 2048, 1 MiB → exactly 256, same hardware and
  binary. Stronger than either cross-box pair, since nothing else moves.

In these runs the ceiling was exactly `RLIMIT_MEMLOCK / pagesize` on both
allocation tiers. That still holds for mmap+mlock. For `memfd_secret` it now
depends on the kernel, because the guard pages have since become part of the
secretmem mapping:

- a kernel that charges the mapping at `mmap` counts three pages for a one-page
  buffer, so the ceiling is about `RLIMIT_MEMLOCK / (3 × pagesize)`;
- a kernel with "mm/secretmem: properly account locked pages" (mainline
  97d34aa65c29, September 2026, backported to stable kernels) charges a page when
  it is first faulted, so the buffer costs one page. The charge is per user,
  `CAP_IPC_LOCK` does not lift it, and a fault over the limit is a `SIGBUS`. The
  mapping is not `VM_LOCKED` there, so `lo` is absent from its `VmFlags`; the
  pages stay unevictable.

[linux-environments.md](linux-environments.md#privilege-and-the-memlock-budget--measured)
says what secmem does about the second kind.

Behaviour at the ceiling was clean on all three boxes: an `ENOMEM` from `mlock`,
no panic, `VmLck` rising by one page per buffer, nothing left half-locked by the
failing allocation, and the whole budget returned after `Destroy`.

Kernel-recorded VMA flags were checked against `Capabilities` on all three
rather than trusting that `madvise` returned 0: `lo` (VM_LOCKED), `dd`
(VM_DONTDUMP) and `dc` (VM_DONTCOPY) were present and matched every claim, on
both the memfd and the anonymous constructor. `MADV_DONTFORK` is confirmed to
take effect on a **secretmem** VMA on 6.18.35/arm64 and 7.0.0/amd64.

Cache geometry, which the wipe's 64-byte flush stride depends on: every data
and unified cache level reported a 64-byte line on all three boxes
(Cortex-A78AE, Cortex-A53, x86_64).
[wipe_cacheline_linux_test.go](../wipe_cacheline_linux_test.go) checks it.

What `Probe().String()` reported on each:

| Box | `Capabilities` |
|---|---|
| Jetson Orin Nano · arm64 | `[off-heap mlock no-dump no-fork wipe+flush frame-scrub preempt-suppress guard-pages] missing:[memfd_secret register-scrub]` |
| Libre Renegade · arm64 | `[off-heap mlock memfd_secret no-dump no-fork wipe+flush frame-scrub preempt-suppress guard-pages] missing:[register-scrub]` |
| Hyper-V guest · amd64 | `[off-heap mlock memfd_secret no-dump no-fork wipe+flush frame-scrub preempt-suppress guard-pages] missing:[register-scrub]` |

These runs predate v1.0. Later releases renamed the `register-scrub` flag to
`runtime-secret` (the field is now `Capabilities.RuntimeSecret`), prefix the
line with the build's `GOOS/GOARCH`, and add the `vector-clear`, `gp-clear`
and `destroy-quarantine` flags, plus `closed-at-rest` on a buffer built with
`WithClosedAtRest` (listed only when on; `Probe` never reports it). From
v1.0.0-rc.7 on, `runtime-secret` is listed under `not-built:` when it is off, and not
under `missing:`.

Both arm64 rows execute [scrubframe_arm64.s](../scrubframe_arm64.s) and its
dead-stack proof, on an in-order Cortex-A53 and an out-of-order Cortex-A78AE.
`preempt-suppress` is the SIGURG/SIGPROF block, checked against the kernel's own
`SigBlk` for the calling thread on all three.

## Out-of-process extraction battery

Executed pre-release on amd64 (kernel `7.0.0-1009-azure`) and arm64
(`6.17.0-1011-oracle`, Ampere): a separate attacker process scanned a victim's
entire readable address space via `/proc/<pid>/mem` — first unprivileged (as
the victim's parent under `ptrace_scope=1`), then as **root with
`CAP_SYS_PTRACE`** — and a full `gcore` core dump was searched. The victim
held a 32-byte marker resident only in a `SecureBuffer` plus an
identically-shaped control marker on the ordinary Go heap, both computed at
runtime (never literals in the binary). In every attempt, on both
architectures, the `/secretmem` region raised `EIO` and the secret was
recovered **zero** times across ~74 MiB of readable memory (and was absent
from the 77 MiB core), while the heap control marker was recovered every
time. Root fared no better than unprivileged — `memfd_secret` pages are
removed from the kernel's direct map, not permission-gated. This bounds the
claim precisely: it covers passive memory reads via `/proc/<pid>/mem` and
core dumps. The unprivileged half is the committed regression test
([extraction_linux_test.go](../extraction_linux_test.go), scanning via both
`/proc/<pid>/mem` and `process_vm_readv(2)`) and executes inside every row
above, including the v0.1.0 rows.

## Reproducing a run

The whole gauntlet, on the box under test, from a checkout:

```sh
bash .github/scripts/kernel-gauntlet.sh
```

It runs each stage a row is defined by the way CI runs it, through the same
skip audit, and prints a stage table and a draft row. It needs the pinned Go,
a C compiler, and passwordless sudo for the root lane and for lifting
`RLIMIT_MEMLOCK` where CI lifts it. Without sudo it leaves out the root lane and
runs the rest within the machine's own limit. A stage that did not run, or ran
only in part, is reported as such, never as passed.

For the core tests and counted proofs alone, the suite compiles to one binary, and
the target needs no Go toolchain:

```sh
GOOS=linux GOARCH=amd64 go test -c -o secmem.test .   # or GOARCH=arm64
./secmem.test -test.count=1                           # full suite
./secmem.test -test.count=1 -test.v \
  -test.run 'TestGuardPages|TestCanary|TestMemfdIsolation|TestAllocMemfdSecret'
```

The isolation test skips loudly (with the reason) when secretmem is not live
on the target kernel — a skip is recorded as "fallback", never as a pass.
