# secmem on Windows

How secmem behaves on Windows where it differs from Linux, which editions the
test suite has run on, and a Go runtime bug worth knowing about. A row is
recorded only when the full suite ran on real hardware or a real virtual machine.

## Verified

| Date | Edition | Build | Arch | Environment | Suite | Proofs |
|---|---|---|---|---|---|---|
| 2026-07-12 | Windows 11 Pro (Insider Preview) | 10.0.26220 | amd64 | Real workstation hardware | PASS | guard-fault ✓ · canary ✓ · WER exclusion ✓ · seal/`CryptProtectMemory` ✓ · process hardening ✓ |
| (every CI run) | Windows Server 2025 | GitHub-hosted runner (`windows-2025-vs2026`) | amd64 | `windows-latest` GitHub Actions VM | PASS | full suite via `go test -race`, run on every push/PR |

CI's `test (windows-latest)` job **executes** the suite on a real (if
virtualized) Windows Server VM — it is not a cross-compile-only check, unlike
the `windows/arm64` row in `cross-compile`, which only builds and
test-compiles (no arm64 Windows runner exists to execute on).

## Behaviour that differs from Linux

The guarantee matrix in [README.md](../README.md#the-platform-guarantee-matrix) has
the per-protection view; these are the operational differences a Windows
deployment has to plan for.

- **The lock budget is the working set, not an rlimit.** `VirtualLock` is
  bounded by the process minimum working-set size (minus a small kernel
  overhead), and the default is small: on a stock Windows 11 workstation a
  1 MiB `SecureBuffer` was refused until the budget was raised, and one process got
  44 one-page buffers before the next was refused. The error matches
  `ErrLockBudget` (from `v1.0.0-rc.7` on). It can also come from `Unseal` and from a
  use of a `WithClosedAtRest` buffer, which lock the page again. Call
  `EnsureMemlockLimit` once at startup, before the first allocation; on
  Windows it raises the minimum working set (`SetProcessWorkingSetSizeEx`)
  and returns what was achieved. Anything sized in MiB — an
  `Argon2Workspace` at the package default is 64 MiB — needs this.
- **A locked page is not written to the pagefile.** Microsoft's [`VirtualLock`
  documentation](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock)
  guarantees that for as long as the page stays locked, and Raymond Chen [wrote
  in 2014](https://devblogs.microsoft.com/oldnewthing/20140207-00/?p=1833) that
  this holds when every thread is blocked. For a **suspended** process there is
  no such promise: he was told that locked pages stay locked there too, but not
  whether that is contractual, and advised against relying on it. Two things do
  put secrets on disk: hibernation, which writes all of RAM, and a page that has
  lost its lock (the two items on closed and sealed pages below).
- **The termination wipe exits the process itself.** Windows cannot
  re-raise a console signal (`os.Process.Signal` supports only `os.Kill`, and
  the console event has already been consumed), so after wiping,
  `InstallTerminationWipe` exits with `0xC000013A` (`STATUS_CONTROL_C_EXIT`)
  — the status an un-intercepted Ctrl-C produces, pinned by
  `TestForcedExitStatus_MatchesUninterceptedSignal`, so no parent or CI step
  can tell a wrapped process from an unwrapped one. `InstallTerminationWipeNoExit`
  leaves the process running and stays armed, so every later Ctrl-C or
  Ctrl-Break wipes again.
- **Dump exclusion covers WER only.** `WerRegisterExcludedMemoryBlock` keeps the
  pages out of Windows Error Reporting dumps; a debugger-driven
  `MiniDumpWriteDump` still captures them. There is no process-wide equivalent
  of `RLIMIT_CORE=0`, so `DisableCoreDumps` returns `errors.ErrUnsupported`
  here. For a dormant secret, `Seal` encrypts the contents in place, last with
  `CryptProtectMemory`, whose key is not in the process, so a dump of the
  process taken while sealed holds ciphertext and not the key. If `Seal` cannot
  change the page's protection and cannot undo its encryption either, the buffer
  stays sealed.
- **`WithClosedAtRest` leaves plaintext pageable while closed; use `Seal`
  for a dormant key.** The option makes the page `PAGE_NOACCESS` between
  borrows, and for the reason in the next item that page is no longer locked.
  Unlike `Seal` it does not encrypt, so what can reach the pagefile is the
  secret itself. Each borrow locks the page again before the callback reads
  it. `Warnings` on such a buffer says so. On Linux and macOS the lock survives the
  protection change and the option has no such cost.
- **A sealed page is not locked.** `PAGE_NOACCESS` takes the page out of the
  working set, and Windows drops its `VirtualLock` when it does. While sealed
  the page holds ciphertext (secmem's own cipher, then `CryptProtectMemory`) and
  may be paged out as such; `Capabilities().Mlocked` describes the unsealed
  state. `Unseal` locks the page again before it decrypts, and fails (staying
  sealed) if the lock is refused.
- **Asynchronous preemption cannot be suppressed.** The runtime preempts by
  `SuspendThread` and `SetThreadContext`, which nothing in userspace masks.
  `Scrub` still runs the frame wipe (`Capabilities.FrameScrub`), but
  `AsyncPreemptSuppressed` is false, and `GOEXPERIMENT=runtimesecret` is
  Linux-only, so the register and heap erasure tier is unavailable. What a
  preemption inside a window leaves behind is measured, not assumed: the
  general-purpose registers land on the goroutine's stack, which the window
  burns, and the vector registers land in two buffers belonging to the runtime
  — `asyncPreempt`'s per-P scratch and the off-heap block it is copied into —
  which no window reaches, no collector erases, and only the next preemption on
  that P overwrites. A microsecond-long `X25519` shared-secret call was caught
  that way about once in a hundred residue scans under load. The mitigation for
  a process that holds keys is `GODEBUG=asyncpreemptoff=1`, which removes the
  mechanism; short windows narrow it but do not close it.
  [protection.md](protection.md) has the full accounting.

## Not yet verified

- **Windows 10** — no run recorded yet. Server 2025 and Windows 11 share a
  kernel lineage close enough that the core `VirtualLock`/guard-page/wipe paths are
  not expected to differ, but `WerRegisterExcludedMemoryBlock` behavior, ACG
  enforcement, and `CryptProtectMemory`'s backing key store have varied by
  edition and build historically — this is a disclosed gap, not an assumed-fine.
- **Windows Server vs. Windows client, for the hardening APIs** (ACG, strict
  handle policy) — CI covers Server 2025, the row above covers Windows 11 Pro
  client; a Windows 10 client run would close the remaining edition gap.
- **windows/arm64** — build and test-binary compile only (the `cross-compile`
  job); nothing has executed there. A windows/arm64 build gets the same
  arm64 wipe and frame-scrub assembly that runs on linux/arm64, and one
  instruction in the wipe is OS-dependent: the cache flush (`DC CIVAC`) is
  usable from user mode only where the OS enables it (`SCTLR_EL1.UCI`), and
  traps otherwise. Whether Windows on ARM enables it has not been
  determined here, so the first `Destroy` on that platform is unverified, not
  merely unmeasured.

## Go runtime fault-recovery bug (golang/go#81238)

**What it is.** A bug in the Go runtime on windows/amd64, not in secmem:
[golang/go#81238](https://github.com/golang/go/issues/81238). Windows
delivers a hardware exception on the faulting goroutine's own stack, and the
runtime reserves a fixed 4 KiB below every goroutine stack for that frame.
On CPUs with AMX (Intel Xeon Emerald Rapids and Granite Rapids; models 8573C
and 6973P-C in the GitHub-hosted pool) the kernel's frame carries the AMX
register state and is about 11.7 KiB, so a fault taken with less than about
13 KiB of headroom below the stack pointer overruns the bottom of the stack
into whatever heap object sits beneath it. If the fault is *recovered* — a
`debug.SetPanicOnFault` panic, or any recovered runtime fault such as a nil
dereference — the process continues with a corrupted heap and dies later in
an unrelated frame: `fatal error: stack not a power of 2`,
`acquireSudog: found s.elem != nil in cache`, `reportZombies`. An
unrecovered fault crashes the process anyway, so the corruption matters only
where faults are recovered.

**Measurements.** Across 1,600 fresh `windows-latest` VMs with a standalone
reproducer containing no secmem code: 117 of 226 jobs on the two AMX models
crashed, 0 of 1,374 on every other CPU in the pool (EPYC 7763/9V74/9V45, Xeon
8370C), on go1.26.6 through go1.27.0, with and without `-race`, with
`GOMAXPROCS=1`, and with `GODEBUG=asyncpreemptoff=1`. In a 200-job run of the
suite itself, one job crashed, on an AMX host. A physical workstation (Core
Ultra 7 265KF, 1.7 KiB exception context) and a Hyper-V Server 2025 guest on
it never reproduce it. The full-dump analysis and the CPU table are posted on
the upstream issue.

**Upstream status on 2026-12-27.** The issue is open. [CL
824724](https://go.dev/cl/824724) (merged 2026-08-31) turns some overruns into a
deterministic throw but does not catch this one; the reporter showed the
reproducer still corrupts under it. [CL 828724](https://go.dev/cl/828724), sent
by this project's maintainer on 2026-09-07, sizes the reserve from the host's
actual exception-context length at startup and is under review. Check the issue
for the current state.

**What it means for secmem users.** secmem's library code never takes a
deliberate fault and never arms `SetPanicOnFault`, so the library adds no
fault-recovery path of its own; the bug is reachable by any Go program that
recovers a fault on an AMX host. But secmem's guard pages and `Seal` deliberately
turn a stray access into a fault, so an application that arms `SetPanicOnFault`
itself and then touches a guard page or a sealed buffer on such a host takes the
affected path.

**In the test suite.** The guard-page proofs run in child processes
(`fault_probe_test.go`), so no test recovers a fault on the affected path. Each
child announces the address it will read, reads it, and is killed by the runtime.
The parent counts the case as proven only when the child exited with the
runtime's fatal status and named that address. This form had 0 crashes in 250
CI-shaped runs, 28 of them on AMX hosts.

## Reproducing a run

Same self-contained binary as the Linux flow. Build it anywhere (PowerShell 7
shown; `-o` names the file exactly, so give it the `.exe`):

```powershell
$env:GOOS='windows'; $env:GOARCH='amd64'
go test -c -o secmem-windows.test.exe .
Remove-Item Env:GOOS, Env:GOARCH
```

and run it on the Windows target (PowerShell):

```powershell
.\secmem-windows.test.exe -test.count=1                    # full suite
.\secmem-windows.test.exe -test.count=1 -test.v `
  -test.run 'TestGuardPages|TestCanary|TestHardenProcess_Windows|TestSealCipher|TestWERExclusion'
```

Or, with a Go toolchain on the target machine:

```sh
go test -race -count=1 ./...
go test -run TestReportEnvironment -v .   # prints Probe()/Capabilities for that machine
```
