# How secmem's claims are tested

For each security claim secmem makes, this document names the test that checks it,
or says why no test can and what stands in for one. A claim in the
[platform matrix](../README.md#the-platform-guarantee-matrix) or the godoc with no
entry here is a claim without a test.

Contents:

- [How the suite runs](#how-the-suite-runs): the CI jobs, and how skips are
  policed
- [Core memory hardening](#core-memory-hardening)
- [secmem-crypto](#secmem-crypto-correctness-and-secret-hygiene)
- [Deliberately not proven](#deliberately-not-proven--and-why)
- [Benchmarks](#benchmarks-what-they-are-for-and-how-to-report-them)

"Shown to fail" in the tables means the test was run against code with the
protection removed, and failed. In a test-file column, a path without a directory
is in the module the table is about.

## How the suite runs

- **`-race` on every supported execution target** — Linux amd64, Linux arm64
  (native runner), macOS, Windows. The concurrency and destroy-during-use
  tests are meaningful only under the race detector, so it is the default, not
  an option.
- **`GOEXPERIMENT=runtimesecret` variant** (Linux amd64 + arm64) — runs the
  build-tag-gated integration tests for the register/stack/heap erasure layer,
  which are otherwise dark in automation, including the Argon2 fork's proof
  that every worker goroutine's segment runs inside a real `secret.Do` window.
- **Executed on 32-bit x86** (`GOARCH=386`), not merely compiled — the wipe
  helpers manipulate `big.Word` limbs whose width differs on 386. Runs without
  `-race` (the detector needs 64-bit).
- **The allocation proofs run where the deployed code runs.** The
  `testing.AllocsPerRun` gates and the memory-profile proofs (the
  classification, parser, marshal and `BcryptPBKDFInto` tests) are
  `//go:build !race`, so the race jobs do not compile them. The
  `test-noescape` jobs run them on linux/amd64 and windows/amd64 (both
  toolchains) and on linux/arm64: the core's gates by name, and
  `secmem-crypto`'s by running its whole suite without `-race`, less the
  residue scans, so a new `!race` file needs no pattern widened. The 386 job
  runs them on the generic path. macOS runs none of them: every `secmem-crypto`
  step there is `-race`.
- **No proof skips silently.** Every step that runs a proof runs `go test -json`
  through `internal/skipaudit`, which prints each skipped test with the reason
  its `t.Skip` gave and fails the job on any skip that is not on that lane's
  allowlist (`.github/skip-allowlist/<lane>.txt`, one reason per entry). Four
  `go test` steps are plain and not audited, on purpose, and the header of
  `ci.yml` gives the reason for each: both steps of `released-deps`,
  `secmem-lint`'s analyzer tests, and the examples' race tests. A skip is a
  proof that stopped running; whether that is the environment or the claim is
  decided in a reviewed diff to the allowlist. The `memfd_secret` isolation and
  extraction proofs are deliberately **not** allowlisted on Linux, where
  `ubuntu-latest` has the feature live. Re-exec'd children propagate their skips
  to the parent (`childSkipReason`) so a child that proved nothing is not
  reported as a pass.
- **A refused lock skips; it does not fail.** The core and `secmem-crypto`
  tests call `skipIfLockRefused` wherever they report an error, so on a host
  whose lock budget is smaller than the suite needs they skip with the
  kernel's reason instead of failing on the library keeping its contract. The
  tests that are about the refusal itself do not call it. This is only safe
  next to the audit above: on a runner with an ordinary budget such a skip is
  not allowlisted and fails the job. A plain `go test` has no audit, so there
  a green run with skips has proved less than one without; read the skip
  count.
- **Locked-workspace tests cannot skip silently.** A step on each execution
  runner re-runs the Argon2 workspace, pool, vector-register-clear and
  upstream-identity tests verbosely and fails on any `--- SKIP`; on Linux it
  first raises `RLIMIT_MEMLOCK` with `prlimit`, because the hosted runners'
  hard limit is below the 64 MiB the package-default workspace needs.
- **What each key type leaves in memory is measured, not argued**
  (`test-residue`). The out-of-process residue scan is `//go:build !race`
  — the race detector's shadow reservations make a whole-address-space scan
  meaningless — so a dedicated job runs it on linux/amd64 and linux/arm64,
  once on a legacy build and once with `GOEXPERIMENT=runtimesecret`, and
  another (`test-residue-windows`) on windows/amd64, each against an empty
  allowlist. There are two scans and both are needed. `TestKeyResidue` looks after
  ordinary use; `TestKeyResidue_UnderCollections` looks while the garbage
  collector runs without pause. With the `Scrub` window removed from
  `X25519Key.SharedSecret`, the first still passed in repeated runs and the second
  failed, because what is left on a stack is soon overwritten. So the jobs that
  run them are required for a merge.
- **The isolation proofs also run as root** (`test-root-linux`, on amd64 and arm64). The test
  binary is built unprivileged and executed under `sudo`, where the
  extraction test treats every environmental skip as a failure — root has
  nothing to be refused — and asserts that root's `/proc/<pid>/mem` read of
  the victim's secret page is refused while its read of the control page
  succeeds. The KSM opt-out proof, whose `PR_SET_MEMORY_MERGE` needs
  `CAP_SYS_RESOURCE`, runs there too. The lane's allowlist is empty.
- **`secmem-crypto` and `secmem-lint` are built and tested against their
  released dependencies** (`released-deps`): `GOWORK=off`, no `go.work`, so
  a change that needs core API newer than the tag in `go.mod` fails on the
  PR rather than for the first consumer. Every other job resolves the core
  from the sibling tree.
- **Cross-compiled** for linux/arm64, darwin/arm64, darwin/amd64,
  windows/arm64, windows/amd64 (executed by the test job too; this row gives
  it the full `go vet`) and windows/386 (build + vet + test-binary compile) so
  the whole matrix at least builds. The platforms with no secure-memory API —
  freebsd/amd64, openbsd/amd64, wasip1/wasm and plan9/amd64, which take the
  LOUD heap stub — are
  compile-checked the same way and **never executed** anywhere in CI; that is
  what the README's "other" column means by compile-checked.
- **Fuzz seed corpora** run as ordinary tests in CI on every PR. Active,
  coverage-guided fuzzing runs nightly (`fuzz.yml`): every `Fuzz*` target in
  every package of the core and `secmem-crypto` modules, three minutes each by
  default, with any new failing input uploaded as an artifact. `make fuzz` runs
  the same script locally, 30 seconds for each target; `make fuzz FUZZTIME=5s`
  changes that.
- **CodeQL** analyzes all four modules. It runs on pushes to `main`, on PRs into `main`, and weekly.
- **The guard-page fault proofs run out-of-process.** Recovering a hardware
  fault in-process with `debug.SetPanicOnFault` trips a Go runtime bug on
  windows/amd64 with AMX-capable CPUs
  ([golang/go#81238](https://github.com/golang/go/issues/81238)), so each
  probe re-execs the test binary, announces the address it will read, and
  lets the runtime kill the child. A "must fault" case is proven only by the
  runtime's own `unexpected fault address` report naming that address plus
  its throw exit status; any other death is inconclusive, and two control
  cases (a plain exit, a nil-dereference panic) pin that. Test harness only;
  no library path recovers faults. Details in [`windows.md`](windows.md).

## Core memory hardening

| Claim | How it is proven | Test |
|---|---|---|
| Secret bytes live off the Go GC heap | Structural (mmap / VirtualAlloc, never `make`); reported per allocation | `Capabilities.OffHeap`, `capabilities_test.go` |
| Pages are locked out of swap | Kernel's own `lo` (locked) flag read from `/proc/self/smaps` on **both** tiers — the anon+mlock area and the `memfd_secret` mapping (secretmem sets `VM_LOCKED` itself) | `madvise_linux_test.go` |
| Excluded from core dumps, not inherited across fork, no THP collapse (Linux) | The kernel's `VmFlags` for the secret area must carry `dd` (`VM_DONTDUMP`), `dc` (`VM_DONTCOPY`) and `nh` (`VM_NOHUGEPAGE`), on both tiers. The rule for a missing flag: if `Capabilities` claims the protection, missing is a **failure**; if it does not, the test re-issues the advice to obtain the kernel's refusal and skips with that reason — and if the kernel then accepts it, the allocator's own call was dropped, which fails. Every skip is a named subtest the CI audit sees. For a `memfd_secret` buffer, `dc` must already be set while the pages are being populated | `madvise_linux_test.go`, `memfd_populate_linux_test.go` |
| No KSM deduplication of secret pages | `MADV_UNMERGEABLE` only clears `VM_MERGEABLE`, which a fresh mapping never has, so a plain process cannot show anything. A child opts the whole process into KSM with `PR_SET_MEMORY_MERGE` (Linux 6.4+), confirms with a control mapping that the kernel now marks new mappings `mg`, and requires the secret area to lack it. Needs `CAP_SYS_RESOURCE`: skips with `EPERM` unprivileged and runs in the root lane | `madvise_linux_test.go` (`TestMadvise_UnmergeableInForce`) |
| A sealed page cannot be read and a read-only page cannot be written, for a buffer, an arena, a closed-at-rest buffer and the seal prekey | A child process goes round the methods, through a retained address, and must die on a fault at that address. Shown to fail with each protection call removed | `page_protection_test.go` |
| `memfd_secret` pages are unreadable via `/proc/<pid>/mem` | Reads the buffer's address range through `/proc/self/mem`, requires the read to **fail**, with a control read of ordinary heap that must **succeed** | `memfd_isolation_linux_test.go` |
| A **separate process** cannot extract a `SecureBuffer` — including root | A victim subprocess holds the secret only in a `memfd_secret` buffer and a twin control marker on the heap; its parent scans the victim's whole address space via both `/proc/<pid>/mem` **and** `process_vm_readv(2)` — the control marker is recovered every time, the secret never, and a direct read of the secret page must be refused outright. Unprivileged, it skips (never fails) when `memfd_secret` or ptrace is unavailable; as root (`euid 0`) every such condition is a **failure**, and the `process_vm_readv` control must succeed. CI runs it both ways (`test` and `test-root-linux`). The `gcore` core-dump variant remains a manual run recorded in [kernels.md](kernels.md) | `extraction_linux_test.go` |
| Releasing an arena slot zeroes it | The slot is written `0xFF`, released, acquired again and read back as zero. | `securearena_test.go` (`TestArena_ReleaseWipesSlot`) |
| `Destroy` zeroes the memory, and so does the garbage collector's cleanup | A test hook copies the region after the wipe and before the pages are released. Every byte must be zero, for a buffer that is open, read-only, sealed or closed at rest, on both Linux tiers, and for an arena. Shown to fail with the wipe removed | `destroy_wipe_test.go` |
| The heap copies in `WriteTo`, `ReadFrom` and `httpauth` are zeroed | The test keeps the slice it was handed and looks at it after the call: for `WriteTo` and `ReadFrom` on success, errors and panics; for `httpauth` on success and error. Shown to fail with each wipe removed | `access_temporaries_test.go`, `httpauth/scratch_test.go` |
| `httpauth` builds the header value inside a `Scrub` window, and sends the request outside it | While the value is assembled, the test reads the thread's blocked signals from the kernel, and on a `runtimesecret` build asks the runtime whether `secret.Do` is active. Linux only. Shown to fail with the window removed | `httpauth/scrubwindow_linux_test.go` |
| `httpauth` sends the credential only where the host entries say | A table of entries and URLs: sent, forwarded without it, or refused | `httpauth/hosts_test.go`, `httpauth/scheme_test.go` |
| A source that fails part-way is an error, not a shorter secret | A real HTTP response cut off after 10 of 32 bytes, and scripted readers for each way to fail; the buffer must keep its old contents | `readfrom_source_error_test.go` |
| An exact read accepts nothing but the exact length | Scripted readers for exact, short, empty, long, failing, pausing and stalled sources, and a pipe; on every error no buffer is registered and the scratch slice, the extra byte included, is zero. Shown to fail without the wipe, the release and each length check | `readexact_test.go` |
| The region wipe holds for arbitrary sizes and contents | Fuzzed, over the three wipes whose target stays mapped: `Truncate`'s tail read back through the slice's full capacity with the head intact; `WipeAllSecrets` read back over the whole secret area, canary slack included; and every arena slot filled, released, re-acquired and read as zero. An allocation refusal skips loudly, never returns silently | `wipe_fuzz_test.go` (`FuzzWipe_RegionReadsBackZero`) |
| The wipe is exact and not compiler-elided | Assembly (`REP STOSB` / `DC CIVAC`) is inherently un-elidable. The generic fallback takes its zero byte from a package-level atomic (so the stored value is not a compile-time constant), reads every byte back into an accumulator, and publishes the accumulator to a second atomic, so the stores are provably observed; `//go:noinline` stops a caller re-deriving what the body cannot. Confirmed in the GOARCH=386 disassembly — both loops and both atomics survive. The readback tests above would fail if a store were dropped | `wipe_unaligned_test.go`, `wipe_arm64.s`/`wipe_amd64.s`, `wipe_generic.go` |
| Guard pages trap a linear over/under-flow | Reads one byte past each edge in a re-exec'd child and requires the runtime's fault report at that address; in-region bytes must not fault (clean child exit) | `guard_canary_test.go`, `fault_probe_test.go` |
| An in-mapping overflow too small to reach a guard is caught | Corrupts the canary slack, requires `ErrCanaryViolation` on Destroy/Release | `guard_canary_test.go`, `securearena_test.go` |
| No two live `ArenaSlot` handles ever address the same slot | Walks the intrusive free list directly after every acquire/release and asserts it terminates, revisits nothing, and agrees with the parity-encoded generations and the live counter; plus a concurrent double-`Release` stress that must not splice an index onto the list twice. The drain loop is bounded on purpose — a list cycle would otherwise hang the suite instead of reporting it | `securearena_freelist_test.go` |
| An arena's Go-heap bookkeeping stays smaller than its locked slab | Arithmetic pin: per-slot `slotMeta` must be under `canaryLen+1`, the locked cost of the smallest legal slot. This is what makes `NewArena`'s slab-first allocation order protective — the allocation that can `throw` must be the smaller one | `securearena_test.go` (`TestArena_HeapMetadataStaysUnderLockedSlab`) |
| `Scrub` erases the stack residue of a shallow call tree | Plants markers down the stack, runs `Scrub`, reads the abandoned frames back through a raw `uintptr` and requires zero. Covers every architecture with real frame assembly — amd64, arm64 and 386 | `scrub_frame_test.go` (`TestScrub_ScrubsShallowCallTree`); `runtimesecret` integration in `securebuf_scrub_test.go`, `secretdo_active_test.go` |
| A `Scrub` window blocks the preemption signal, so `asyncPreempt` cannot spill the register file into it | Reads `SigBlk` for the **calling thread** from `/proc/thread-self/status` — the kernel's own record — inside the window, and requires SIGURG and SIGPROF set there and the mask exactly restored after. Asserts the goroutine did not migrate (`LockOSThread`), and that a nested window restores the outer mask rather than unblocking | `scrub_window_linux_test.go` |
| `Scrub` clears the vector registers on the thread that ran `fn`, and the clear reaches what `fn` left | A test-only assembly probe (`internal/regprobe`) plants a non-zero pattern in X0–X14 (Z16–Z31 under AVX-512; V0–V31 on arm64; X0–X7 on 386) inside a window and reads the file back after it: all zero after `Scrub`, `ScrubErr`, and a panicking `fn`. A control runs the window's exact exit sequence **without** the clear and requires the pattern to survive — a zero there is a failure, not a skip, because it would mean the residue had become unobservable and the clear unprovable. A panicking control measures the 16 bytes the runtime's unwinder writes after the clear, and the subject must be zero outside that footprint. The control is a hand-written copy of `Scrub`'s body (the two cannot share a helper: nothing may run between `fn`'s return and the clear), so a source-level pin parses both and requires the control's statements to equal `Scrub`'s less the nil guard and the deferred clear — shown to fail on an injected extra call. One thing outside the proof can write to the registers between a clear and its dump: the runtime copying the goroutine's stack, a memmove that leaves stack words in them. An attempt that fails is repeated if, and only if, a stack address taken before it differs afterwards (`regprobe.StackMark`); a failure with the stack in place, or on the fifth attempt, is reported | `scrub_vecclear_test.go`, `scrub_vecclear_amd64_test.go`, `scrub_vecclear_arm64_test.go`, `scrub_vecclear_control_pin_test.go` |
| `Scrub` clears the general-purpose registers on the thread that ran `fn`, and the clear reaches what `fn` left | The test-only probe plants a distinct, non-canonical-address word in every general-purpose register the Go ABI lets a callee clobber — BX, CX, DX, SI, DI, R8–R13, R15 on amd64; R1–R17, R19–R27 on arm64 (the probe's pointer register is zeroed by the clear but cannot be observed) — inside a window and dumps them after it. Ordinary code uses these registers, so the proof reasons per register: back to back the probe must observe most of them; the window's exit sequence without the clear (the same pinned control as the vector proof) must let at least one planted word survive, and a none is a failure; after `Scrub`, `ScrubErr` and a panicking `Scrub` no register may hold its word. Without the clear the CI runners measured two of twelve surviving on linux/amd64, seven of twelve on windows/amd64, fourteen of twenty-six on linux/arm64 and nineteen of twenty-six on darwin/arm64; with it, none anywhere. Not under `-race`, whose instrumentation calls overwrite the registers between fill and dump; CI runs it in its own non-race step on Linux (both architectures, both build modes), macOS and Windows. Shown to fail with the general-purpose clear removed. The residue this closes was found by `secmem-crypto`'s residue test on linux/arm64: `memmove` moves a 17–32 byte copy through R6/R7 and R12/R13, and the next asynchronous preemption outside the window saved them to the stack. On 386 no register survives the window's own exit code, so the clear is proven by calling it directly | `scrub_gpclear_test.go`, `scrub_gpclear_amd64_test.go`, `scrub_gpclear_arm64_test.go`, `scrub_gpclear_386_test.go` (`TestClearGPRegs`) |
| The borrow, copy and compare paths clear the registers on return | With the same probe, both register files are planted inside the callback of `WithBytes`, `WithBytesErr` and `ArenaSlot.WithBytesErr`, and just before `CopyIn`, `CopyOut`, `ConstantTimeEqual`, `WriteTo`, `ReadFrom` and `NewBuffer`; after each returns no vector register may still hold its whole planted value and no general-purpose register its planted word — whole registers, because code running after a subject leaves its own values there and over hundreds of bytes some match a planted byte by chance (measured once on linux/arm64). A control plants through a plain function call and must see both survive (all fifteen observed vector registers and ten general-purpose ones on windows/amd64; all thirty-two and twenty-three on linux/arm64). Shown to fail with the clear removed from `WithBytes` and from `CopyIn`. End to end, `secmem-crypto`'s `WithBytesErr/copy-then-preempted` residue scenario found about forty fragments of a secret on the stack without the clear and none with it; it is skipped against a released core older than the one that carries the clear | `borrow_regclear_test.go`; `secmem-crypto/residue_scenarios_test.go` |
| Blocking that signal does not make a window unpreemptible | Eight concurrent windows against a deliberately GC-heavy workload must all complete; a window the collector could not suspend would hang rather than fail quietly | `scrub_window_linux_test.go` (`TestScrub_ConcurrentWindowsUnderGCPressure`) |
| Constructors fail closed, never panic | Bad/overflow inputs on every constructor; `RLIMIT_MEMLOCK=0` with `CAP_IPC_LOCK` dropped; unsupported-platform stub | `negative_test.go`, `negative_mlock_linux_test.go`, `mlock_stub_test.go` |
| A lock refused over the budget matches `ErrLockBudget` on every path | A child process sets itself a small budget, spends it, and calls every constructor, `Probe`, the first `Seal`, `Unseal` and a closed-at-rest borrow; then it gets the budget back and must find its secrets intact (Linux, macOS, Windows). Shown to fail without the match, on Linux and Windows | `lockbudget_test.go` and its per-system files, `lockrefused_unix_test.go`, `lockrefused_windows_test.go` |
| Constructors wipe the caller's input on failure, not only on success | An allocation that is forced to fail must leave the input slice zeroed | `lockbudget_test.go` (`TestNewBuffer_WipesInputOnFailure`), `secret_test.go` (`TestNewSecret_CopiesAndWipesInput`) |
| A reversed `ConstantTimeEqual` cannot deadlock | The two read locks are shown to be taken in `LockOrder` order regardless of argument order, under a forced interleaving | `secret_test.go` (`TestSecret_ConstantTimeEqual_AcquiresInKeyOrder`), `securebuf_lockorder_test.go` |
| A copied `SecureBuffer` or `SecureArena` value is an alias, and a zero value is a destroyed one | A dereferenced copy sees the original's Truncate, Seal and Destroy, and the other way round; `*a = *b` re-points `a`; a slot acquired through a copied arena is refused once the original is destroyed; no callback runs after any of them. Every method of a zero-value `SecureBuffer`, `SecureArena` and `ArenaSlot` returns its destroyed/released result without panicking. Shown to fail against per-copy state: the stale copy ran its callback over an unmapped region | `copy_alias_test.go` |
| After `WipeAllSecrets` a borrow is refused, not handed zeros | Every borrowing and reading method of a wiped buffer, and a slot handle that predates the wipe, return `ErrWiped` without calling back; the region is read directly to show it is zero and still mapped. `IsDestroyed` is then true for a buffer, a sealed buffer and an arena, `Destroy` still releases the memory, and a region whose wipe was skipped still reads as live | `registry_emergency_test.go` (`TestWipeAllSecrets_MarksOwnerDead`, `TestWipeAllSecrets_PreWipeSlotHandleIsRefused`), `isdestroyed_wiped_test.go` |
| `CopyIn` stores all of its input or nothing | Sources one byte and many bytes too long, at the start and near the end, into an ordinary, a truncated and a closed-at-rest buffer: the count is 0, the error matches `io.ErrShortBuffer` and has no byte of the source, and the contents are unchanged. The lifecycle fuzz model checks the same. Shown to fail with the old cut | `copyin_short_test.go`, `securebuf_lifecycle_fuzz_test.go` |
| A wipe cannot fall into the set-up of a region | A wipe is started at the moment a new closed-at-rest buffer or seal prekey changes its protection, and must wait for the region's lock; a wipe directly after registration must give `ErrWiped`. Shown to fail without the lock | `construct_wipe_order_test.go` |
| A borrow keeps its buffer alive | A collection inside the callback of an otherwise unreferenced buffer or slot must leave the state reachable. Shown to fail without the `KeepAlive` | `borrow_keepalive_test.go` |
| The termination handler is not held by a stuck borrow | With one callback parked, a real signal still reaches the re-raise inside the bound, the unborrowed buffer is already wiped, and the abandoned wipe takes the borrowed one when its callback returns. Shown to fail against the synchronous wipe | `terminationwipe_bound_unix_test.go`, `terminationwipe_bound_test.go` |
| A destroyed region's addresses are not handed to the next allocation, and a slice retained past `Destroy` faults (Linux, Windows) | After `Destroy` the whole reservation reads as mapped and inaccessible, sixteen following allocations land elsewhere, and a child process that reads through a retained slice after allocating and filling new buffers dies on a fault at that address. The FIFO releases the oldest reservation first, honours both limits, a zero field means its default, a negative region limit turns it off, and the returned limits restore the state before, and 20,000 destroy cycles run under the ordinary lock budget. Shown to fail without the quarantine: the first following allocation reused the range and the retained read returned its bytes. On Linux a replace that fails after the kernel has removed the range leaves it alone: a mapping planted in the hole survives `Destroy`, which reports the failure; shown to fail when the failure falls back to the unmap. The capability is false for a region over the byte limit, and that region is not held (`TestQuarantine_ReportedPerRegion`) | `quarantine_test.go`, `fault_probe_test.go` (`retained_after_destroy`), `quarantine_failure_linux_test.go` |
| A `WithClosedAtRest` buffer is inaccessible except during a use (Linux, Windows) | The page reads as mapped and no-access after construction and after every access method, mutator, `Seal`/`Unseal` cycle and panicking callback, and as accessible inside a callback; of two overlapping borrows the first to return does not close it under the second; a child process reading through a slice retained from a callback dies on a fault at that address; on Windows the page is in the working set and locked inside each callback. With open and close made no-ops the suite faults | `closedatrest_test.go`, `closedatrest_windows_test.go`, `fault_probe_test.go` (`closed_at_rest_retained`) |
| The emergency wipe never zeroes a buffer whose lock it does not hold | A registration re-handed the same base address after a destroy-during-wait is refused rather than wiped | `registry_emergency_test.go` (`TestWipeInPlace_RefusesAliasedRegistration`) |
| The termination wipe ends the process, and stays armed when it does not | Where the signal cannot be re-raised the exit status equals the un-intercepted one (`STATUS_CONTROL_C_EXIT` on Windows; a child that gets a real console Ctrl-Break must exit with it, and log what its wipe found); a handler that leaves the process running re-arms for the next signal; a child re-executed through `sh -c 'trap "" INT; exec …'` — so that it INHERITS SIGINT as ignored, the disposition every `cmd &` in a script gives its child — reports the inherited ignore, is signalled once the handler is installed, and must exit with that same status rather than survive with its secrets zeroed | `terminationwipe_exit_test.go`, `terminationwipe_rearm_*_test.go`, `terminationwipe_ignored_unix_test.go` |
| Borrow/copy/compare paths do not allocate (no heap escape) | `testing.AllocsPerRun` gate asserts 0 allocs on `WithBytes`/`ByteAt`/`CopyOut`/`CopyIn`/`ConstantTimeEqual`/… | `alloc_test.go` |
| A sealed buffer holds ciphertext at rest | The raw region of a sealed buffer is compared byte by byte with its plaintext XORed with a keystream computed independently with `crypto/hmac`, canary slack included, from one byte to several `Scrub` windows; the keystream is pinned to a fixed vector. No two seals share a keystream, the reseal inside a failed `Unseal` included. A prekey replaced between the cipher and the tag, or between the tag's check and the decryption, gives `ErrWiped` and a buffer that stays sealed, never garbage. A `WithUnauthenticatedSeal` buffer is the control | `sealstream_test.go`, `sealcipher_test.go` |
| Another process that reads a sealed buffer past its `PROT_NONE` gets ciphertext, and the key is nowhere (Linux) | A victim seals two buffers outside `memfd_secret`; its parent reads all of its memory through `/proc/<pid>/mem`, which ignores page protection. The unencrypted control and the sealed ciphertext must be found; the plaintext, the root key, both HMAC pads and the keystream must not, not even half of one. Shown to fail with the wipes and the `Scrub` window removed: the root key turned up four times. A second victim has just called `Unseal`, with a preemption signal pending: neither half of the root key nor the last keystream block may be in its memory. Shown to fail on 386 without the register clear, and without the stack wipe | `extraction_sealed_linux_test.go`, `TestExternalExtraction_UnsealLeavesNoKey` in the same file |
| `HardenProcess` tries every step (Linux, Windows) | The system calls are replaced and made to fail one by one and together, the cgo fallback included; every step must be tried, the level must have those that worked, and the error must match each failure. Shown to fail when the first failure returns | `harden_steps_linux_test.go`, `harden_steps_windows_test.go` |
| `HardenProcess` puts Arbitrary Code Guard and strict handle checks in force (Windows) | Read back through `GetProcessMitigationPolicy` in a re-exec'd child (ACG is irreversible): both policies must be clear before `hardenProcess` and `ProhibitDynamicCode`, `RaiseExceptionOnInvalidHandleReference` and `HandleExceptionsPermanentlyEnabled` set after — the kernel's record of the process, not the setter's return value | `harden_windows_test.go` (`TestHardenProcess_Windows`) |
| The secret area is registered for WER dump exclusion (Windows) | WER's own bookkeeping, the only readback that exists: `WerUnregisterExcludedMemoryBlock` returns `S_OK` for a block it holds and `ERROR_NOT_FOUND` for one it does not; a never-registered control page pins the distinction, the secret area must read as registered, and the registration is restored afterwards. This proves the registration, not that a dump would honour it — see below | `harden_windows_test.go` (`TestWERExclusion_RegisteredWithWER`) |
| `Secret` / `redact` never emit the plaintext | Formatting/marshalling/slog routed through `any` so the verb can't be folded; adversarial and fuzzed inputs; every secmem type (`SecureBuffer`, `Secret`, `ArenaSlot`, `SecureArena`) logged from an UNEXPORTED struct field through `redact.Handler`, in text and JSON, with nothing of the secret allowed to reach the sink verbatim or as decimal bytes — the walk used to print the buffer's bytes and then fault on its guard page | `secret_test.go`, `negative_test.go`, `redact/*_test.go`, `redact/handler_secmem_test.go` |
| Reflection does not reach the secret area | No byte slice is reachable by type from `SecureBuffer`, `SecureArena`, `ArenaSlot` or `Secret`. A child process runs `reflect.DeepEqual` and 14 fmt verbs over equal secrets that are open, read-only, sealed and closed at rest, by pointer and by value; it must not fault or print the secret. Shown to fail with slices in the state | `reflect_state_test.go`, `fault_probe_test.go`, `mlock_stub_test.go` |

## secmem-crypto: correctness and secret hygiene

| Claim | How it is proven | Test |
|---|---|---|
| Ed25519 matches RFC 8032 | All 5 official vectors, byte-identical differential vs `crypto/ed25519`, differential fuzz, and an S < L malleability check | `ed25519direct_test.go`, `fuzz_test.go` |
| Ed25519 signs one version of the message | A test hook changes the caller's message between the two hashes; the signature must be the one over the original. Shown to fail when the second hash reads the caller's slice | `ed25519direct_test.go` (`TestEd25519_MessageChangedDuringSign`) |
| A key file whose public half does not match, or with content that would be ignored, is refused | RSA PKCS#8 v2 files with another key's public half, no key, an empty one, and one byte too many; Ed25519 parameters, and extra elements in the PKCS#8 header and the SEC 1 fields, each beside a control that opens. Shown to fail without the checks | `parse_asn1_test.go` (`TestParsePKCS8_RSAv2PublicKey`, `TestParsePrivateKey_RefusesIgnoredContent`) |
| A failed or empty constructor result can be released | `Destroy` on a nil or zero-value `Argon2Workspace` or `Argon2Pool` returns nil; `GenerateRSASigner` releases its buffer when it cannot wipe the standard library's key. Shown to fail without the fixes | `argon2_workspace_test.go` (`TestArgon2_DestroyNilAndZero`), `rsawipe_test.go` (`TestGenerateRSASigner_WipeFailureReleasesBuffer`) |
| Each `Signer` type works as a `crypto/tls` certificate key | A handshake with a client certificate, where the same key signs for both sides and each side verifies the other: Ed25519, ECDSA on P-256, P-384 and P-521 and RSA in TLS 1.2 and 1.3, and the three ML-DSA sets in 1.3 (1.2 must fail; Go 1.27+). The type `Public` returns is checked, four handshakes share one key, and a handshake after `Destroy` must fail. ECDSA and RSA are opted in with `AllowHeapTransients` | `tls_signer_test.go`, `mldsa_tls_test.go`, `ExampleEd25519Signer_tlsClient` |
| Every exported type and function that uses an algorithm says whether it is in CNSA 2.0 | The source is parsed, and a missing `Suite:` line in the documentation is a failure. A short list names those that need none, with the reason. That each line is right is checked by reading, not by the test | `suite_labels_test.go` |
| `secmem-lint -cnsa20` has a rule for every function of `secmem-crypto` | The sources beside the module are parsed. An exported function, a method that takes a passphrase or a `PKCS8KDF` constant without a rule fails, and so does a rule for something that does not exist, or a replacement that does not. Without the sources next to it the test skips and says NOT CHECKED. Fixtures check the findings, and that nothing is reported without the flag | `secmem-lint/cnsa20_test.go` |
| `Capabilities` of a key reports its own memory, and never waits | Every key type, sealed and destroyed too. For the two buffers of an `MLDSASigner` each field is the weaker value, and a field the test does not know is a failure. It must answer while a `Seal` waits behind an operation; shown to fail with a read borrow in its place | `secmem-crypto/capabilities_test.go`, `secmem-crypto/capabilities_mldsa_test.go` |
| A key type prints as `[REDACTED]` | Every key type, by pointer and by value, in each state, with every letter as an `fmt` verb and with `log/slog`. `%T`, `%p` and `%w`, which `fmt` answers itself, must show no key byte | `secmem-crypto/redact_test.go`, `secmem-crypto/redact_mldsa_test.go` |
| RSA under 2048 bits and ECDSA on P-224 are refused by every route | Generation, both constructors, and the parsers over PKCS#1, PKCS#8, SEC 1, OpenSSH, encrypted PKCS#8 and encrypted OpenSSH (there from the cleartext public half, with a wrong passphrase), all with `AllowHeapTransients` passed; 2040- and 2047-bit near misses are refused and 2048 is accepted. Shown to fail with the floor lowered to 1024 | `weakkeys_test.go` |
| ECDSA deterministic mode matches RFC 6979 | Six appendix vectors (P-256/384/521, SHA-256), byte-identical differential vs `crypto/ecdsa`, differential fuzz | `ecdsa_test.go`, `fuzz_block3_test.go` |
| X25519 matches RFC 7748 | The in-place ladder against RFC 7748 §5.2's vectors, single and iterated 1,000 times (the RFC's 1,000,000-times value takes about half a minute, so the weekly `forks.yml` checks it, and fails if the test did not run in full); a differential and a fuzz target against `curve25519` over random, non-canonical and low-order points (an all-zero output exactly where the standard library reports low order); zero allocations; and the ladder text-identical to the toolchain's own `crypto/ecdh`, shown to fail on a changed constant. Through `X25519Key`: §6.1 vectors both directions, differential fuzz, low-order-point rejection | `internal/x25519/x25519_test.go`, `alloc_test.go`, `upstream_identity_test.go`; `x25519_test.go`, `fuzz_block2_test.go` |
| HKDF matches RFC 5869, and HMAC RFC 2104, in place | Test cases 1–3 (SHA-256); for the functions named after SHA-384 and SHA-512, the RFC 4231 HMAC vectors and HKDF vectors made with `crypto/hkdf`, which `openssl kdf` confirmed once; differentials against `x/crypto/hkdf` and `crypto/hmac` for all ten in-place hashes (SHA-224/256/384/512, SHA-512/224 and /256, SHA3-224/256/384/512) over key, salt, secret, info and output lengths either side of the hash's block and of the stack region — so both the stack and the locked-buffer working region run — up to the RFC's 255-block maximum; each standard constructor identified as its one-shot and SHA-1, MD5, BLAKE2b and a wrapped SHA-256 not; the heap path for those refused under a refusing policy and correct when admitted; a digest with input already absorbed sent down that path too, after the plain hash has been seen; and the in-place calls allocating nothing but the hash probe, attributed by memory profile. Shown to fail against a wrong inner pad and an off-by-one block counter | `kdf_test.go`, `kdf_sha2_test.go`, `hmac_inplace_test.go`, `classification_test.go` |
| Argon2 is the standard function | RFC 9106 §5 vectors for Argon2d/i/id (K and X set), the `x/crypto/argon2` reference KAT, and a differential table plus fuzz target against `x/crypto` | `secmem-crypto/argon2_public_test.go`, `secmem-crypto/kdf_test.go`, `secmem-crypto/internal/argon2/argon2_test.go` |
| Argon2's working state is wiped | The test owns the workspace and asserts every region is non-zero after the derivation (control) and zero after the wipe, and that the named views tile the region exactly | `secmem-crypto/internal/argon2/wipe_test.go` |
| The core's vector-register clear reaches what `secmem-crypto`'s windows leave | The fork's own clear is gone; these tests show the clear at the end of the `Scrub` window covers it. Argon2: the SSE blamka run bare must leave block state visible in X0–X15 (control; a zero is a failure, not a skip), the same step inside a worker-shaped `Scrub` window and a whole `Derive` must leave the file all zero. The passphrase path: the same bcrypt_pbkdf derivation and AES-CTR run bare over plain memory must leave residue (not `opensshCrypt` itself, whose scratch borrow clears the registers when it returns since core v0.6.0), and `opensshCrypt` run inside the `ScrubErr` window its callers use must leave none, shown to fail with the core's register clear removed. Pinned to one thread for the whole sequence; residue is excused and the step repeated only when the stack is shown to have moved during it, as in the core's proof; the dump is a test-only assembly probe (`secmem-crypto/internal/regprobe`) | `secmem-crypto/internal/argon2/scrubclear_amd64_test.go`, `secmem-crypto/vecclear_amd64_test.go` |
| Each Argon2 worker's segment runs inside a `runtime/secret` window | Under `GOEXPERIMENT=runtimesecret` a test hook (nil in production) asks the runtime from inside every segment whether it is in `secret.Do`, with a plain-goroutine control that must answer no | `secmem-crypto/internal/argon2/runtimesecret_test.go` (`TestWorkersRunInsideSecretDo`) |
| A locked Argon2 workspace derives the same bytes, in either lock order, and is zero between uses | `Argon2Workspace.Derive` against `Argon2Into` and `x/crypto` with the output buffer registered before and after the workspace; the region read back after a derivation; a pool shared by eight goroutines; Derive after Destroy errors. These tests skip when the lock budget cannot hold the workspace, so CI re-runs them verbosely and fails on a skip (see above) | `secmem-crypto/argon2_workspace_test.go` |
| An Argon2 derivation whose context ends stops at the next slice boundary, writes nothing to the output, and leaves a workspace that is zero and derives correctly afterwards; a call queued for a workspace or a pool leaves the queue | A worker of slice k closes the channel and the count of segments that ran must be exactly (k+1)·threads, with the output still at its sentinel and the matrix non-zero before the wipe (control) and zero after; the public calls are cancelled after the workspace is acquired by a context that ends on a chosen call to `Done`; a held workspace and a drained pool each release a queued `DeriveContext` on cancel, then derive and `Destroy` normally. Each fails with the check between slices, or the cancellable wait, removed | `secmem-crypto/internal/argon2/cancel_test.go`, `secmem-crypto/argon2_context_test.go` |
| The Argon2 fork matches its upstream where it claims to | `blamka_amd64.s` byte-identical and the verbatim functions text-identical to the resolved `golang.org/x/crypto` | `secmem-crypto/internal/argon2/upstream_identity_test.go` |
| bcrypt_pbkdf is the standard function | OpenBSD's reference vectors (upstream's own), a differential test of the forked Blowfish schedule against `x/crypto/blowfish`, and end to end: files a real ssh-keygen and x/crypto/ssh encrypted open here, and files encrypted here open with x/crypto/ssh and with ssh-keygen itself (run when installed) | `secmem-crypto/internal/bcryptpbkdf/bcrypt_pbkdf_test.go`, `blowfish_test.go`, `secmem-crypto/parse_encrypted_test.go`, `secmem-crypto/marshal_openssh_test.go` |
| bcrypt_pbkdf's working state is wiped | The test owns the workspace and asserts every region non-zero after a derivation (control) and zero after the wipe, that the named views tile the struct exactly, and that the passphrase never enters the salt reserve | `secmem-crypto/internal/bcryptpbkdf/wipe_test.go` |
| `BcryptPBKDFInto` is bcrypt_pbkdf, through the exported entry point | OpenBSD's reference vectors run through the public function (which is what fixes the argument order and the rule that `out.Len()` is the key length), plus an independent interoperability pin: for four ssh-keygen fixtures the salt and rounds are read from the file, the 48-byte key and IV derived here, and the private block decrypted with `crypto/aes` and `cipher.NewCTR` alone — the format's duplicated check integers must match, and a control at `rounds+1` must fail to open the same file. Also pinned: that the output length is an input, not a truncation (a 32-byte derivation is not a prefix of a 64-byte one) | `secmem-crypto/bcrypt_pbkdf_test.go` |
| `BcryptPBKDFInto` allocates nothing on the heap | The same memory-profile attribution as the parse and marshal proofs, at rate 1, with no allowance for an AES block because this path has none: any object owned by `bcrypt_pbkdf.go`, or by the scratch helper in `openssh_wire.go` it shares with the passphrase paths, fails the test. Shown to fail against a planted escaping allocation | `secmem-crypto/parse_proof_encrypted_test.go` |
| A chosen bcrypt cost is written and honoured | The count the caller asks for is read back out of the marshalled file's header — which separates "the parameter was used" from "the parameter was accepted and ignored", as a round-trip through this package alone cannot — and the file is then opened by this package, by `x/crypto/ssh`, and by a real ssh-keygen at costs either side of the default | `secmem-crypto/marshal_rounds_test.go` |
| The comment in an OpenSSH file is the caller's | Read back from the private block, plain and encrypted, by a parser in the test, and by ssh-keygen when it is installed; shown to fail with the comment dropped | `ssh_openssh_export_test.go` |
| This package never writes an OpenSSH file its readers would refuse | The write cap is anchored to `x/crypto/ssh`'s own maximum, not to itself: x/crypto is handed a header claiming 2^30 rounds, which it refuses before running the KDF in an error naming the maximum it enforces, and that number must equal `MaxOpenSSHKDFRounds`. Drift in either direction fails instantly. This package's own gate is then pinned at the same boundary by patching a header to each side of it and making the private block an odd length, so the parse stops at the check immediately after the rounds gate: `ErrUnsupportedKey` means the gate fired, `errMalformed` means the file got past it. Neither test pays for a derivation at the cap, which would cost about half a minute per CI job to prove the same thing less precisely | `secmem-crypto/marshal_rounds_test.go` |
| Legacy PEM encryption stays refused, and says so as a decision | Both entry points are given `Proc-Type` / `DEK-Info` files across the DES, 3DES and AES `DEK-Info` ciphers; each refusal must wrap `ErrRetiredAlgorithm` alongside its usual sentinel, and each — the plain entry point as much as the passphrase one — must name the command that converts the file. The complementary test is what gives the marker meaning: everything refused as merely unimplemented — an OpenSSH cipher this package does not run (the AES-GCM pair), an unknown KDF, the scrypt KDF and AES-GCM schemes of PKCS#8 PBES2 — must **not** wrap it, so the marker cannot decay into a synonym for `ErrUnsupportedKey`. The PKCS#8 counterpart runs both entry points over real `openssl` files under PBES1, the PKCS#12 PBEs and PBES2 over 3DES and RC2, with the same two requirements | `secmem-crypto/retired_test.go` |
| ML-DSA PKCS#8 files open as OpenSSL and Go write them, and only if their halves agree | Files from a real `openssl genpkey` for all three parameter sets open as the key `openssl pkey -pubout` names, plain and encrypted, and so does the standard library's form. OpenSSL's expanded key is compared with this module's expansion of the same seed, and again with one bit of each byte changed in turn, which must fail every time. Malformed variants, a foreign public key and a file without the seed are refused, a thousand failed parses exhaust no locked memory, and the comparison leaves nothing on the stack | `parse_mldsa_test.go`, `mldsa_stack_test.go`, `parse_proof_mldsa_test.go` |
| ML-KEM PKCS#8 files open as OpenSSL writes them, and only if their halves agree | The checks of the row above for ML-KEM-768 and -1024, on files from `openssl genpkey`: each opens as the key `openssl pkey -pubout` names and decapsulates what the standard library encapsulates to it. Every malformed variant is also tried encrypted, where it must give the one fixed error. ML-KEM-512, signing keys and other containers are refused by name | `parse_mlkem_test.go`, `mlkem_stack_test.go`, `marshal_pkcs8_proof_test.go` |
| X25519 PKCS#8 files open as OpenSSL and Go write them | Files from `openssl genpkey`, plain, under PBKDF2 and under scrypt, open as the key `openssl pkey -pubout` names and agree on a secret with the standard library. Every malformed variant is also tried encrypted, where it must give the one fixed error. The parsers of signing, ML-KEM and X25519 keys each refuse the others' files and name the function to use | `parse_x25519_test.go`, `marshal_pkcs8_proof_test.go` |
| A PKCS#8 export is the file another program would write | For each key type the unencrypted export equals `crypto/x509`'s output or OpenSSL's seed-only file byte for byte. The encrypted one is decoded with `encoding/asn1` and decrypted with the standard library's PBKDF2 or `x/crypto/scrypt`, at the documented cost, and AES-CBC, must be the unencrypted one with its padding, and reopens as the same key; no two exports share a salt or IV. A buffer truncated since the key was made, or memory that cannot be locked, gives an error and no file. Nothing but the AES Block and the public structure goes on the heap | `marshal_pkcs8_test.go`, `marshal_pkcs8_proof_test.go` |
| PKCS#8 PBES2 files open only as `openssl` writes them | Twenty real fixtures (`openssl pkcs8 -topk8` under every PRF OID the parser maps, the absent-PRF form that means HMAC-SHA1, all three AES key sizes, one and 600 000 iterations, 220 000 with HMAC-SHA512, scrypt at openssl's defaults and at N=1024 with p=2, with a 16-byte key and at r=1 with the largest N scrypt defines there, Ed25519, P-256 and RSA, and a `ssh-keygen -m PKCS8` file as a second writer) open to the key their `.pub` names, in PEM and raw form; a wrong passphrase is `IncorrectPasswordError`. A test-side encoder over the standard library's PBKDF2 and CBC then pins every pre-KDF refusal on a file that differs from a valid one in exactly one field — iteration count zero, negative, non-minimal, over the cap or wider than 56 bits; `keyLength` disagreeing with the scheme; an `otherSource` salt, an empty one, one over the bound; the GCM, unknown and retired schemes; an unknown KDF; an unknown PRF or one with non-NULL parameters; a wrong IV length; a ciphertext that is empty or not a block multiple; trailing bytes — and requires that none reads as a wrong passphrase, which would mean the KDF ran. The cap is exercised at its exact value. Mutation evidence: deriving 32 bytes for every scheme fails the aes-128 and aes-192 fixtures; skipping the `keyLength` cross-check passes the disagreeing rows; moving the cap after the KDF makes the over-cap row read as a wrong passphrase | `secmem-crypto/pbes2_test.go` |
| A scrypt PBES2 file is refused on its parameters before anything is derived or locked | The encoder's scrypt mode (keyed by `x/crypto/scrypt` where the parser would run the parameters, by zeros where it must not) pins each rule on a file that differs from a valid one in that field: N, r or p zero, negative, non-minimal or missing; a trailing element; `keyLength` disagreeing; a salt that is empty, over the bound or not an OCTET STRING — malformed. N of 1, 3, 1000 or 16385, and N at or over 2^(128·r/8) with r=1 — malformed, by name. Memory over `MaxScryptMemory` through N, through r alone (either side of the overflow guard, and at max int32), through p alone, and through a count too wide to read; work over `MaxScryptWork` on parameters inside the memory cap — unsupported, each naming its cap, and never retired. RFC 7914 §13's own example file (N=1048576: 1 GiB) is refused the same way, with the RFC's passphrase. Both caps are then exercised as boundaries outside `-short`: N=32768, p=1 opens at r=15 and is refused at r=16, 8 KiB over; N=16384, r=8 opens at p=32, which is `MaxScryptWork` exactly, and is refused at p=33. A host that will not lock the working set fails the parse with its own error — not a wrong passphrase, not a verdict on the file — and asks for one scratch of the documented size. Mutation evidence: removing the power-of-two check sends those rows into the KDF, where the fork's precondition panics; removing the 2^(128·r/8) check, the memory cap or the work cap makes its rows reach the working-set allocation; removing the `keyLength` cross-check opens the disagreeing rows | `secmem-crypto/pbes2_test.go` |
| The in-place scrypt is the published function | RFC 7914's vectors for the Salsa20/8 core (§8), scryptBlockMix (§9) and scryptROMix (§10) against the fork's pieces, and §12's first three scrypt vectors twice: in the fork with the standard library's PBKDF2 around its mix, and through this module's own PBKDF2 (the fourth, N=1048576, is sixteen times the cap and not run). A differential against `x/crypto/scrypt` at r of 1, 2 and 8, p of 1, 2 and 3, a spread of N, the three AES key lengths and lengths either side of a PBKDF2 block, a passphrase longer than the HMAC block, and salts up to the parser's bound — longer than B at small r·p, which is the case where the salt sizes the PBKDF2 region. The region is zero on return, checked on every derivation in those tests, and the fork's working state is shown to be in the caller's region and nowhere else: every part non-zero after a run, nothing written past it, no allocation. The region the parser locks is pinned at the 128·r·(N + 2·p + 2) the cap counts plus under 2 KiB. The parameters `MaxScryptWork`'s doc gives as the slowest inside both caps (N=16, r=1, p=262135) are pinned as exactly at the memory cap, 144 under the work cap, run by the parser and refused at one more p. Mutation evidence: deriving with r fixed at 8 fails the r=1 RFC vector, the r=1 and r=2 rows of the differential and of the encoder, and the r=1 fixture; removing the final wipe fails every vector | `secmem-crypto/scrypt_inplace_test.go`, `secmem-crypto/internal/scrypt/scrypt_test.go` |
| The scrypt fork matches its upstream where it claims to | `blockCopy`, `blockXOR`, `salsaXOR`, `blockMix` and `integer` text-identical to the resolved `golang.org/x/crypto`, and `smix` identical to upstream's after the one documented edit — the chaining block passed in instead of declared — is applied to upstream's text | `secmem-crypto/internal/scrypt/upstream_identity_test.go` |
| After the PBES2 KDF the answer is one bit, and success is where the format allows it | Every ciphertext byte of the Ed25519, P-256 and RSA fixtures is flipped in turn and parsed with the correct passphrase; every failure must be the wrong-passphrase string. What may open is pinned: an Ed25519 v1 file carries no public key, so CBC damage confined to the seed opens as a different key (required, and proved not to be the fixture's); an RSA file's trailing CRT values are recomputed by the standard library, so damage confined to them opens as the fixture's own key (required of every RSA flip that opens); an EC file carries its public key, so no flip may open. The sweep found the SEC 1 and PKCS#8 readers accepting an element left behind by a damaged OPTIONAL tag, which skipped the EC public-key cross-check; both readers now require the SEQUENCE to be empty, with a regression test shown to open against the readers without the check | `secmem-crypto/pbes2_test.go`, `hardening_fixes_test.go` |
| The in-place PBKDF2 is the published function | RFC 6070's HMAC-SHA1 vectors (including the 16 777 216-iteration one outside `-short`) and RFC 7914 §11's HMAC-SHA256 vectors; a differential against `crypto/pbkdf2` over every PRF at password lengths either side of the HMAC block, salt lengths to 300, output lengths either side of the hash size and several iteration counts; the working region is zero on return, with a control that it was written | `secmem-crypto/pbkdf2_inplace_test.go` |
| The bcrypt_pbkdf fork matches its upstream where it claims to | `const.go` byte-identical below the package clause, the verbatim functions text-identical, and the golden vectors identical to the resolved `golang.org/x/crypto` | `secmem-crypto/internal/bcryptpbkdf/upstream_identity_test.go` |
| The private-key parser puts nothing secret on the heap | Memory profiler at rate 1 over every unencrypted encoding; any allocation owned by the parser's files outside the allowlist (core buffer bookkeeping, cryptobyte's OID slices) fails; shown to fail on an injected `bytes.Clone` of the seed | `secmem-crypto/parse_proof_test.go` |
| The passphrase paths put nothing on the heap but the AES Block | The same proof over the encrypted parse and both marshal forms, with the AES packages and crypto/rand's reader bookkeeping allowlisted, and over every `ssh-keygen` fixture in `testdata/openssh-encrypted` (RSA included: its CRT step is stack arithmetic) and every `openssl` fixture in `testdata/pkcs8-encrypted` (the PBES2 path: PBKDF2 or scrypt, CBC and the PrivateKeyInfo read, with `pbes2.go`, `pbkdf2_inplace.go`, `scrypt_inplace.go` and `hmac_inplace.go` added to the owner set; the scrypt fork is another package, so an allocation inside it is reported against its caller — with `x/crypto/scrypt` swapped in, the proof names its array, its PBKDF2 and its HMAC states) — for the chacha20-poly1305 files the AES packages come off the allowlist, so nothing the parser owns may allocate at all. During development it caught CTR scratch escaping through the `cipher.Block` interface, per-call reflection, and a cipher name boxed by an error formatter | `secmem-crypto/parse_proof_encrypted_test.go` |
| The reflection-based AES round-key wipe cannot silently no-op | Tripwire, run for 16-, 24- and 32-byte keys: both fields resolve to non-zero 240-byte schedules, the wipe succeeds, and the cipher no longer computes AES afterwards (an oracle independent of reflection); an unresolvable layout is an error the parse and marshal paths fail on rather than ignore. On the parse path the wipe is observed on every AES fixture (aes128/192/256, CTR and CBC): it fires once, the schedule is non-zero when it does, and the same backing array is zero after the parse returns | `secmem-crypto/aeswipe_test.go`, `parse_encrypted_test.go`, `marshal_openssh_test.go` |
| The hand-written CTR and CBC match `crypto/cipher` | Differential over empty, partial, exact and long inputs, in place, with a counter that carries across all 16 bytes; the scratch is zero afterwards | `secmem-crypto/openssh_cipher_test.go` |
| The hand-written ChaCha20 core is the original ChaCha20 and matches `x/crypto` | RFC 8439 §2.3.2's known-answer block, mapped onto the 64-bit counter and 64-bit nonce; a differential against `x/crypto/chacha20` over random keys, nonces and both counter words, at lengths on and around the first block boundaries and at random lengths up to 4 KiB; the carry from the low counter word into the high one against two `x/crypto` streams, which cannot express it in one; zero allocations for the block, the XOR and the open, on the success path and on the mismatch path | `secmem-crypto/openssh_chacha_test.go` |
| `chacha20-poly1305@openssh.com` files open only as OpenSSH writes them | Two real `ssh-keygen` fixtures open, one whose 136-byte private block is a multiple of 8 but not of 16 — so it opens only under the cipher's own block size, and the test asserts that length so the fixture cannot quietly stop guarding; a wrong passphrase and a corrupted tag are `IncorrectPasswordError`; an authenticator that is missing, a byte short or a byte long, and bytes after an AES block, are malformed before the KDF with an error that names the authenticator, on real fixtures and on synthetic containers whose error must name the rule (their public-key block is refused right after it, so a bare sentinel would pass with the rule deleted); deleting the trailer rule or forcing AES's block size on chacha fails the suite. `opensshCrypt` refuses to encrypt with CBC or chacha20-poly1305 | `secmem-crypto/parse_encrypted_test.go`, `openssh_crypt_test.go` |
| The in-place PEM writer matches `encoding/pem` | Decode the output with `pem.Decode`, re-encode with `pem.EncodeToMemory`, compare bytes, at comment lengths on both sides of a 48-byte line boundary | `secmem-crypto/marshal_openssh_test.go` |
| **ML-KEM-768 keygen and decap agree with the standard library's FIPS 203 implementation** | Accumulated known-answer test: 100 deterministic rounds — keygen and both decapsulations through `MLKEM768Key`, encapsulation via the stdlib derandomized test helper — folded into a SHAKE128 digest matched byte-for-byte to `crypto/mlkem`'s own accumulated value. Conformance to the reference implementation (itself NIST-validated), not an independent NIST vector; a wrapper plumbing regression breaks the digest | `kat_test.go` |
| **`MLKEM768Key` and `MLKEM1024Key` compute what the standard library does** | Decapsulation is a modified copy of the standard library's (`internal/mlkem`), so over 100 deterministic seeds per parameter set the encapsulation key, the shared key of a valid ciphertext, and the implicit-rejection keys of one with a flipped bit and of a random one are compared with `crypto/mlkem`'s byte for byte. For one seed every byte of a valid ciphertext is changed in turn, since a comparison that skipped one would accept a forgery and no random ciphertext shows it. The functions copied verbatim are pinned text-identical to the toolchain's, the modified ones must be the toolchain's text with exactly the listed substitutions, and expansion plus decapsulation allocate nothing. Shown to fail with one byte left out of the comparison, with the constant-time select replaced by a branch (which changes no result, so only the text check sees it), and with the message put back on the heap | `mlkem_conformance_test.go`, `internal/mlkem` |
| `MLKEM768Key` and `MLKEM1024Key` leave nothing on the stack below them | The probe of the `MLDSASigner.Sign` row below, run without the core's `Scrub` window so that only this package's own wipes can clean: every byte that construction, decapsulation and the comparison with a file's expanded key touched must read zero. The control, the same work with no wipe, must leave bytes (11–19 KB on amd64). Decapsulation reaches 27 KiB below its caller for ML-KEM-1024 on go1.27.5, 21 KiB for ML-KEM-768. Shown to fail with the exit wipe removed. Not under `-race` | `mlkem_stack_test.go`, `heldstack_test.go` |
| **ML-DSA keys built into a buffer sign as the standard library's do** (Go 1.27+) | `crypto/mldsa`'s own accumulated known-answer test — 100 seeds per parameter set, each public key and a deterministic signature made by the key *in the locked buffer* folded into SHAKE128 — matched to the standard library's digests, so a copy into the buffer that lost or shifted a byte fails. Hedged signatures verify under the stdlib key for all three sets, with a context string and with an external μ; the seed `WithSeed` lends expands to the same key; a prehash and an over-long context are refused | `mldsa_test.go` |
| `MLDSASigner` builds the key the standard library would, where the standard library cannot | `crypto/mldsa.NewPrivateKey` leaves a heap copy nothing can wipe, so key expansion is a copy of its code that writes into the buffer (`internal/mldsa`). Every process that builds a key first expands a fixed public seed both ways for all three sets and refuses if a byte differs; the test does it for 200 random seeds per set, and the copied functions are pinned text-identical to the toolchain's. A reflective walk finds no pointer in the struct, which makes placing it outside the collector's view sound, and is shown to catch each kind. Construction and `Sign` allocate less heap than half a key, beside a standard-library control that allocates more than a whole one; the expansion itself allocates nothing. Shown to fail with one sampling index changed. After `WipeAllSecrets` (in a re-executed child) the expanded key reads zero through a view held from before, and `Sign` and `WithSeed` return `ErrWiped` | `mldsa_test.go`, `internal/mldsa` |
| `MLDSASigner.Sign` leaves nothing on the stack below it | Paints 124 KiB of dead stack below a probe frame, signs, and reads it back with the collector held off (a probe whose stack moved is retried). The standard library's sign must write no deeper than `wideStackBand` less a 12 KiB margin — 66.6 KiB measured on go1.27.5 for every set — and after `Sign` every byte it touched down to the band must be zero, apart from aligned words that are a code address or an address in the goroutine's own stack: the frame links a wipe routine writes below itself. It runs without the core's `Scrub` window, so only this package's own wipe can clean. A control, the standard library's sign with no wipe, must leave bytes. Shown to fail with the exit wipe removed. Not under `-race` | `mldsa_stack_test.go`, `heldstack_test.go` |
| The collector does not move the stack `MLDSASigner`, the ML-KEM keys and `Encapsulate768` work on while secrets are on it | `shrinkstack` halves a stack less than a quarter used and frees the old one unwiped, so on a legacy build their work runs on a goroutine that reads its stack's real size (`internal/gstack`) and holds 72 KiB frames until more than a quarter is in use. The test grows the stack to the 96 KiB band and forces collections from a shallow frame, the worst moment: the stack must not move. It runs with the runtime's default starting stack size and with 512 KiB and 4 MiB, which one parked goroutine with a deep stack brings about. A control goroutine without the held frames must be moved, or the test fails as blind. Shown to fail with a single 72 KiB frame whatever the stack's size, and with encapsulation on the caller's goroutine, which is how both were first written. Not under `-race` | `heldstack_test.go`, `internal/gstack/gstack_test.go` |
| The collector does not move the stack during a legacy `Scrub` window | Every window's `fn` forces collections, the worst moment, and the stack's size must not change: from a small stack, a deep caller, one left large by an earlier deep call, a nested window, and goroutines the runtime starts on 512 KiB and 4 MiB. A control that reserves the band and holds nothing, `Scrub`'s shape before 0.8.3, must be moved. From every caller depth up to 128 KiB, `fn`'s use of the band must not grow the stack either. Shown to fail with nothing held | `scrub_hold_test.go` |
| The same, observed from outside the process | `TestKeyResidue_UnderCollections` runs the residue scan of every contained entry point with the collector running without pause and each operation on a new goroutine, with and without a deep goroutine parked: nothing may be found. Against the code before the fixes it finds keys of nearly every type, most in the first round. Entry points that rely on `Scrub` are skipped against a released core older than 0.8.3. ML-DSA's per-signature secrets are random and cannot be searched for, so for them the row above is the proof | `residue_test.go` |
| `MLDSASigner.Seal` closes both copies of the key | The expanded key contains the seed, so both buffers are asserted sealed, `Sign` and `WithSeed` return `ErrSealed`, and `Unseal` gives a signer whose signatures verify; a `Seal` that cannot finish leaves neither sealed. A seed buffer sealed or destroyed through a retained reference stops `Sign` | `mldsa_test.go` |
| Every key type can be sealed while idle | For all seven types: a sealed key refuses every use of the private half with `ErrSealed` and still gives its public half; `Unseal` gives a key that works; both calls are idempotent; after `Destroy`, and on a nil receiver, they return `ErrDestroyed`; `Seal` waits for an operation in progress; goroutines using, sealing and unsealing one key see only success or `ErrSealed`; a byte changed while sealed makes `Unseal` return `ErrIntegrity`. Parsed keys are sealed through the interfaces. The residue scan covers four of the types with a seal between uses | `keyseal_test.go`, `keyseal_mldsa_test.go`, `keyseal_corrupt_test.go`, `residue_seal_test.go`, `residue_mldsa_test.go` |
| A caller can fake `Signer` and `DecapsulationKey` in a test, although only this module implements them | From an external test package, a struct that embeds the interface satisfies it, uses the methods it defines, passes the rest to the key inside it, and panics where there is none | `fake_test.go` |
| The AEAD wrapper preserves the cipher contract | A published AES-256-GCM vector threaded through `SealFrom` and `OpenInto` byte-for-byte | `kat_test.go`, `aead_test.go` |
| `OpenInto` lands plaintext in the buffer with no heap intermediate | `testing.AllocsPerRun` gate asserts 0 allocs | `alloc_test.go` |
| `WithAESGCM` is AES-GCM, and wipes every copy of the schedule | For AES-128/192/256 the lent AEAD's output is byte-identical to `crypto/cipher`'s in both directions and a tampered ciphertext is refused; it satisfies `OpenInto`'s in-place check. Tripwire: on this toolchain the GCM layout resolves to the Block copy's two round-key arrays and, on amd64, arm64 and ppc64x, the GHASH table; through a nil-in-production probe the test holds the objects the call built, sees the round keys non-zero inside the callback, and after the callback returns, returns an error, or panics sees every region — and the `aes.Block`'s own arrays — zero and the GCM object no longer computing AES-GCM under the key. A kept AEAD panics with `ErrAEADOutOfScope` on `Seal` and `Open`; bad sizes never reach the callback; an unexpected layout is an error, never a partial wipe. Shown to fail with the GCM wipe removed and with the scope guard removed; the residue test finds the key, both schedules and the GHASH table hundreds of times with the wipes removed, and nothing with them | `aesgcm_test.go`; `residue_scenarios_test.go` (`WithAESGCM+SealFrom+OpenInto`) |
| `OpenInto` fails loud when the AEAD did not write in place | An AEAD stub that returns a fresh slice makes the call error, with the stray heap plaintext wiped, instead of reporting success over an unwritten buffer | `aead_openinto_test.go` (`TestOpenInto_RejectsAEADThatDoesNotWriteInPlace`) |
| A PKCS#8 key of another type handed to `NewRSASigner` is refused without being parsed | The algorithm identifier is read in place; the test wraps the parsed-key wipe hook, which only a materialized key can reach, and bounds the refusal's allocations | `secmem-crypto/rsa_test.go` (`TestNewRSASigner_RejectsNonRSAWithoutParsing`) |
| Diceware word selection is not a secret-dependent memory access | Every draw is shown to read every wordlist entry regardless of the index chosen, and the result matches a direct index for every entry | `passphrase_ct_test.go` |
| Sign wipes the exported limbs of the transient key it materializes | The wipe var is wrapped to alias the live transient's `big.Int` limbs during `Sign`; they are asserted zero afterward, and a `fired` guard fails if the deferred wipe is ever dropped. The stdlib FIPS-form copy and modular-arithmetic scratch are unreachable — see the note below | `livewipe_test.go`, `wipehelpers_block3_test.go` |
| Every borrow path is safe when sealed/destroyed/nil | Each type's borrow methods return `ErrSealed`/`ErrDestroyed` and recover after `Unseal` | `sealed_block2_test.go`, `sealed_block3_test.go` |
| Concurrent Sign is safe | 8×25 concurrent signs and Sign-vs-Destroy races under `-race` | `ed25519_test.go`, `ecdsa_test.go`, `rsa_test.go` |
| Legacy `ssh-rsa` (SHA-1) is unreachable | Every signing path of an `AsSSH` RSA signer is asserted to offer/use only rsa-sha2 | `ssh_test.go` |
| In FIPS 140-3 mode nothing runs outside Go's module unless asked to | Every exported function is on one of three lists, and one on none fails the suite. Each gated one is called with the mode forced on and off: it returns `ErrFIPSMode`, leaves the buffer it was given alive and unwritten, and works with `AllowOutsideFIPSModule`; the ones the standard library performs are shown not to be refused. The same checks run in child processes under a real `GODEBUG=fips140=on` and `fips140=only`, and the gate is pinned to `crypto/fips140.Enabled` by identity | `fips_test.go`, `fips_mldsa_test.go` |
| What each entry point leaves in a live process's memory, per build mode | A separate process freezes one that has used the key and searches all of its memory: see [How the residue scan works](#how-the-residue-scan-works). The result per key type is in [protection.md](protection.md) | `secmem-crypto/residue_test.go`, `residue_linux_test.go`, `residue_windows_test.go`, `residue_scenarios_test.go` |
| RSA and ECDSA keys are refused where their heap copies are never erased | The shipped policy is pinned to `secmem.RuntimeSecretActive` by identity and by value, so a permissive default fails the suite. Under a refusing policy all four constructors return `ErrHeapTransients` before reading their input and without taking ownership of a buffer, the parsers refuse RSA and EC files through both entry points while Ed25519 files parse, `AllowHeapTransients` admits all of them, and the X25519 and ML-KEM constructors and `Encapsulate768`, which are not gated, succeed. Shown to fail against a permissive default and a parser that drops the option; run on a real `GOEXPERIMENT=runtimesecret` build as well as a legacy one | `policy_test.go`; the SSH agent example's `TestAdd_ECDSARefusedWithoutOptIn` |

### How the residue scan works

The scan answers one question: after an operation, is the key, or anything that
gives the key back, still somewhere in memory it should not be?

1. **A victim process** receives a known key straight into a `SecureBuffer`,
   builds the object under test, uses it, runs the garbage collector, and destroys
   it.
2. **Its parent freezes it** after each of those steps and reads every readable
   page. On Linux it uses `SIGSTOP`, `/proc/<pid>/mem` and `smaps`. On Windows it
   suspends every thread and uses `VirtualQueryEx`, `ReadProcessMemory`, and
   `QueryWorkingSetEx` to ask the kernel which pages are locked.
3. **It counts matches outside locked memory**, for every form of the key it can
   compute: the raw bytes, both byte orders, and the internal forms each algorithm
   uses (RSA's FIPS-form key and Montgomery constants; Ed25519's expanded secret,
   nonce digest and scalars; HMAC's padded keys and first digest states; ML-KEM's
   secret polynomial, recovered message and hash state; AES round keys; Argon2's
   first hash), and every output.

**What must be true.** A *contained* entry point leaves nothing outside locked
memory, at any step. One that is not contained *must* leave copies: if a new Go
release removes them, the test fails and the documents have to be corrected. On a
`runtimesecret` build those copies must be gone within 12 garbage collections.

**How the scan is itself checked:**

- Every scan must find a marker the victim keeps on the heap, so a scan that reads
  nothing fails.
- A copy made on the heap inside `Scrub` must be erased only on a `runtimesecret`
  build, and one made outside must survive on both.
- A copy loop interrupted by the scheduler must leave the key outside locked
  memory, and must not when it runs inside `Scrub`. On Windows, where the
  interruption cannot be blocked, the second must leave it too.
- On Windows a `SecureBuffer` page must be reported as locked and a heap page not.
- It was shown to fail with a seed copied to the heap, with one internal form of an
  Ed25519 nonce copied, with ECDSA declared contained, with a scanner that skips
  unlocked memory, and on Windows with a scan that reads nothing or calls every
  page locked.

**On Windows** all but three scenarios run with `GODEBUG=asyncpreemptoff=1`. A
scheduler interruption there can save registers outside the window at any moment;
it was seen in about one run in a hundred of the X25519 scenario. The setting
makes the scan report on this module and not on the Go runtime. The three
scenarios that exist to observe that interruption run without it.

A scenario that depends on a fix in the core names the first core release that has
it, and is skipped, with that reason, against an older one.

## Deliberately not proven — and why

These properties follow from how the code is built, or are checked through a
stand-in, and are not measured directly.

- **The wipe's cache-line flush is reported, not independently asserted.**
  Whether the zeros were flushed to DRAM versus left in cache
  (`Capabilities.FlushedWipe`) is not observable from Go. The flush is
  structural — architecture assembly emits `CLFLUSH`/`CLFLUSHOPT` or
  `DC CIVAC` — and the field reports which path ran; there is no test that
  inspects cache state, because Go cannot. The README's "asm + cache flush"
  cell therefore means: the zeros are read back (above), the flush is not.
- **The WER dump exclusion is reported by the registration call, not
  verified by a dump.** The only oracle independent of the registration
  would be a real WER dump of the process with the pages missing, and a
  test cannot crash itself into WER and read the file back. What is tested
  (`TestWERExclusion_RegisteredWithWER`) is WER's own record that the block
  is registered; whether a dump honours it is Windows' contract, not
  measured here. The README's Windows "excluded from crash dumps" cell says
  the same.
- **The stack residue `Scrub` cannot reach is argued, not measured.** The frame
  wipe is proven to zero the band it reserves (above), and the preemption block
  is proven against the kernel's own record of the mask, and the vector-register
  clear is proven by planting a pattern and reading the registers back (above).
  One residue source is documented rather than closed by `Scrub`: the `ucontext`
  the kernel writes to the signal stack on a synchronous fault, a constraint of
  the OS. It is described in the [stack-residue
  section](threat-model.md#stack-residue-what-scrub-reaches-and-what-it-does-not)
  of the threat model.
- **Constant-time comparison is structural, not timing-measured.**
  `ConstantTimeEqual` (buffer and `Secret`) delegates to
  `crypto/subtle.ConstantTimeCompare`; correctness of the boolean result is
  tested, but the timing property is argued from construction, not measured.
  Statistical timing tests (dudect/ctgrind-style) are deliberately out of
  scope: they are flaky in CI and prove little that the use of `crypto/subtle`
  does not already establish.
- **`mlock` preventing swap is confirmed by the kernel's locked flag, not by
  forcing a swap.** Proving eviction-resistance directly would require
  exhausting RAM to force swapping; the `lo` flag in `/proc/self/smaps` is the
  kernel's own record that the pages are locked, which is the check
  `madvise_linux_test.go` makes.
- **The transient signing key is wiped only where it is reachable.** `Sign`
  zeroes the exported `big.Int` limbs of the ECDSA/RSA key it materializes
  (proven in `livewipe_test.go`), but the standard library also builds an
  internal FIPS-form copy and modular-arithmetic scratch that no exported API
  exposes; those are erased on `GOEXPERIMENT=runtimesecret` builds and
  otherwise reclaimed by the GC, not explicitly zeroed. This is the documented
  cost of not reimplementing ECDSA/RSA, stated in the signer type docs, and
  it is why both signer types refuse by default on a build where those copies
  are never erased (`policy_test.go` proves the refusal, not the erasure).
- **That a locked page stays off the disk in hibernation is not tested, because it
  is not true.** See
  [threat-model.md](threat-model.md#what-secmem-does-not-protect-against--on-any-platform).
  That Linux refuses to hibernate while `memfd_secret` memory exists is the
  kernel's documented behaviour and has not been tested here.
- **secmem is not a FIPS 140-validated module.** The crypto known-answer tests
  anchor to the published RFC vectors a validation would use (RFC
  8032/6979/7748/5869) and, for ML-KEM and ML-DSA, to byte-for-byte agreement
  with the standard library's FIPS 203 and FIPS 204 implementations. No CMVP
  validation has been performed and none is claimed.
- **`memfd_secret`'s close-on-exec flag is asserted structurally, not
  observed.** The descriptor exists only between the `memfd_secret` call and
  the `mmap` that maps it, and is closed before the constructor returns,
  so no test can inspect the flag from outside; the `EINVAL` fallback that
  sets it with `fcntl` is likewise unexercised on the kernels the suite has
  run on. The flag is passed at creation in `mlock_linux.go`, and that is the
  extent of the evidence.
- **That `HKDFInto`'s heap path runs Extract inside its scrub window is a code
  property, not a measured one.** The `hkdf.New` call is inside
  `secmem.ScrubErr`. The residue test measures the in-place path (SHA-2, SHA-3)
  and finds no pseudorandom key, but the heap path for other hashes is refused
  on a legacy build and not scanned, so its ordering is reviewed, not tested.
- **Argon2 is pinned to RFC 9106's §5 vectors and to `x/crypto`.** The RFC
  vectors set a secret key and associated data, which `Argon2Into` exposes
  (`golang.org/x/crypto/argon2` does not); the in-tree fork is additionally
  checked byte-for-byte against `x/crypto` on the no-K/no-X profile the
  mainstream bindings share, by a fixed table and a differential fuzz target.

## Benchmarks: what they are for, and how to report them

The benchmarks measure what the protection costs next to the unprotected code a
caller would otherwise write. They are not a comparison with other libraries.

### The cost model the benchmarks are shaped around

Four regimes, which differ by orders of magnitude:

| Regime | Bound by | Benchmarks |
|---|---|---|
| Allocation / teardown | syscalls — `mmap`, `mprotect`, `mlock`, 4× `madvise`, then at teardown the `MAP_FIXED` replace that moves the range into the destroy quarantine (Linux; the `munmap` is deferred until the region is evicted), or `munlock` + `munmap` where it is not held | `BenchmarkNewBuffer`, `BenchmarkNewEmptyBuffer`, `BenchmarkNewDestroy`, `BenchmarkScope` |
| Wipe | memory bandwidth, plus the cache-flush loop | `BenchmarkSecureWipeSlice`, `BenchmarkSecureWipe_4K`, `BenchmarkSecureWipe_64K` |
| Borrow / access | a handful of atomic operations | `BenchmarkWithBytesErr`, `BenchmarkByteAt`, `BenchmarkCopyOut`, `BenchmarkBufferRWLock_*` |
| Contention | one shared cache line — never a lock, never the data | `BenchmarkArenaBorrowParallel`, `BenchmarkArenaChurnParallel`, `BenchmarkBufferRWLock_RLockUnlock_Parallel` (run with `-cpu 1,2,4,8,16`) |

The design guidance falls straight out of that ordering: **allocate once,
borrow often.** A caller who allocates per operation pays syscall cost per
operation; that is what `SecureArena` exists to amortize
(`BenchmarkArenaAcquireRelease`), and why its free list is O(1).

### What the contention benchmarks found

`BenchmarkArenaBorrowParallel` gives each goroutine its own slot, so the only
thing the goroutines share is the arena's reader count. Measured on an Intel Core
Ultra 7 265KF on Windows, `-count=10`, with clocks not pinned (so the ratios mean
more than the nanoseconds):

| Cores | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|
| Borrow, ns | 11.6 | 42.6 | 43.6 | 50.3 | 47.8 |

The step at two cores is the cache line holding the reader count moving between
cores. It then stays flat. For linear scaling use several arenas, which share no
counter. `Acquire` and `Release` (399 ns at 16 cores) take a mutex, because they
change the free list.

With a mutex on every borrow, as the code first had it, the figure rose from
29.7 ns on one core to 180.9 ns on sixteen. `buflock.go` explains the present
design.

### Signer benchmarks

`secmem-crypto`'s signer benchmarks are deliberately paired with a stdlib
counterpart (`BenchmarkECDSASignerSignP256` next to
`BenchmarkECDSAStdlibSignP256`, and the same for RSA) because the delta *is*
the finding: it is the cost of rebuilding the key for each signature. Report the
pair, never the hardened number alone.

### Reporting rules

1. **A number without its machine is noise.** Always record CPU, kernel, and —
   critically — the CPU frequency governor and thermal state. `benchstat` over
   `-count=10` or more, not a single run.
2. **Never compare across machines.** Nothing in this repo's benchmark output
   is meaningful as a cross-box comparison, and the boxes the correctness
   suite runs on have deliberately different clock policies.
3. **Pin the clocks, or say you did not.** On DVFS-aggressive parts an
   unpinned run measures the governor, not the code.
4. **State the memlock budget.** Allocation benchmarks that exceed
   `RLIMIT_MEMLOCK` measure the failure path instead. `BenchmarkArenaAcquireRelease`
   raises it via `EnsureMemlockLimit` and skips per size when refused, which is
   the pattern to copy rather than a `b.Fatalf`.

### Not yet collected

No arm64 benchmark numbers have been recorded: the arm64 hardware available has
not been run with pinned clocks.
