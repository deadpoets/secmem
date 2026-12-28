# secmem threat model

This document says what secmem does **not** protect against. The README has the
[per-platform matrix](../README.md#the-platform-guarantee-matrix) of what it does
provide, and [protection.md](protection.md) combines the two per key type and per
attack.

## What secmem is for

secmem reduces the window and the surface in which a secret is exposed in
process memory:

- It keeps secret bytes off the Go heap, so they are not left unwiped when the
  collector frees them, and locked so they are not written to swap. On 64-bit
  Linux (amd64/arm64) with `memfd_secret` it also hides them from other readers
  of process memory.
- It wipes them deterministically on `Destroy`, with an architecture-specific
  routine the compiler cannot elide.
- It makes accidental exposure harder: `Secret` redacts itself through `fmt` /
  `json` / `slog`, guard pages trap linear overflows, and the `redact`
  subpackage scrubs log text.

## What secmem does NOT protect against — on any platform

- **Cold-boot and full-RAM capture.** If an attacker images all of physical
  memory (freeze-and-dump, DMA, a hypervisor snapshot), any software scheme is
  defeated, because the keys needed to use the secret are captured alongside
  it. The answer to this threat is hardware memory encryption (Intel TME, AMD
  SME/SEV) or a secure enclave — not a userspace library. `Seal` encrypts a
  dormant buffer, but the prekey that decrypts it is in the same RAM, so a
  complete image defeats it; it is aimed at partial and lossy reads
  ([RAMBleed](#rowhammer-and-other-dram-level-faults)), and is not a claim
  against this.

  Such an image can also hold a secret that was already destroyed. `mlock` stops
  paging, not page migration: on Linux without `memfd_secret` the kernel may move
  a locked page during memory compaction and leave the old frame unwiped until it
  is reused. The sysctl `vm.compact_unevictable_allowed=0` keeps compaction away
  from locked pages, and the boot option `init_on_free=1` makes the kernel clear
  pages when it frees them. Both are kernel settings that this project has not
  tested. Neither Windows nor macOS promises a fixed physical page.

- **A privileged (root / kernel) adversary.** On platforms without
  `memfd_secret` — everywhere except 64-bit Linux (amd64/arm64) with it [built
  in and switched
  on](linux-environments.md#is-memfd_secret-live-and-how-to-turn-it-on) — `mlock` and
  `VirtualLock` stop swapping but do **not** stop a sufficiently privileged
  process, a debugger, or the kernel from reading the pages. Where
  `memfd_secret` *is* live it removes the pages from the kernel's direct map and
  defeats the **passive** reads a privileged attacker or a crash dump relies on
  — `/proc/<pid>/mem`, `ptrace`, `process_vm_readv`, core dumps — which is
  exactly the bound the extraction proofs in [kernels.md](kernels.md) establish.
  It does **not** stop an adversary who can execute code in the kernel itself (a
  loaded module, a lockdown-off kernel): ring-0 code can still walk the owning
  process's page tables to the physical pages.

  Nor does it stop a process that is allowed to attach with `ptrace` from
  **making yours do the reading**: it can inject code or change your program's
  next instruction, and that code reads the key as your own would. Root can do
  this on most systems. (This is reasoning about how `ptrace` works, not a test
  result.) So the isolation stops a memory scraper and a core dump, not a root
  user who sets out to get this key. `HardenProcess` stops an unprivileged
  process from attaching on Linux. Against root, keep the key in an HSM or a KMS.

- **Other bus masters on a unified-memory SoC.** `mlock` and `VirtualLock`
  constrain the *CPU's* view: they keep pages off the swap device and resident.
  They say nothing about the other engines on a UMA part — the integrated GPU,
  NPU/DLA, ISP, DSP, video codec — which sit on the same physical DRAM with no
  separate VRAM to be confined to. Whether such an engine can reach a locked
  secret page is a property of the SoC's SMMU/IOMMU configuration and the
  vendor's driver stack, not of anything secmem does or can check. This is the
  normal case, not an exotic one: Tegra, Apple Silicon, Snapdragon, AMD APUs,
  and essentially every ARM SBC are unified-memory designs.

  `memfd_secret` is the only mechanism in the library that would narrow this,
  and only partly — it removes pages from the kernel's *direct map*, which is a
  CPU-side mapping, not a device-side one. Worse, the platforms where this
  matters most are disproportionately the ones where `memfd_secret` is
  unavailable: it requires the kernel to be able to split the linear map at
  page granularity, which several vendor SoC kernels disable (measured on a
  Jetson Orin Nano — see [kernels.md](kernels.md)). Read `Capabilities` and
  assume nothing.

  If your adversary model includes hostile or buggy code driving an on-die
  accelerator, a userspace memory library is not the control you want.

- **Hibernation, where `memfd_secret` is not live.** Hibernating copies RAM to
  disk, locked pages included; the operating system does the copying and does not
  ask the program first. So on the `mlock` tier, on macOS and on Windows, the
  image can contain the secret, and secmem cannot detect it. `Seal` does not help
  against someone who has the whole image, which also holds what decrypts it.
  Linux refuses to hibernate while a process holds `memfd_secret` memory, so that
  tier is covered. *Instead:* turn hibernation off, encrypt the disk it writes to,
  or have your program call `Destroy` before the machine hibernates and load the
  key again afterwards.

- **A snapshot or suspend of a virtual machine.** The host copies the guest's RAM
  without telling the guest, so nothing inside the guest can wipe first or refuse,
  and `memfd_secret` makes no difference. *Instead:* use hardware that encrypts the
  guest's memory against its host (AMD SEV-SNP, Intel TDX), or keep the key in an
  HSM or a KMS.

- **A process that ends without running its cleanup.** The wipe is code in your
  process, and it has to run. Three groups differ in what you can do:

  | How the process ends | Is anything wiped? | What to do |
  |---|---|---|
  | SIGKILL, the out-of-memory killer, power loss | No. The process gets no chance to run code | Nothing can be done inside the process |
  | A fatal runtime error (out of memory, concurrent map writes, a fault on a guard page), or a panic nothing recovers | No, apart from the deferred calls of the goroutine that panicked | Recover panics in the goroutines you start. Fatal errors cannot be recovered |
  | `os.Exit`, `log.Fatal` | No. They skip deferred calls | Call `WipeAllSecrets` first, or return an error to `main` instead |
  | SIGINT, SIGTERM | Only with `InstallTerminationWipe` | Install it |
  | SIGHUP: a terminal is closed, or an SSH session ends | No, by default | Pass `syscall.SIGHUP` to `InstallTerminationWipe`. It is not a default because many services reload their configuration on SIGHUP, and because a program started with `nohup` would then be ended by the hangup `nohup` is meant to survive |

  What remains is in RAM only. The kernel clears a page before giving it to
  another process, so other processes do not see it; until then a reader of
  physical memory could. On Linux, `memfd_secret` pages are cleared as soon as
  they are freed.

- **Secrets you copy out of the borrowing closure.** The moment plaintext lands
  in a `string`, an escaping `[]byte`, or a value logged with `%v`, it is
  outside secmem's control and subject to normal GC lifetime. Keep work inside
  `WithBytes`/`WithBytesErr`; do not retain the borrowed slice.

- **The in-use window.** A secret that is actively being used (a signing key
  mid-operation) is plaintext in memory for that time, by necessity. Protection
  is proportional to dormancy; `Seal` the buffer when it is not in use.

- **Code executing inside the process.** Nothing here defends against an
  attacker who already runs code in your address space — such code can call the
  same access methods you can. secmem raises the bar against passive exposure
  (swap, dumps, adjacent overflows, stray logs), not against in-process code
  execution. The reason is the design of every operating system secmem runs on:
  all code in a process shares one address space. *Instead:* put the key in a
  small process of its own that only signs or decrypts, or in an HSM or a KMS.

- **An oversized allocation can kill the process — availability, not
  confidentiality.** Go has no recoverable out-of-memory. When the OS refuses a
  heap allocation the runtime calls `throw`: no deferred function runs, nothing
  `recover`s it, and `WipeAllSecrets` is never reached. A library cannot make
  `make()` return an error, so the only lever is not attempting the allocation.
  secmem's containers therefore request their **locked** memory first — that one
  fails by returning an error — and keep their Go-heap bookkeeping strictly
  smaller than it, so a request too large for the machine is refused cleanly
  instead of fatally. The residue is bounded rather than eliminated: a count is
  fatal only in the band where the slab fits and the bookkeeping does not, which
  is `1 + heap/locked` wide in count — under a factor of two for every arena
  shape, because the per-slot heap cost is held below the per-slot locked cost.
  Reaching that band needs an unbounded `RLIMIT_MEMLOCK`: raise the limit to
  unlimited, as many container images do, and a large enough
  `NewArena` count can still reach the fatal path. Nothing is disclosed when it
  does — the pages were locked, excluded from dumps, and Go does not write a
  core by default — so this is a denial-of-service bound on sizes taken from an
  untrusted source, not a leak. Bound them yourself, and see
  `EnsureMemlockLimit`, which raises the ceiling this guard rests on.

- **GC timing of `runtime/secret` heap erasure.** When `Scrub` runs under
  `GOEXPERIMENT=runtimesecret`, heap allocations made inside it are erased at
  the first garbage collection after they become unreachable — not when `Scrub`
  returns. In a process that allocates little that is up to two minutes, the
  period after which the runtime forces a collection; a key whose operation
  leaves heap copies and runs even once a second therefore has one on the heap
  almost all the time. The residue test finds such copies after use on a
  runtime/secret build, and gone only once collections have run. It is not a
  synchronous guarantee; do not cite it as a compliance control.

## Rowhammer and other DRAM-level faults

Rowhammer flips bits in physical memory by hammering adjacent DRAM rows; its
read-side variant, RAMBleed, infers a neighbouring row's bits from which of
the attacker's own cells flip. Both act below every mechanism above: `mlock`,
`memfd_secret`, `PROT_NONE` and guard pages constrain virtual addresses and
the CPU's view, and say nothing about which physical rows a page's neighbours
are. Stated per shape:

- **Rowhammer used to escalate privilege** (page-table flips) ends with the
  attacker in ring 0, which is already out of scope above.

- **Rowhammer as fault injection on a dormant key is detected, not
  prevented.** `Seal` takes a keyed tag over the bytes it leaves at rest and
  `Unseal` verifies it before anything reads them; a changed bit is refused
  with `ErrIntegrity` and the buffer stays sealed. This matters because a
  flipped key is not merely a broken key: an ECDSA signature made under a
  key that differs from the real one in a known bit position reveals that
  bit of the real key, and a flipped RSA-CRT half yields the factorisation.
  The tag is HMAC-SHA-512 under a key derived from a 16 KiB prekey (next
  item), with a fresh nonce per `Seal` and the buffer's identity bound in;
  the construction is in `sealauth.go`. It covers the sealed window only. A
  flip while the buffer is unsealed — in use, or in a program that never
  seals — is not detected, and a flip in the prekey makes every sealed buffer
  unrecoverable, which is the fail-closed outcome rather than a bug. The
  canary slack is covered by the tag too. A buffer constructed with
  `WithUnauthenticatedSeal` opts out, for processes whose lock budget cannot
  spare the prekey; `Capabilities.UnauthenticatedSeal` reports it.

- **A RAMBleed read of a sealed secret gets ciphertext.** RAMBleed does not go
  through the mapping, so `PROT_NONE` does nothing against it. The mitigation is
  the one OpenSSH adopted: `Seal` encrypts the dormant bytes under a key that is
  the hash of a large prekey, so that recovering it needs every one of 131072
  bits read exactly right through a slow, lossy channel. The key itself exists
  only on the stack, inside a `Scrub` window, while `Seal` or `Unseal` runs. On
  Windows the result is then encrypted again with `CryptProtectMemory`. An
  unsealed secret has none of this, nor has a buffer constructed with
  `WithUnauthenticatedSeal` (off Windows, its sealed bytes are plaintext), nor
  a `SecureArena`, which has no `Seal`. Allocating the prekey once per process and never
  moving it is deliberate: RAMBleed placed OpenSSH's key by triggering fresh
  allocations into frames it had prepared, and a page allocated once, lazily on
  the first `Seal`, and kept for the process lifetime offers no repeated
  opening — at the price that an attacker has the process
  lifetime to read it.

- **The real fixes are below the library.** ECC and DDR5 refresh management
  for the flips; hardware memory encryption (TME, SEV), which turns a
  RAMBleed read into ciphertext bits, for the reads. Nothing here replaces
  either.

- **Nothing here is measured against Rowhammer.** CI shows that a flipped
  bit in a sealed region is refused, that a sealed region is ciphertext, and
  that the derivation leaves no key material on the heap or, on Linux,
  anywhere in the process's memory outside the locked prekey. That the
  construction resists RAMBleed rests on the OpenSSH precedent and the arithmetic
  above. No hammering experiment has been run, and none is planned.

## Stack residue: what `Scrub` reaches, and what it does not

A `SecureBuffer` governs where a secret *lives*. It says nothing about the
copies a computation makes of it — register spills, round keys, scalar
temporaries — which land on the goroutine stack. `Scrub` exists for that band.
It is the part of the library most easily over-read, so its exact reach is set
out here rather than left to the godoc.

### Why the stack specifically

Go's garbage collector is **non-moving for heap objects**: a `[]byte` on the
heap keeps one address for its whole life, so there is no hidden second copy of
it to hunt down. The goroutine *stack* is the exception — the runtime copies it
at moments your code does not choose:

- **Growth.** A goroutine starts small — 2 KiB on Linux and macOS, 8 KiB on
  Windows, and since Go 1.19 the runtime can raise the starting size toward
  the observed average. When a call needs more, `morestack`
  allocates a larger stack, copies the old one into it, and frees the old
  segment. Whatever was on that segment stays there, unwiped, until the runtime
  reuses the memory for something else.
- **Shrinking.** While scanning a goroutine, the collector may move it to a
  smaller stack (`shrinkstack`) — another copy, another abandoned segment.
- **Asynchronous preemption.** The runtime sends the thread SIGURG, and the
  handler, `runtime.asyncPreempt`, saves *all user registers* before entering
  the scheduler, at an instruction boundary nothing chose. The general-purpose
  registers go onto that goroutine's stack. The vector registers, since go1.26
  on amd64 and arm64, go to a per-P scratch buffer that the runtime copies into
  an off-heap block (see [protection.md](protection.md)); other
  architectures spill them onto the stack too. One landing
  mid-cipher-round writes live key material to the stack, or to that buffer,
  at an offset nothing tracks.

### What Scrub does about it

On entry it calls a 32 KiB assembly frame wipe, and calls the same routine
again once `fn` is finished. The entry call is not redundant: it forces any
stack growth to happen *before* `fn` writes a secret, so the second wipe is
guaranteed to run on the stack the residue is actually on rather than on a
fresh copy of it. The second call is made directly, not deferred: `fn` runs
through a helper that recovers a panic and returns, so that by the time the
wipe runs `fn`'s frames are dead stack on the panic path too (a deferred wipe
runs from the panic machinery's own frame, below the frames it is meant to
erase), and the panic is then re-raised. Reported as
`Capabilities.FrameScrub` — real assembly on amd64, arm64 and 386, a no-op stub
elsewhere.

Two limits of that, both stated in the `Scrub` godoc. The growth forced on
entry copies the caller's whole stack and abandons the old segment with the
caller's frames still on it, unwiped: whatever the *caller* held in locals
before the window is not reached. And `runtime.Goexit` inside `fn` leaves the
window without returning to it; a deferred backstop clears the registers and
wipes then, from below `fn`'s frames, so it is weaker than the normal exit.

On Linux the window additionally blocks SIGURG and SIGPROF for its duration,
under `runtime.LockOSThread` (a signal mask is a per-thread property, and an
unpinned goroutine can migrate to a thread where the mask was never set). That
removes the asynchronous register dump rather than trying to erase it after the
fact. Reported as `Capabilities.AsyncPreemptSuppressed`.

On amd64, arm64 and 386 the window also zeroes the **vector register file** —
X0–X15 at full YMM/ZMM width plus Z16–Z31 under AVX-512, V0–V31, or X0–X7 — as
the first thing that happens after `fn` returns, normal return or panic unwind alike, on
the thread that ran `fn`. Vectorised crypto keeps its working state there and
nothing in the Go runtime ever clears it. The Go ABI treats vector registers as
caller-saved scratch and does not reload them around a call, so the clear
destroys nothing live and reaches what `fn` left; that reach is *measured*, not
argued — `scrub_vecclear_test.go` plants a pattern in the registers inside a
window and reads them back zero after it, with a control that repeats the
window's exit sequence without the clear and requires the pattern to survive.
The clear needs the goroutine on the thread that holds the residue, so the
window pins it with `runtime.LockOSThread` on every platform, not only
where it masks a signal. Reported as `Capabilities.VectorRegisterClear`.

Blocking the preemption signal does **not** stall the collector: `suspendG` sets
the cooperative request (`gp.preempt`, `gp.stackguard0 = stackPreempt`) *before*
it signals, so any ordinary function call inside the window still yields. The
one shape that would hang is an unbounded loop containing no function calls at
all. Keep `fn` short and call-bearing, which the borrowing contract already asks
of it.

### What remains, and which parts are constraints rather than defects

Bounded by design, and tunable in principle:

- **A call tree deeper than the 32 KiB band** — the tail below it survives.
- **A stack relocation triggered *inside* `fn`**, if `fn` exceeds the reserved
  headroom; the exit wipe then cleans the new stack, not the abandoned one.
  A second window opened inside `fn` can do this too. Up to about 14 KiB down
  it does not, unless the outer window's caller was already more than a quarter
  of the way down its stack.

Constraints of the Go runtime, not defects in this library:

- **A secret on the stack outside a `Scrub` window** when the collector shrinks
  that stack. Inside one it does not: on amd64, arm64 and 386 the window keeps more
  than a quarter of the stack in use, which `shrinkstack` leaves alone, and the
  `runtime/secret` path has the runtime erase what it moves off. Before 0.8.3
  and 1.0.0-rc.5 the legacy window did not do this, and keys were left behind:
  see [protection.md](protection.md#a-collection-during-an-operation).
- **Cooperative preemption is unaffected.** A long window can still be
  descheduled at a call boundary and have its stack scanned, and possibly
  copied. Suppressing the signal removes the arbitrary-instruction register
  dump, not every stack copy.
- **A preemption inside a borrow callback.** `WithBytes` and the other
  borrow and copy paths clear the registers when they return, so a copy that
  finishes there leaves nothing for a later preemption to save. A preemption
  that lands while the callback is still running saves the registers as they
  are at that instant, onto the goroutine stack; only a `Scrub` window blocks
  it. Wrap code that holds a secret in registers for more than an instant — a
  loop over the bytes, a cipher — in `Scrub`.
- **Architectures other than amd64, arm64 and 386: `Scrub` erases nothing.**
  On arm, riscv64, ppc64le, s390x and the rest it runs the function and wipes
  neither the stack nor the registers. `Capabilities` reports it: `FrameScrub`,
  `VectorRegisterClear` and `GPRegisterClear` are false. `Seal` and `Unseal`
  still encrypt and check the buffer there, but they rely on the window to clean
  up after themselves, so part of the root key and of the keystream can stay in
  memory afterwards. Whoever finds a leftover keystream block can decrypt that
  block of the buffer without the prekey. `secmem-crypto` relies on the window in
  the same way. The tests never run on these architectures. Up to
  `v1.0.0-rc.6`, and in every `v0.8` release, this is also true of 386. (On `v0.8`
  there is no such keystream: outside Windows, `Seal` leaves the bytes as they are
  behind an inaccessible page.) On amd64, arm64 and 386 both register
  files are cleared after `fn` returns, each with a proof that the clear reaches
  what `fn` left.
- **A preemption that lands inside the window where it cannot be masked.** On
  Windows and Darwin the vector clear runs on the working thread, but a
  preemption before it can still copy the live register file into runtime
  buffers; the clear removes what is in the registers, not that copy. On Linux
  the signal block closes this.
- **The unwind's own register use after a panic.** When `fn` panics the clear
  runs first, but the runtime's stack walk to the next frame with defers
  (`runtime.(*unwinder).initAt`) then copies its own bookkeeping through a
  vector register before any caller code runs, so the registers are not all
  zero at the recovering frame. What they hold is the runtime's, not `fn`'s;
  the proof test measures that footprint and requires zero outside it.

Constraints of the OS:

- **A synchronous fault inside the window.** A SIGSEGV or SIGBUS makes the
  kernel write a full `ucontext` — the complete register set — to the signal
  stack. This is identical in C and is not addressable from userspace.
- **Windows cannot suppress preemption at all.** To interrupt a goroutine there,
  Go does not send a signal; it calls `SuspendThread` and rewrites the thread's
  context with `SetThreadContext`. Nothing in the process can block that. The
  saved vector registers stay in the runtime's own memory, which secmem cannot
  reach to wipe ([golang/go#81796](https://github.com/golang/go/issues/81796)
  asks for Go's own erasure, `runtime/secret`, to support Windows). *Instead:*
  keep windows short, or start the program with `GODEBUG=asyncpreemptoff=1`,
  which turns this kind of preemption off for the whole process. The same
  applies to macOS, for the reason below.

A deliberate omission:

- **Darwin has `pthread_sigmask`, but `golang.org/x/sys/unix` exposes no
  binding for it.** macOS does not support making the system call directly
  either, so secmem does not block the signal there, and `Capabilities` reports
  that. (CI runs the test suite on macOS, but not the scan of a live process's
  memory, so what a preemption leaves there has not been measured.)

## Platform-specific limits

- **`MADV_DONTDUMP` / `MADV_DONTFORK` are best-effort on Linux.** A kernel that
  does not support a flag simply does not apply it; the outcome is reported in
  `Capabilities`, never silently assumed.

- **Windows dump exclusion covers WER dumps only.**
  `WerRegisterExcludedMemoryBlock` keeps the secret out of Windows Error
  Reporting crash dumps; a debugger-driven `MiniDumpWriteDump` by another
  process still captures the pages. For a dormant secret, `Seal`
  encrypts the contents, last with a kernel-held key (`CryptProtectMemory`), so
  a dump taken while sealed contains ciphertext — but the key is in kernel RAM,
  so this is dump hardening, not cold-boot protection.

- **The guard pages, canary, destroy quarantine and `WithClosedAtRest` are
  bug-catchers, not confidentiality controls.** The guard pages and canary
  turn an accidental adjacent over/under-flow into a fault or a reported
  violation; the destroy quarantine (Linux, Windows; bounded by
  `SetQuarantineLimits`) turns a slice retained past `Destroy` into a fault
  rather than an alias of the next allocation, for as long as the region is
  held; `WithClosedAtRest` (opt-in) makes a buffer no-access between uses, so
  a stray access faults. They do nothing against an attacker who can already read
  the mapping. The seal tag is in the same class for *writes*: it reports
  that dormant bytes changed, and nothing about who read them.

- **On windows/amd64 with AMX, a *recovered* fault can corrupt the heap — a Go
  runtime bug, not a secmem one.** The runtime reserves 4 KiB below each
  goroutine stack for the OS exception frame, and on AMX-capable Xeons that
  frame is about 11.7 KiB ([golang/go#81238](https://github.com/golang/go/issues/81238),
  open; a fix is under review). secmem never recovers a fault and never arms
  `debug.SetPanicOnFault`, so it adds no such path. But its guard pages and
  `Seal` turn stray accesses into faults by design, so an application that
  arms `SetPanicOnFault` itself and then strays into one on such a host meets
  the bug there. Availability and integrity, not confidentiality; the
  measurements are in [windows.md](windows.md).

- **The insecure fallback is exactly that.** `WithInsecureFallback()` places
  secrets on the unprotected Go heap on platforms with no lockable off-heap
  memory. `Capabilities.Insecure` is then true, `Warnings()` leads with the
  exposure, and a one-time warning is logged. Use it only when you have
  accepted the risk.

## Derivation working state: Argon2

A key-derivation function's working state is key material too. Argon2's is
large — a 64 MiB matrix at the package defaults — and `golang.org/x/crypto/argon2`
leaves all of it behind: the matrix on the heap, the pre-hash H0 (one step
from the password), a scratch block on each worker goroutine's stack, and a
BLAKE2b digest whose block buffer still holds the raw password. No wrapper
reaches it: a `Scrub` window covers the goroutine it runs on, not the worker
goroutines Argon2 starts. (On a `runtimesecret` build, Go 1.27 extends the erasure
to goroutines started inside the window; Go 1.26 does not. The heap is erased only
when the collector gets to it.) `secmem-crypto` therefore runs Argon2 on an in-tree
fork of x/crypto (BSD-3; provenance in its `NOTICE`) in which every piece of
working state lives in one workspace that is wiped before the call returns,
H0 and H' are computed on the stack, and each worker runs its segment inside
a `Scrub` window of its own.

What that leaves, stated per entry point:

- **`Argon2Into` (and `Argon2IDKeyInto`, `Argon2DeriveInto`) runs on the
  heap.** The workspace is pageable, dumpable, and not registered with secmem
  for the duration of the call; it is wiped, with the cache-flushing wipe,
  before return. A crash dump or a swap-out during those tens of milliseconds
  contains it. Use `Argon2Workspace` where that window matters.
- **`Argon2Workspace` and `Argon2Pool` keep the working set in a
  `SecureBuffer`** — locked, guard-paged, dump-excluded where the platform
  allows, and registered so `WipeAllSecrets` covers it — and hold zeros
  between uses. Neither falls back to the heap: a lock budget too small for
  the workspace fails at construction. Reuse is the point; a locked 64 MiB
  mapping costs more to create and destroy than the derivation itself.
- **The caller's inputs are the caller's.** `password`, `salt`, and the
  optional secret K and associated data X arrive as plain slices and are not
  wiped by the derivation. Keep a password or pepper in a `SecureBuffer` and
  borrow it for the call.
- **The output buffer is borrowed for the whole derivation**, under the
  shared read lease: the tag is computed in place, so a concurrent reader of
  `out` sees an old or partly written value. Do not read it from another
  goroutine mid-derivation.
- **Stack residue follows the `Scrub` rules above.** On the legacy path a
  worker's registers are wiped with its frame band, but an asynchronous
  preemption's copy of them in runtime buffers is out of reach (on Linux the
  window blocks the signal; on Windows it cannot). Under
  `GOEXPERIMENT=runtimesecret` the runtime erases each worker's stack and
  registers on exit. The heap workspace is deliberately allocated outside
  any window, so it is not on the collector's erasure list: the explicit
  wipe already covers it, and a wrapper `Scrub` around the call would only
  add 64 MiB of sweep work.
- **The fork covers calls through this module only.** Another dependency in
  the same binary calling `golang.org/x/crypto/argon2` directly leaves its
  footprint exactly as before.
- **Argon2d's data-dependent access pattern is the algorithm's** (RFC 9106
  §4 scopes it to settings with no cache-timing adversary). Exposing the
  variant does not change that; `Argon2id` is the default for a reason.

## Private keys that pass through the standard library

`Ed25519Signer` signs in place: the seed never reaches the heap. RSA and
ECDSA cannot, because the standard library has no API that uses key bytes in
place. So `RSASigner` and `ECDSASigner` keep the durable key in a
`SecureBuffer` and rebuild it through the standard library for each
signature. The copies that makes are listed in each type's documentation;
on a `GOEXPERIMENT=runtimesecret` build the runtime erases them at the first
garbage collection after they become unreachable, and on every other build
the collector reclaims them without zeroing, one of them (ECDSA's cached
FIPS-form key) a GC cycle or more after the signature.

That makes the buffer worth much less than it looks: a process that signs
continuously has the key on the heap at almost every moment on a legacy build,
and on a runtime/secret build has the copies of every signature since the last
collection. Both types, and the parsers for RSA and EC key files, therefore
**refuse on a legacy build** with `ErrHeapTransients`. A caller who accepts the
residual passes `AllowHeapTransients()`, which makes the choice visible where
the key is built. The refusal happens before the key reaches the standard
library, so a refused call creates none of the copies.

`X25519Key` is not in this position. The X25519 ladder needs no heap at
all; the standard library's copies come from the `crypto/ecdh` key object
around it, so this module calls the ladder directly over the buffer and the
type is not gated.

The gate is permanent, not a placeholder: the copies are made inside the
standard library's own fips140 code, and the only fix would be forking the
ECDSA, RSA and bigmod paths into this module — thousands of lines where a
mistake leaks the key rather than failing a test. [protection.md](protection.md)
sets out what to do instead. The gate does not make these types safe to use
continuously on a runtime/secret build either — it only stops a legacy build
from using them without saying so. `HKDFInto` and `HMACInto` run
in place over SHA-2 and SHA-3, the standard library's one-shot hash calls
keeping their state on the stack, and are gated only when given another
hash. The `secmem-crypto` README lists each.

## Post-quantum posture

The `secmem-crypto` module ships `MLKEM768Key` and `MLKEM1024Key`, custody for
ML-KEM (FIPS 203) decapsulation secrets, and `MLDSASigner`, an ML-DSA (FIPS
204) signer. Be precise about what they are and are not.

- **It is memory hardening applied to a post-quantum key, not a
  post-quantum protocol.** Each ML-KEM key keeps its 64-byte seed off the
  GC heap for its lifetime and expands it per operation; it does not perform
  key agreement, negotiate parameters, or make a surrounding protocol
  quantum-resistant on its own. Nothing it derives reaches the heap: the
  expanded key, the recovered message and the hash states are on a stack that
  is wiped, and the out-of-process residue test finds none of them outside
  locked memory. The sender side, `Encapsulate768`, wipes the heap slice that
  holds both the shared key and the randomness that recovers it, and leaves
  nothing. The type's godoc states this inline, and
  [protection.md](protection.md) classifies it with every other entry point.

- **The urgent PQ threat is a transport concern secmem does not own.**
  "Harvest now, decrypt later" — recording ciphertext today to break with a
  future quantum computer — is defeated at the key-exchange layer, and Go's
  `crypto/tls` has defaulted to the `X25519MLKEM768` hybrid there (as its top
  preference) since Go 1.24. secmem-crypto hardens where a long-lived KEM
  secret *lives*; it is not a substitute for a post-quantum handshake.

- **ML-KEM and ML-DSA run on code copied from the standard library, where its
  own code leaves a secret on the heap.** `MLKEM768Key` and `MLKEM1024Key` copy
  key expansion and decapsulation and leave nothing behind on either kind of
  build. `MLDSASigner` (Go 1.27+) copies key expansion only and signs with the
  standard library's own code on a key in locked memory. The copies are pinned
  to the toolchain's source, the functions they modify included, and compared
  with its results. They are outside Go's FIPS 140-3 module: a deployment that
  needs a validated module to decapsulate must use `crypto/mlkem` directly,
  built with `GOFIPS140`. In FIPS mode everything in `secmem-crypto` that runs
  outside that module returns `ErrFIPSMode` unless given
  `AllowOutsideFIPSModule`.

## Composition

secmem is a container for secrets, not a RAM-encryption vault. Where cold boot or
a hostile host matters, combine it with hardware memory encryption or keep the
key in an HSM, a TPM or a KMS. Read `Capabilities` at startup to know which
protections your build and platform provide.
