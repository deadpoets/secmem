# secmem design

This document explains *why* secmem is built the way it is. It is the
companion to [THREAT-MODEL.md](THREAT-MODEL.md) (which says what is and
isn't defended) and [TESTING.md](TESTING.md) (which says how each claim is
proven). Here the question is: given the threat model, why these mechanisms,
in this arrangement, and what does each layer buy?

The organizing idea is that there is no single defense. A secret in memory
is exposed to swap, to crash dumps, to other processes reading your address
space, to the garbage collector copying it, to overflows in unrelated code,
and to its own persistence after you're done with it. Each of those is a
different mechanism, so secmem is a *stack* of independent protections, each
one closing a specific hole, arranged so that the failure of one does not
open another. What follows walks the stack from the allocation outward.

## Why the memory lives off the Go heap

Every other decision depends on this one. A `[]byte` from `make` lives on
the Go heap, and the runtime owns it in ways that defeat every protection
below. Go's collector is *non-moving* for heap objects — a heap slice keeps
one address for its whole life, so there is no hidden second copy to hunt
down — but it does not *zero* what it frees: when the slice becomes garbage
its bytes stay in the span, unwiped, until the allocator hands that memory
to the next object, and the collector scans it in the meantime. You cannot
lock, guard, or change the protection of the page it sits on, because the
page is shared with whatever else the allocator placed there and the runtime,
not you, decides what happens to it. And while heap objects stay put, the
copies your code makes of a heap secret do move: goroutine stacks are copied
on growth and shrink, and the abandoned segment is not wiped (see
[THREAT-MODEL.md](THREAT-MODEL.md), "Why the stack specifically").

secmem therefore allocates secret memory with `mmap` (Unix) or
`VirtualAlloc` (Windows), entirely outside the Go heap. The GC never scans
it and never recycles it; its pages hold nothing else; its address never
changes; and it is released only after secmem has zeroed it. This is what
makes wiping meaningful (there is exactly one copy, and secmem controls its
whole lifetime) and what makes every page-protection mechanism below even
possible. It is also why the public
API never hands out the backing slice by value: the borrowing methods
(`WithBytes`, `WithBytesErr`) lend it inside a closure, and the linter
(`secmem-lint`) statically rejects code that lets that slice escape — a heap
copy of the secret would defeat the entire premise, so the one way to create
one is a compile-time error rather than a runtime hope.

The cost is that constructing secure memory is a syscall, not a bump
allocation, and that on platforms with no lockable off-heap memory secmem
*refuses to run* rather than silently placing secrets on the heap — a caller
who accepts that exposure has to say so explicitly with
`WithInsecureFallback`. Refusing by default is the honest posture: a
security library that quietly degrades is worse than one that stops.

## Why the pages are locked (mlock / VirtualLock / memfd_secret)

Off-heap memory can still be swapped to disk by the kernel, and a swapped
page is a plaintext secret written to persistent storage, outliving the
process and often surviving a reboot. `mlock` (Unix) pins the pages in RAM so
they are never written to swap. `VirtualLock` (Windows) is weaker: it pins
the pages into the process's working set, but when the whole process is
swapped out its working set goes with it, locked pages included (see
[WINDOWS.md](WINDOWS.md)).

On Linux, where it is available, secmem prefers `memfd_secret` (kernel
5.14+). This is stronger than mlock in kind, not degree: the pages are
removed from the kernel's direct map, which means they are excluded from
swap *and* are unreadable through `/proc/<pid>/mem`, ptrace, and process
core dumps — even by the same user, even by root without defeating kernel
protections first. mlock keeps the secret off disk; `memfd_secret` also
hides it from other views of your own process's memory. Because it can fail
per-allocation (config-dependent), secmem probes for it and reports through
`Capabilities` exactly what a given allocation got, rather than assuming.

## Why guard pages, and why they are PROT_NONE

Each secret allocation is bracketed by two guard pages —
`[ guard | secret pages | guard ]` — that are `PROT_NONE`: address space
with no backing frames, that faults on any access. They exist because the
most common way secret memory leaks is not an attack on the secret directly
but a *buffer overflow in adjacent code* that reads or writes past its
bounds and wanders into the secret. A `PROT_NONE` guard turns "silently read
the neighbouring secret" into "immediate, attributable SIGSEGV." The guards
are never wiped and never re-protected — touching them at all is a
bug — so the region code keeps a strict distinction between "the memory you
protect" (the inner secret pages) and "the memory you unmap" (the whole
reservation including guards). On the `memfd_secret` tier the guards are part
of the one secretmem mapping, so a kernel that charges the mapping at mmap
counts them against `RLIMIT_MEMLOCK`: two extra pages per buffer. A kernel
that charges secretmem per fault does not, because the guards are never
faulted. On the mmap+mlock tier they are not locked and cost nothing.

Every page of the secret area is faulted in before a `memfd_secret`
allocation is returned. On the per-fault kernels a first touch over the
budget is a `SIGBUS`, not an error, so the charge has to be taken where a
refusal can still be returned. The touch is a one-byte `getrandom(2)` into
each page: a fault inside a syscall's copy comes back as `EFAULT`, never as a
signal. It has to be the raw syscall, because the vDSO `getrandom` writes the
buffer from user mode, and the populate interfaces (`MADV_POPULATE_WRITE`,
`mlock`) are refused on a secretmem mapping. A refused page releases the
mapping and the allocation falls through to mmap+mlock.

## Why a canary as well as guard pages

Guard pages only catch an overflow that reaches a page boundary. An overflow
that stays *within* the mapping — writing a few bytes past the secret but
still inside the secret's own pages — would not hit a guard. So the slack
between the secret and the trailing guard holds a random canary, verified at
`Destroy`/`Release`. A modified canary means some code in this process wrote
past the end of a buffer: `ErrCanaryViolation`, reported but never fatal —
the wipe always completes, and the region is then released or quarantined. This is a memory-safety assertion, a bug
report about *your* process, complementing the guard pages' coverage of the
larger overshoots.

## Why Seal / Unseal exists on top of locking

mlock and `memfd_secret` protect the secret while the process is behaving.
They do nothing about a read primitive *inside* the process — a
use-after-free, an out-of-bounds read gadget, a logging bug — that discloses
whatever memory it can reach. `Seal` addresses the long tail of idle time:
it sets the secret region to `PROT_NONE`, so while sealed a stray read
anywhere in the process *faults* on the secret instead of disclosing it, and
it encrypts the contents, so what reads the memory without going through the
mapping gets ciphertext.

The design intent is the "dormant-key pattern": a long-lived secret (an SSH
agent's key, a service's signing key) spends almost all of its life sealed,
and is unsealed only for the microseconds of an actual use, under a lock,
then resealed — including on error paths. The
[`hardened-ssh-agent`](examples/hardened-ssh-agent/) example is this pattern
carrying a real workload. Seal is explicitly *not* a defense against code
executing in the process (it can call `Unseal` itself) or cold-boot capture
(the kernel's own key is in RAM too); it shrinks the window in which a
disclosure bug can reach a plaintext secret from "always" to "the moment of
use."

### Why Seal encrypts, and with what

`PROT_NONE` is a rule about one mapping. `/proc/<pid>/mem` ignores it, a dump
ignores it, and RAMBleed never sees a mapping at all. So `Seal` also XORs the
region with a keystream, on every platform. Three choices need a reason:

- **The key is a hash of 16 KiB, derived for each use.** Encrypting a 32-byte
  key under another 32-byte key in the same process moves the target and does
  not make it harder to hit. A reader who gets bits slowly and with errors has
  to get all 131072 of the prekey's right. This is OpenSSH's answer to
  RAMBleed. It is no answer to a complete, exact image of the process, which
  holds the prekey too; on Windows `CryptProtectMemory` is applied on top for
  that case, because its key is the kernel's.
- **HMAC-SHA-512 in counter mode, not AES or ChaCha20.** The standard
  library's AES keeps its key schedule on the heap, where nothing can wipe it,
  and it exports no ChaCha20. HMAC-SHA-512 was already here for the tag, runs
  entirely on the stack, and is slower: about 0.12 ms more per seal cycle for a
  one-page buffer.
- **Never without the tag.** A flipped ciphertext bit becomes the same flipped
  plaintext bit, so `WithUnauthenticatedSeal` turns off both.

The canary slack is ciphertext as well, so a sealed buffer that is wiped by
`WipeAllSecrets` or freed by the garbage collector has no canary to check.
`Destroy` decrypts first and does check it.

### Why Seal authenticates its bytes

`PROT_NONE` stops the process reading or writing a sealed page. It does not
stop DRAM from changing underneath it: a Rowhammer flip or a soft error lands
in the physical row regardless of the mapping, and a write that races the
reseal lands before the protection does. Before this, `Unseal` handed back
whatever the page held. For a signing key that is the worst shape of fault —
a signature under a key that differs from the real one in a known bit leaks
that bit — so `Seal` now takes a keyed tag over the whole inner region as it
sits at rest and `Unseal` verifies it, in constant time, before it reads or
decrypts anything. A mismatch is `ErrIntegrity`; the buffer stays sealed, and
a later `Unseal` verifies again, so the failure is closed rather than
destructive. `Destroy` verifies too and reports, the way it reports a canary
violation, and never skips the wipe.

The tag is keyed because an unkeyed digest of a password-sized secret on the
Go heap would confirm guesses offline. The key is SHA-512 of a 16 KiB
prekey, locked once per process on the first `Seal`, recomputed on the
stack inside a `Scrub` window for every tag and never cached — the OpenSSH
key-shielding shape, shared with the cipher above. The prekey is read-only for its life
and is wiped by `WipeAllSecrets` like any other secret; a zeroed prekey
must never derive a key, so the next `Seal` allocates a fresh one and the
generation number sealed buffers carry tells one sealed under the old prekey
apart from a corrupted one. If the prekey cannot be locked, `Seal` fails; a buffer
constructed with `WithUnauthenticatedSeal` is the visible, per-buffer way
to accept page protection alone, and `Capabilities` reports it. The
construction and its costs are set out in `sealauth.go`; the fault it
catches is injected deterministically in `sealauth_test.go`, with the
opt-out as the control that reproduces the old behaviour.

### Why ReadOnly is a flag *and* a page protection

`ReadOnly` sets the region to `PROT_READ`, so a stray *write* through a
retained pointer faults rather than corrupting the secret. But a write
through the library's own mutating methods (`CopyIn`, `SetByteAt`,
`Truncate`, `ReadFrom`) would also hit that `PROT_READ` page and fault the
process — which contradicts the library's rule that *misuse of its methods
returns an error, never crashes*. So read-only is tracked as a struct flag as
well: the mutating methods check it and return `ErrReadOnly` at the API
boundary, and the page protection is the backstop for raw-pointer writes that
bypass the methods. Two layers for one property, because they cover different
bypasses. The one write the flag cannot intercept is a write through the
slice a borrow hands out (`WithBytes`): the accessor cannot know what the
closure will do, so that write reaches the page and faults — the documented
exception, see PITFALLS.md §5.

Because the flag is the source of truth, it is preserved across a seal cycle:
`Seal` lifts the `PROT_READ` protection for the moment it must write (it
encrypts in place), and `Unseal` re-applies it — so a
read-only buffer that spends hours sealed is still read-only when it wakes,
and the physical page protection always matches the flag.

This split was added after `FuzzBufferLifecycle` drove the buffer through
arbitrary operation sequences and found that the page protection existed but
the flag did not, so a mutating method wrote to `PROT_READ` and *faulted*
instead of refusing. The same gap hid two siblings the first patch missed:
`ReadFrom` had the identical fault (the fuzzer's own opcode set had omitted
it), and `Seal`-while-read-only failed on Windows. All three are now pinned
by the fuzzer and the named regression tests in
[`securebuf_readonly_test.go`](securebuf_readonly_test.go).

## Why the wipe is architecture assembly with a cache flush

Zeroing a secret in Go is deceptively hard: a plain loop that writes zeros
and never reads them back is "dead" by the compiler's analysis and can be
optimized away entirely, leaving the secret intact. secmem's wipe is
hand-written assembly on amd64 and arm64 — `REP STOSB` bracketed by fences
on amd64, a fenced store loop on arm64 — which the compiler cannot see into
and so cannot elide, followed by a cache-line flush (`CLFLUSH`/`CLFLUSHOPT`
on amd64, `DC CIVAC` on arm64).

The flush deserves a precise statement of what it buys, because it is less
than "the zeros become real". CPU caches are coherent: from the moment the
stores retire, every load on every core — an attacker's included — sees
zeros, flushed or not. A dirty line is not a window in which software can
still read the old bytes. What the flush changes is *when the zeros reach
DRAM*: until they do, the physical cells still hold the secret, and that is
visible only to something that reads memory without going through the cache
hierarchy — a DMA-capable device, or a cold-boot capture of the modules.
[THREAT-MODEL.md](THREAT-MODEL.md) puts full-RAM capture out of scope (no
userspace scheme survives it), so the flush is defence in depth against a
threat the model does not otherwise cover, bought for a few hundred cycles
per page. On platforms without the assembly path, the wipe falls back to a
barriered store loop — still correct against elision, just without the flush
— and `Capabilities` reports `FlushedWipe: false` so the caller knows which
they got. The wipe runs on `Destroy`, and again from the janitor's paths as a
backstop.

## Why there is a janitor, and a termination-wipe

A secret that is not wiped when the program ends persists in RAM until those
pages are recycled, which may be long after exit and across process
boundaries. secmem registers every secure allocation with an internal
"janitor" so that (a) a buffer dropped without `Destroy` is still wiped via
a `runtime.AddCleanup` finalizer, and (b) `InstallTerminationWipe` can wipe
all registered buffers from a signal handler if the process is killed by
SIGINT/SIGTERM before orderly shutdown. Explicit `Destroy` remains the
correct path — the janitor is the backstop for the paths where it didn't
happen, so a crash or a forgotten cleanup degrades to "wiped late" rather
than "not wiped." The wipe path always makes the region writable first (a
sealed or read-only region must be `mprotect`-ed back to RW before it can be
zeroed), which is why `Destroy` works correctly on sealed and read-only
buffers without the caller having to restore them.

## Why redaction is a separate, always-on layer

The channel through which in-memory secrets most often actually escape is
not an attacker reading RAM — it is the program logging the wrong variable.
So the types answer the interfaces that `fmt`, `encoding/json`, and
`log/slog` dispatch on with a fixed `[REDACTED]` sentinel. `Secret`
implements `String`, `GoString`, `MarshalText`, `MarshalJSON` and
`LogValue`; `SecureBuffer` (and `SecureArena`, `ArenaSlot`) implement
`String`, `GoString`, `Format` and `LogValue`, and having no exported fields
encode as `{}` under `encoding/json`. So the default, laziest thing a
developer can do (`log.Printf("%v", secret)`) is already safe. `Secret`'s
`MarshalJSON` deliberately *redacts* rather than *erroring*: a caller who
ignores the error still cannot leak. The separate [`redact`](redact/) package extends
this to arbitrary log output with a `slog.Handler` that sanitizes
credential-shaped and high-entropy strings, so even a future logging bug on
a plain string is filtered. Types that secmem does *not* implement an
encoder for (e.g. `gob`) are safe by construction: the plaintext is not held
in any exported, reflection-reachable field.

## Why the platform story is explicit rather than uniform

secmem could present a single uniform API that silently does less on weaker
platforms. It deliberately does not. The guarantees genuinely differ —
`memfd_secret` is Linux-only, the cache-flush wipe is amd64/arm64 only,
Windows substitutes `CryptProtectMemory` sealing and WER dump exclusion for
the Linux allocation-time protections — and hiding that difference would be
the security-theatre failure mode this library exists to avoid. So
`Capabilities` / `Probe()` reports, per allocation, exactly which
protections took effect, `Warnings()` names what is missing, and the honest
platform matrix in the [README](README.md) is part of the contract. A
reviewer should be able to see precisely what a given deployment gets, and
the code makes that inspectable rather than asking for trust.

## The stack, in one view

```
                         defends against            mechanism
  ────────────────────── ────────────────────────── ──────────────────────────
  off the Go heap        GC scan, unzeroed free,     mmap / VirtualAlloc
                         no lock/guard/protect
  page locking           swap-to-disk                mlock / VirtualLock
  kernel isolation       /proc/pid/mem, ptrace,      memfd_secret (Linux 5.14+)
                         core dumps
  dump exclusion         crash/WER dumps             MADV_DONTDUMP / WER exclude
  guard pages            overflow into the secret    PROT_NONE brackets
  canary                 intra-mapping overflow      random slack + verify
  Seal (idle)            in-process read primitives  PROT_NONE + CryptProtectMem
  Seal tag               bit flips while dormant     HMAC-SHA-512, 16 KiB prekey
                         (Rowhammer, soft error)     verified before Unseal
  ReadOnly               stray writes                PROT_READ + API flag
  wipe                   remanence in RAM            asm zero + cache flush
                         (flush: DRAM, vs DMA/cold
                         boot — out of scope, depth)
  Scrub vector clear     residue in XMM/YMM/ZMM, V   VZEROALL+VPXORQ / VEOR after fn
  Scrub GP clear         residue in scalar registers zero caller-clobbered GPRs
                         (saved by async preemption) after fn (amd64/arm64)
  closed at rest         stray reads/writes between  no-access except while in
                         uses (opt-in)               use; WithClosedAtRest
  destroy quarantine     slice kept past Destroy     range held no-access, FIFO
                         aliasing the next buffer    (Linux, Windows; bounded by
                                                     SetQuarantineLimits)
  janitor + term-wipe    unwiped-on-exit/crash       finalizer + signal handler
  redaction              logging the secret          Stringer/Marshaler sentinels
  refuse-by-default      silent heap fallback        ErrNoSecureMemory
  static borrow check    heap copy of the secret     secmem-lint (compile-time)
```

Each row is independent: defeating one does not defeat its neighbours, and
each degrades to a reported weaker state rather than a silent one. That
arrangement — many small, honest, independently-verified guarantees rather
than one big claim — is the whole design.
