# Adopting secmem in an existing service

secmem protects what you put in it. Adopting it means deciding what that is,
finding every place a secret enters or leaves the process, and sizing the
locked-memory budget so that no allocation is refused in production. This guide
covers those steps, then the startup order and the CI checks. Read the
[threat model](threat-model.md) first: it says what secmem does and does not
defend against. The function names are those of `v1.0.0-rc.6`; `v0.8` [differs in some
places](upgrading-to-v1.md).

## 1. Inventory the secrets

List every value whose disclosure is the incident. For each, record where it
comes from, where it goes, how long it must live, and how big it is:

| Secret | Ingress | Egress | Lifetime | Size |
|---|---|---|---|---|
| API token for the payments provider | secret manager, JSON over HTTPS | `Authorization` header, one request at a time | process | 40 B |
| Database password | environment variable | driver's connect string, once | until connected | 32 B |
| Service signing key (Ed25519) | key file on disk, passphrase-protected | never; signatures only | process | 32 B seed |
| Session keys | derived (HKDF) per session | never; AEAD via `WithAESGCM` per use, plaintext via `OpenInto`/`SealFrom` | minutes | 32 B × sessions |
| User password, during login | HTTP form body | Argon2, once | milliseconds | ≤ 128 B |

Look for the secret that arrives inside a larger document (a JSON response, a
YAML config), the one that is derived in three places, and the one a debug
handler logs. Sizes matter for the budget in section 4; lifetimes decide what
should be sealed when idle.

Two sources deserve a note of their own:

- **Environment variables.** `os.Getenv` returns a string, which can never be
  wiped, and the environment block itself stays in process memory for the
  life of the process, readable by anything that can read the process. Copy
  the value into a buffer at startup and treat the block as a residual you
  have written down, or move the secret to a file, an inherited descriptor,
  or a secret manager.
- **Documents.** A secret inside a decoded JSON or YAML document lands on the
  heap as a string unless the field's type puts it somewhere else. That is
  [pitfall 9](pitfalls.md#9-leaving-a-secret-inside-a-decoded-document).

## 2. Classify each secret: INTERNAL or EXTERNAL

**INTERNAL**: only this process ever needs the plaintext. Signing keys, session
keys, derived encryption and MAC keys, the seed of a key-exchange private
scalar. The goal is that the plaintext never exists outside a `SecureBuffer`
from ingress to `Destroy`. For most such keys that is achievable, because the
operation can run in place: `Ed25519Signer` signs from the buffer, `X25519Key`
agrees keys from it, `WithAESGCM` lends an AEAD built from it and wipes the
schedule after, `OpenInto` and `SealFrom` decrypt into it and encrypt from it,
and the `*Into` KDFs derive into it. `Seal` the buffer whenever the key is
dormant; protection is proportional to dormancy.

For a long-lived, high-value key that is used rarely (a CA key, a master key),
`WithClosedAtRest` closes the page automatically: the buffer is no-access except
during a borrow. Unlike `Seal` it does not encrypt. It is opt-in and stays that
way, because each borrow then costs about 2 µs instead of about 13 ns, which is
invisible under an RSA signature and several times the cost of a short HMAC. Do
not put it on per-request or per-session keys. On Windows use `Seal` for a
dormant key instead: a closed-at-rest page there is not locked and holds
plaintext, where a sealed one holds ciphertext ([windows.md](windows.md)).

[protection.md](protection.md) lists, per key type, how far this holds and
what stays open.

If you need CNSA 2.0, plan for ML-DSA-87 and ML-KEM-1024 in place of Ed25519 and
X25519, and SHA-384 for HKDF. [cnsa.md](cnsa.md) says more, and shows how
`secmem-lint -cnsa20` finds the calls to change.

RSA and ECDSA keys are the exception. The standard library has no in-place API
for them, so `RSASigner` and `ECDSASigner` keep the durable key in the buffer
but copy it through the heap on every signature, and on a build without
`GOEXPERIMENT=runtimesecret` nothing erases those copies. There the constructors
and the parsers refuse such keys with `ErrHeapTransients` unless you pass
`AllowHeapTransients()`. Decide per key: an Ed25519 or X25519 key is INTERNAL in
the full sense; an RSA or ECDSA key used continuously has a copy on the heap
almost all the time, with the experiment too, and belongs in your residuals
list. ML-KEM and ML-DSA keys leave no such copies and are never refused.

**EXTERNAL**: the plaintext has to leave the process in the clear. A bearer
token in a request header, a passphrase the user types, a key file written
to disk, a password handed to a database driver, a secret passed to a child
process. A copy at the boundary is unavoidable, so the goal changes: one copy
per crossing, as short-lived as the crossing allows, built inside a `Scrub`
window and wiped after, and a written residual for whatever the helper cannot
reach. `httpauth` is the model: it holds no string between requests,
wipes the scratch the header was assembled from, and its package doc says what
is left. `net/http` keeps copies of the header on a pooled connection, over
HTTP/2 possibly for as long as the connection lives, and `Destroy` on the token
does not reach them. That is the residual to write down.

A secret can be both in sequence. The database password is EXTERNAL at
connect time and should be gone afterwards; the driver's own copy is a
residual to record.

The classification is not a judgement about importance. It decides which
question you ask of each secret: "does the plaintext ever leave the buffer?"
for INTERNAL, and "how many copies exist per crossing, and for how long?" for
EXTERNAL.

## 3. Draw the boundary map

For every secret, list each crossing and the helper that handles it. The
crossings this repository has a helper for:

| Crossing | Helper |
|---|---|
| File or stream into a buffer | `NewBufferFromReaderExact` for a known length (from `v1.0.0-rc.7` on); `NewBufferFromReader`, `SecureBuffer.ReadFrom` |
| Key file into a signer | `ParsePrivateKey`, `ParsePrivateKeyWithPassphrase`; RSA and EC key files need `AllowHeapTransients()` on a build without `GOEXPERIMENT=runtimesecret`, and opting in is a residual to record |
| ML-KEM key file into a key | `ParseDecapsulationKey`, `ParseDecapsulationKeyWithPassphrase` |
| X25519 key file into a key | `ParseX25519Key`, `ParseX25519KeyWithPassphrase` |
| Terminal or form input that arrives as `[]byte` | `NewBuffer`, which wipes its input |
| Decoded document field | a `json.Unmarshaler` on the field type; see pitfall 9 |
| Password into a key | `Argon2Into` and the other `*Into` KDFs; `Argon2Workspace` for the working state; `BcryptPBKDFInto` only where a format names bcrypt_pbkdf |
| Buffer into an HTTP header | `httpauth` |
| Buffer into a key file | `MarshalOpenSSHPrivateKey`, `MarshalOpenSSHPrivateKeyWithPassphrase`, `…WithPassphraseParams`; `MarshalPKCS8PrivateKey`, `MarshalPKCS8PrivateKeyWithPassphrase`, `…WithPassphraseParams` for scrypt |
| Buffer into a socket or file | `SecureBuffer.WriteTo`, on the raw writer; a `bufio.Writer` in between keeps a copy |
| Buffer into a log | never. `Secret` redacts itself; `redact` is the backstop for text that was assembled anyway |

Every crossing without a row here is a plain `string` or `[]byte` crossing.
Some are unavoidable: a driver that takes a DSN string, a child process that
reads an environment variable, a library that caches the key it was given.
Those go into your own threat model as named residuals, with the lifetime of
the copy stated.

Two shapes to look for on the map:

- **A secret that crosses in both directions.** A key parsed from a file and
  later exported again should never round-trip through a `[]byte`; the
  ingress and egress helpers both work in place, and the buffer is the only
  copy in between.
- **A helper that is not in a window.** The `secmem-crypto` rows (the key
  file parsers, the `*Into` KDFs and the Argon2 workspace, the OpenSSH
  marshallers) and `httpauth`'s header build run inside `Scrub` or `ScrubErr`
  already. The core's copy helpers do not: `NewBuffer`,
  `NewBufferFromReader`, `NewBufferFromReaderExact`, `SecureBuffer.ReadFrom` and
  `WriteTo` clear the registers when they return and open no window, so a
  preemption that lands during the copy can still save secret-bearing registers to the goroutine
  stack, and `ReadFrom` and `WriteTo` (and so both `NewBufferFromReader` forms) stage
  the bytes in a heap slice that is wiped before they return. Where that
  matters, wrap the call in a window of your own when the source or sink
  cannot stall (a regular file, not a pipe or a socket); blocking I/O inside
  a window pins the thread and holds the preemption signal blocked for as
  long as it takes, so for a network peer record the residual instead. If
  you write a crossing of your own, the window is likewise yours to open,
  and the constraints in the `Scrub` doc apply: no goroutines, no writes to
  globals or caches
  ([pitfall 10](pitfalls.md#10-writing-to-globals-or-caches-inside-a-scrub-window)).

## 4. Size the locked-memory budget

Every container here locks its pages, and the budget for locked pages is
finite: `RLIMIT_MEMLOCK` on Linux and macOS, the minimum working set on
Windows. An allocation past the limit fails with the platform's error. Compute
the peak and set the budget at startup.

```
budget  ≥  Σ over buffers      pageround(len)
         + Σ over arenas       count × (slotSize + 16)
         + Σ over workspaces   Argon2Workspace.Size()
         + 16 KiB, if anything is sealed
         + transients
         + headroom
         + 2 pages per buffer, arena and workspace   (Linux, memfd_secret live,
                                                      kernel charges at mmap)
```

where:

- **`pageround(len)`** is `len` rounded up to a whole page. A `SecureBuffer`
  locks the pages holding the secret. On Linux with `memfd_secret` live, add
  two pages per buffer unless the kernel is known to charge secretmem per
  fault: the guard pages are part of the secretmem mapping,
  and a kernel that charges at mmap charges the whole mapping. They have no
  backing frames, but they count against the limit. A kernel with
  "mm/secretmem: properly account locked pages" (mainline since September
  2026, backported to stable kernels as a security fix) charges a page when it
  is first faulted, and the guards never are. It also counts the
  `memfd_secret` budget per user, across every process of the uid, and
  `CAP_IPC_LOCK` does not lift it. On every other tier the guards cost no
  budget, and a buffer built with `WithoutMemfdSecret` takes the mmap+mlock
  tier, so it does not pay them. That option is required anyway for a buffer
  handed to a kernel path that pins user pages (`O_DIRECT`, io_uring
  registered buffers, `vmsplice`, `process_vm_readv`), which refuses
  secretmem memory with `EFAULT`. The rounding is what dominates for small secrets. A 40-byte token
  costs a full page, 4 KiB on x86-64 and on most arm64 kernels, 16 KiB or
  64 KiB on some; read `os.Getpagesize()` on the target rather than assuming.
  The ceiling is therefore `limit / pagesize` small buffers on mmap+mlock and
  `limit / (3 × pagesize)` on `memfd_secret` charged at mmap: with the 8 MiB systemd default
  that is 2048 or about 680 buffers at 4 KiB pages, and 128 or about 42 at
  64 KiB. Near the ceiling, an allocation that no longer fits the
  `memfd_secret` charge falls back to mmap+mlock, which `Capabilities`
  reports.
- **Arenas** cost `slotSize + 16` locked bytes per slot as one mapping, plus
  16 bytes of ordinary heap per slot for the index. Many same-sized secrets
  belong in an arena: 500 session keys cost 24 KB locked in an arena of
  32-byte slots and 2 MiB as separate buffers.
- **`Argon2Workspace.Size()`** is a little over the cost parameter's memory:
  the matrix in KiB, plus about 3 KiB per thread of lane scratch, plus a few
  KiB fixed. A pool costs that times its size. At the package default of
  64 MiB a single workspace exceeds the systemd default on its own, and
  `Argon2Into` without a workspace uses the heap for its working state, not
  the budget.
- **The 16 KiB** is the prekey that `Seal` encrypts and authenticates under. It
  is one buffer for the whole process, locked at the first `Seal` and kept, so it
  pays the two guard pages like any other. If it cannot be locked, `Seal` fails.
  Buffers built with `WithUnauthenticatedSeal` do not use it.
- **Transients** are the buffers helpers allocate for one call. The
  passphrase paths of `ParsePrivateKeyWithPassphrase`,
  `ParseDecapsulationKeyWithPassphrase`, `ParseX25519KeyWithPassphrase`,
  `MarshalOpenSSHPrivateKeyWithPassphrase` (and its `Params` form) and
  `MarshalPKCS8PrivateKeyWithPassphrase` take a
  scratch of a couple of pages plus the decoded key (for a PKCS#8 PBES2 file
  under PBKDF2, one page: the PBKDF2 region is under 1 KiB); `BcryptPBKDFInto`
  takes a workspace of a little over 4 KiB, which is two 4 KiB pages; the
  parsers allocate the decoded file and the key they return. The [table
  below](#locked-memory-per-call) has the measured numbers. Multiply by the peak
  number of concurrent calls.
- **A scrypt PBES2 file is the exception among the transients.** The file
  names its own memory, and the call that opens it locks all of it for its
  duration: 128·r·(N + 2·p + 2) bytes, which is 16 MiB for what
  `openssl pkcs8 -scrypt` writes by default and at most `MaxScryptMemory`
  (64 MiB) for any file it will open. Even the default is twice the 8 MiB
  systemd default and far over Windows' default quota, so a process that
  opens such files raises the budget first; without it the call fails at
  the allocation, with the platform's error, and does not report a wrong
  passphrase. If the files come from outside, budget for the cap rather
  than for the default, times the parses that can run at once. Writing one
  with `PKCS8Scrypt` takes a little over 16 MiB in the same way, and fails
  rather than use PBKDF2 when it cannot have them.
- **Headroom.** A quarter over the computed peak is a reasonable default; the
  cost of being generous is locked RAM that is otherwise idle, the cost of
  being exact is an allocation failure under load.

A worked example, for the inventory above on 4 KiB pages: three tokens and one
signing key are four pages (16 KiB); 500 session keys in an arena are 24 KB,
rounded to 6 pages; sealing the signing key adds 16 KiB; a pool of four Argon2
workspaces at 64 MiB is a little over 256 MiB. The peak is about 257 MiB before
transients, so `EnsureMemlockLimit(320 << 20)` at startup covers it with room.

Then set it:

- Call `EnsureMemlockLimit(budget)` once, before the first allocation. It
  returns the value achieved together with a non-nil error when the request
  could not be met; treat that error as a deployment error, not a warning,
  because the alternative is a wrapped `mlock` or `VirtualLock` error from
  whichever allocation first crosses the line. That error matches
  `ErrLockBudget` (from `v1.0.0-rc.7` on), so `errors.Is` tells "raise the budget, or
  hold fewer secrets" from other failures. The first `Seal` can return it too, and on
  Windows `Unseal` and any use of a `WithClosedAtRest` buffer. (`ErrNoSecureMemory` is a
  different condition: a platform with no lockable memory at all.)
- On Linux, raising the soft limit up to the hard limit needs no privilege.
  Raising the hard limit needs `CAP_SYS_RESOURCE`, or the deployment sets it:
  `LimitMEMLOCK=` in a systemd unit, `--ulimit memlock=` for a container. When the
  two limits are the same, the error says so (from `v1.0.0-rc.7` on). A
  root process or any `CAP_IPC_LOCK` holder bypasses the limit entirely, at
  which point the budget is physical memory and any count taken from an
  untrusted source must be bounded by you, as the threat model's
  availability entry explains.
- On Windows, the budget is the process minimum working set and the default
  is small enough that a 1 MiB buffer was refused on a stock workstation.
  `EnsureMemlockLimit` raises it and reports what it got.

[linux-environments.md](linux-environments.md) records the measured behaviour under root,
non-root and containers.

### Locked memory per call

Buffers and locked bytes that each call holds at its peak, and what stays locked for
the value it returns. Measured in December 2026 on Windows with 4 KiB pages, by
counting in the allocator, one call at a time. With larger pages, every buffer that
fits in one page costs one of those. On Linux with `memfd_secret`, add two pages for
each buffer where the kernel charges at mmap, as above.

An ML-DSA key is much larger than the others. It locks 96 KiB: 92 for the expanded key
and 4 for the seed. With guard pages charged it takes 112 KiB. So a limit of 64 KiB, which
some containers have, cannot hold one, whether or not guard pages are charged. Measure or
raise the limit before you move such a program from Ed25519 to ML-DSA.

| Call | Peak during the call | Stays locked |
|---|---|---|
| `NewBuffer`, `NewSecret`, up to one page | 1 buffer, 4 KiB | the same |
| `NewBufferFromReader(r, size)` | 1 buffer of `size`, rounded up to pages | the same, however few bytes were read |
| `NewArena(32, 500)` | 1 region, 24 KiB | the same |
| The first `Seal` in the process | 1 buffer, 16 KiB | the same, until the process ends |
| `GenerateEd25519Signer`, `GenerateX25519Key`, `GenerateMLKEM768Key`, `GenerateMLKEM1024Key`, `GenerateECDSASigner`, `GenerateRSASigner` | 1 buffer, 4 KiB | the same |
| `NewEd25519Signer`, `NewX25519Key`, `NewMLKEM1024Key` | nothing more than the buffer you pass | that buffer |
| `GenerateMLDSASigner`, `NewMLDSASigner`, every parameter set | 2 buffers, 96 KiB, with the seed's | the same |
| `ParsePrivateKey`: Ed25519 and ECDSA in every format, RSA in OpenSSH format; `ParseX25519Key`; `ParseDecapsulationKey` | 2 buffers, 8 KiB | 1 buffer, 4 KiB |
| `ParsePrivateKey`: RSA in PKCS#1 or PKCS#8 | 1 buffer, 4 KiB: the signer keeps the decoded file | the same |
| `ParsePrivateKey`: ML-DSA | 3 buffers, 100 KiB; 104 KiB for a file that also has the expanded key, in ML-DSA-65 and -87 | 2 buffers, 96 KiB |
| With a passphrase, OpenSSH | 3 buffers, 16 KiB | 1 buffer, 4 KiB |
| With a passphrase, PKCS#8 with PBKDF2 | 3 buffers, 12 KiB; ML-DSA 100 KiB | 1 buffer, 4 KiB; ML-DSA 2 buffers, 96 KiB |
| With a passphrase, PKCS#8 with scrypt at openssl's defaults | 3 buffers, a little over 16 MiB | as with PBKDF2 |
| `MarshalPKCS8PrivateKey`, also with a passphrase under PBKDF2; `MarshalOpenSSHPrivateKey` | 2 buffers, 8 KiB | 1 buffer, 4 KiB: the file |
| `MarshalOpenSSHPrivateKeyWithPassphrase` | 2 buffers, 12 KiB | 1 buffer, 4 KiB |
| `MarshalPKCS8PrivateKeyWithPassphraseParams` with `PKCS8Scrypt` | 2 buffers, a little over 16 MiB | 1 buffer, 4 KiB |
| `SharedSecret`, `Decapsulate`, `Encapsulate1024`, `GenerateDicewarePassphrase` | 1 buffer, 4 KiB: the result | the same |
| `Sign` on an Ed25519 or ML-DSA key, `WithAESGCM`, `Argon2Into`, `httpauth.NewBearer` | none | none |
| `HMACInto`, `HKDFInto` | none; 1 buffer, 8 KiB, with 4 KiB of input | none |
| `BcryptPBKDFInto` | 1 buffer, 8 KiB | none |
| `NewArgon2Workspace` with the default 64 MiB | 1 buffer, 64 MiB and 16 KiB | the same, for each workspace in an `Argon2Pool` |

## 5. Startup and shutdown order

Before the first secret exists:

1. `HardenProcess` and `DisableCoreDumps`, so the process is non-dumpable
   before there is anything to dump. Call both: on a Linux host whose
   `core_pattern` pipes dumps to a program (systemd-coredump, apport) the
   kernel ignores the `RLIMIT_CORE=0` that `DisableCoreDumps` sets, and only
   `HardenProcess` stops the dump. Check the level `HardenProcess` returns
   rather than assuming it: a cgo binary does not get `HardenNoNewPriv`. An error
   does not mean that nothing was applied: every step is tried, and the level has
   the ones that worked (before `v1.0.0-rc.7` it stops at the first failure). On
   macOS nothing is applied, and it returns an error wrapping
   `errors.ErrUnsupported` (up to `v1.0.0-rc.6`, and in every `v0.8`, a nil error).
2. `EnsureMemlockLimit` with the budget from section 4.
3. `Probe`, and log its `Warnings` (they contain no secrets). Decide in advance
   which capabilities your deployment requires and refuse to start without them,
   rather than discovering at incident time that `memfd_secret` was never
   available on that kernel. Check `ProbeErr` first (`v1.0.0-rc.3` and later):
   when it is set the probe allocation was refused, no constructor will succeed
   either, and the other fields describe nothing.
4. `InstallTerminationWipe`, so SIGINT and SIGTERM wipe every registered buffer.
   **Not in a server that finishes its running requests on SIGTERM.** The wipe
   happens at the signal, and those requests still need the keys: see
   [below](#a-server-that-drains-its-requests).
   In a program that runs in a terminal and does not reload on SIGHUP, name
   `syscall.SIGHUP` too, or closing the terminal ends it without a wipe.
   SIGKILL, the OOM killer, `os.Exit`, `log.Fatal` and a crash do not ([pitfall
   4](pitfalls.md#4-forgetting-to-destroy-or-destroying-at-the-wrong-time)).

Turn off hibernation on a machine that holds secrets you care about: it writes
RAM to disk, locked pages included. See
[threat-model.md](threat-model.md#what-secmem-does-not-protect-against--on-any-platform).

Then load the secrets, in the order the boundary map says: file into buffer,
document field into buffer, password into key. On shutdown, `Destroy` each
buffer as its owner finishes with it; `WipeAllSecrets` is the last resort for
whatever is still registered, not the plan.

Some keys have no clear owner: a signer inside a `tls.Config` that a connection pool
holds, for example. Such a key is wiped and released by the garbage collector some
time after nothing refers to it any more. A key that is still in use when the process
ends is not. `WipeAllSecrets` at the end of the shutdown covers those.

### A server that drains its requests

Handle the signal yourself, and wipe after the last request:

```go
ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
defer stop()
go func() {
    if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
        log.Print(err)
        stop() // not log.Fatal, which would skip the wipe
    }
}()
<-ctx.Done()

drain, cancel := context.WithTimeout(context.Background(), 20*time.Second)
defer cancel()
if err := srv.Shutdown(drain); err != nil {
    log.Print(err)
}

// WipeAllSecrets waits for a borrow that is still running. Do not wait for ever.
wiped := make(chan error, 1) // buffered: nobody receives after the timeout
go func() { wiped <- secmem.WipeAllSecrets() }()
select {
case err := <-wiped:
    if err != nil {
        log.Print(err) // a secret was not wiped, or something wrote past a buffer
    }
case <-time.After(5 * time.Second):
    log.Print("some secrets were still in use and were not wiped")
}
```

Give the whole sequence less time than your supervisor waits before it sends
SIGKILL, which wipes nothing.

### A key that must be in `memfd_secret` memory

`Probe` tells you at startup that `memfd_secret` works. A single allocation can still get
the weaker `mmap` and `mlock` memory, without an error, when the lock budget for secret
memory is used up. If your program must not hold a key there, check the empty buffer
before the key goes in:

```go
defer secmem.SecureWipe(raw) // CopyIn does not wipe its input
key, err := secmem.NewEmptyBuffer(len(raw))
if err != nil {
    return err
}
if !key.Capabilities().MemfdSecret {
    _ = key.Destroy()
    return errors.New("no memfd_secret memory for the key")
}
if _, err := key.CopyIn(raw, 0); err != nil {
    _ = key.Destroy()
    return err
}
```

`NewBuffer`, `NewSecret` and the parsers of `secmem-crypto` allocate and fill the buffer
in one call, so with them you can check only when the key is already there.

## 6. Keep it true in CI

- Run `secmem-lint` as a vet tool, pinned in your `go.mod` with
  `go get -tool` ([how](https://github.com/deadpoets/secmem/blob/main/secmem-lint/README.md#install)). It finds the common ways a borrowed slice
  escapes its closure, a mistake with no visible symptom, and flags every
  `ExposeString` call, so each heap string copy of a secret is a reviewed
  `//secmem:allow reason` line (`secmem-lint` v0.9.0 or later).
- Run the test suite once with a small lock budget (`ulimit -l 64` on Linux)
  to see the fail-closed path exercised, and once with the production budget.
- Keep the residual list from section 3 in your own threat model and revisit
  it whenever a new crossing is added. A new integration that takes the
  secret as a `string` is a new residual, and the review is where it gets
  written down.
