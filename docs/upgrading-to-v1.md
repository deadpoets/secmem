# Upgrading from v0.8 to v1

This page is for a program that uses `github.com/deadpoets/secmem`, `redact` or
`httpauth` at `v0.8.5` and moves to `v1`. The import paths stay the same, so once
`v1.0.0` is released, `go get -u` moves a `v0.8` program to it.

First come the changes that the compiler does not show you, then the ones that it
does. What `v1` promises from then on is in the
[README](../README.md#what-version-1-promises).

## Changes the compiler does not show

### `NewBufferFromReader` lost its count

It returned a byte count, and that count was the only sign of a source that was too
short: the buffer always had the full size, with zeros after the input. Now it returns
only the buffer and an error, and the buffer's `Len` is the number of bytes read.

The compiler makes you remove the count. **If you stop there, a 20-byte file becomes a
20-byte key, without an error.** For a secret of a known length, write:

```go
key, err := secmem.NewBufferFromReaderExact(f, 32) // anything but 32 bytes is an error
```

For one of any length, look at `Len`:

```go
buf, err := secmem.NewBufferFromReader(f, maxLen+1)
if err != nil {
    return err
}
if buf.Len() < minLen || buf.Len() > maxLen {
    _ = buf.Destroy()
    return errors.New("secret has the wrong length")
}
```

Input that is too long is still cut without an error, which is why the example asks for
one byte more: see [pitfall 13](pitfalls.md#13-reading-a-secret-into-a-buffer-that-is-too-small).
`NewBufferFromReaderExact` waits for the end of the source, so it does not suit a pipe
that stays open.

### `CopyIn` refuses input that does not fit

It stored the part that fitted and returned a nil error. Now it stores nothing and
returns 0 and an error that matches `io.ErrShortBuffer`. If you want the cut, make it
yourself:

```go
n := min(len(src), buf.Len())
_, err := buf.CopyIn(src[:n], 0)
```

### `httpauth` refuses requests that it sent without the credential

- **A listed host on a port that is not listed.** The request went out without the
  credential, and the server answered 401. It now fails with `ErrHostMismatch`, and the
  message says which entry to add. The same holds for a listed name with a dot at the
  end, and for a listed address written in another way.
- **An https request to a host listed only as `http://`** fails with `ErrHostMismatch`
  instead of `ErrInsecureScheme`.
- **The default port matches whether or not it is written.** `api.example.com` and
  `api.example.com:443` are the same entry for https, so a request that names the port
  now gets the credential.
- **A bad configuration is an error from the constructor.** Refused are an IPv6 address
  without brackets, a port that is not a number from 1 to 65535, a wildcard, a path or a
  user name in a host entry, and `Host`, `Content-Length`, `Transfer-Encoding` and
  `Trailer` as the header. An entry like that never matched, and such a header was never
  sent.
- `WithHosts` also refuses a list with commas in one entry, and other characters that
  cannot be in a host name. Pass each host as its own argument.

A request to a host that no entry names still goes out without the credential.

### `HardenProcess` returns more errors

On macOS, and everywhere else except Linux and Windows, nothing is applied. It returned
a nil error there. Now the error matches `errors.ErrUnsupported`.

On Linux and Windows it stopped at the first step that failed. Now it tries every step
and joins the errors, and the level has the steps that worked. Test the ones you need:

```go
level, err := secmem.HardenProcess()
if err != nil {
    log.Print(err) // always on macOS
}
if runtime.GOOS == "linux" && level&secmem.HardenNoDump == 0 {
    return errors.New("this process can be dumped")
}
```

### The `HardenLevel` bits have new values

Nothing changes for code that tests the names. Printed with `%v`, a level now reads
`no-dump|no-new-privs`, where it was a number. A number that you stored, sent or wrote
into a test has another meaning:

| Name | `v0.8` | `v1` |
|---|---|---|
| `HardenNoDump` | 2 | 1 |
| `HardenNoNewPriv` | 4 | 2 |
| `HardenStrictHandles` | 16 | 4 |
| `HardenNoDynamicCode` | 32 | 8 |

### `IsDestroyed` is true after `WipeAllSecrets`

It was false, although every use was already refused. `Destroy` still releases the
memory, so call it whatever `IsDestroyed` says:

```go
_ = buf.Destroy() // not: if !buf.IsDestroyed() { ... }
```

In the same way, `ArenaSlot.IsLive` is false after the arena was destroyed or wiped. It
was true.

### `redact` hides more

The same line can come out differently, for example when the key is a plural such as
`tokens`, or `encryption_key`. If a test or an alert looks for text in your logs, run it
again. A `redact.Rule` or an allowlist entry without a pattern now panics when the
`Sanitizer` is built. It used to panic at the first line it was applied to.

### A slice kept after `Destroy` faults

This is about code that was already wrong. On Linux and Windows a destroyed buffer's
addresses are now held for a while, inaccessible. A slice that was kept from a callback
ends the process there. On `v0.8` it could read or change the next buffer instead.

The held addresses take no memory and no lock budget, but up to 4 GiB of address space
(16 MiB on 32-bit platforms). If the program runs under a limit on address space, set
smaller limits, or turn this off:

```go
secmem.SetQuarantineLimits(secmem.QuarantineLimits{Regions: -1})
```

### Smaller changes

- `Seal` encrypts on every platform, where `v0.8` does it only on Windows. A `Seal` and
  an `Unseal` together take about 0.1 ms longer for a small buffer. A buffer built with
  `WithUnauthenticatedSeal` is the exception: off Windows it is still plaintext while
  sealed.
- A `Secret`, or a struct that holds one by value, can no longer be compared or used as a
  key. Most such code [does not compile](#compile-errors). Through an interface it still
  compiles, and panics when it runs: a key in a `map[any]T` or a `sync.Map`, or `==` on
  two `any` values.
- `memfd_secret` is used only on linux/amd64 and linux/arm64. On other 64-bit Linux
  systems a buffer now uses `mmap` and `mlock`, and `Capabilities.MemfdSecret` is false.
- Texts changed: several error messages, `Capabilities.String` and
  `Capabilities.Warnings`. Use `errors.Is` and the fields of `Capabilities`, not the
  texts.
- When locked memory is refused, `Probe` sets the new field `ProbeErr`. Check it before
  the other fields.

## Compile errors

### `secmem`

| `v0.8` | Write instead |
|---|---|
| `buf, n, err := NewBufferFromReader(r, size)` | [see above](#newbufferfromreader-lost-its-count): do not only delete `n` |
| `NewSyscallSafeBuffer(raw)` | `NewBuffer(raw, WithoutMemfdSecret())` |
| `HardenProcess(ctx)` | `HardenProcess()` |
| `HardenSeccomp` | delete it; it was never set |
| `a.ConstantTimeEqual(b)` on a `Secret`, returning a bool | `equal, err := a.ConstantTimeEqual(b)`. Check `err` first: it means that nothing was compared |
| `a == b` on a `Secret`, or a `Secret` as a map key | `a.ConstantTimeEqual(b)`. For `s == (secmem.Secret{})`, keep a bool or a `*Secret`: `s.Buffer().IsDestroyed()` is true for one that was never set, but also after `Destroy` and `WipeAllSecrets` |
| `ErrArenaDestroyed` | `ErrDestroyed` |
| `Capabilities.RegisterScrub` | `Capabilities.RuntimeSecret` |
| `HasCLFLUSHOPT()` | delete it. `Capabilities.FlushedWipe` says whether a wipe reaches RAM |
| `TerminationWipeTimeout` | delete it. The handler still waits five seconds |
| `RuntimeSecretEnforced()`, and the build tag `devmode` | decide in your program whether an error from `AssertRuntimeSecret()` ends it |

A struct that contains a `Secret` cannot be compared with `==` either.

### `httpauth`

The constructors take options, return an error, and need to be told the hosts. On `v0.8`
a constructor without hosts sent the credential to every host.

```go
// v0.8: t := httpauth.NewBearer(token, base, "api.example.com")
t, err := httpauth.NewBearer(token,
    httpauth.WithBase(base), // leave it out for http.DefaultTransport
    httpauth.WithHosts("api.example.com"))
if err != nil {
    return err
}
client := &http.Client{Transport: t}
```

`NewHeader` and `NewBasic` change in the same way. A `Transport` has no exported fields
any more, and cannot be changed after it was built:

| `v0.8` | Write instead |
|---|---|
| `&httpauth.Transport{...}` | `NewBearer`, `NewHeader` or `NewBasic` |
| `Base`, or the `base` argument | `WithBase(rt)` |
| `Hosts`, or the host arguments | `WithHosts("a.example.com", "b.example.com")` |
| no hosts, on purpose | `WithAnyHost()`. A redirect then takes the credential to any host |
| `AllowInsecureHTTP = true` | `WithInsecureHTTP()`, or an entry `"http://host"` for one host |
| `Header`, `Prefix`, `Token` | arguments of `NewHeader`. For another token, build another `Transport` |

A token that you hold in a `Secret` is passed as `token.Buffer()`.

### `redact`

| `v0.8` | Write instead |
|---|---|
| the type `redact.Option` | `redact.SanitizerOption` |
| `redact.WithMaxLen(n)(sanitizer)` | `redact.NewSanitizer(rules, redact.WithMaxLen(n))` |

Code that only passes options to `NewSanitizer` does not change.

## The other modules

If you use `secmem-crypto`, upgrade it in the same step. Its
[README](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/README.md) says
which versions were tested together, and its
[changelog](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md) what
changed. A newer [`secmem-lint`](https://github.com/deadpoets/secmem/blob/main/secmem-lint/CHANGELOG.md)
has more rules, so a clean run can report something.

## What is new

The [changelog](../CHANGELOG.md) describes the additions, such as `WithClosedAtRest` and
`ErrLockBudget`. Some fixes are only in `v1` and not in `v0.8`. The
[table of security fixes](../CHANGELOG.md#security-fixes) says which.
