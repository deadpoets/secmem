# Changelog: secmem

What changed in each release of the core module, `github.com/deadpoets/secmem`, and
in this repository's tests and tools. The other two modules have their own:
[secmem-crypto](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md) and [secmem-lint](https://github.com/deadpoets/secmem/blob/main/secmem-lint/CHANGELOG.md).
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version was `0.x`, minor versions could break the API; breaking changes are
called out. `1.0.0` marks the stability commitment.

Dates are the day the release was tagged, in US Eastern time. Released entries are
not rewritten: a statement later found wrong has a line marked *Correction* below
it, with the date of the correction.

## Security fixes

The defects that could expose a secret, leave one unwiped, or act on the wrong
one. Take the newest release rather than the one in "Fixed in". "Before 0.8.0"
means every earlier release; the core's `1.0.0` release candidates came after
0.8.0 and are affected only where they are named. Each range was checked on
2026-12-27 by reading or searching the code at the first and the last affected
tag and at the fixing one; most were not reproduced by running the old release.
The two rows about `redact` and the one about `httpauth` were: that code was run at
the first `.0` release that has the package, at every later one, and at 0.8.4, 0.8.5
and 1.0.0-rc.1, rc.5 and rc.6. A *legacy build* is one without `GOEXPERIMENT=runtimesecret`.

To see which version your program uses: `go list -m github.com/deadpoets/secmem`.

`secmem-crypto` has [its own table](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md#security-fixes).

| Affected | Fixed in | What was wrong | Advisory |
|---|---|---|---|
| every 0.x release, 0.8.5 included; 1.0.0-rc.1 to rc.6 | 1.0.0-rc.7 | 386 only: `Scrub` erased nothing, as `Capabilities` said. In 1.0.0-rc.6 `Seal` relies on it, and could leave keystream and half of its root key in memory. On 0.8 `Seal` does not use that keystream | |
| before 0.8.5; 1.0.0-rc.1 to rc.6 | 0.8.5, 1.0.0-rc.7 | `redact` removed only the first value of a list, such as two cookies in a printed `http.Header`, and only part of a quoted value that was cut off | |
| every 0.x release, 0.8.5 included; 1.0.0-rc.1 to rc.6 | 1.0.0-rc.7 | `redact` left other credentials in the text: a URL password with an unescaped `@`, the parameters of `Authorization: Digest`, a key in terminal colours, a PGP private key, a PEM private key without its footer, a URL parameter after an `&` written as `\u0026` or `&amp;`, the cookies after a quoted one with a space in its value. `redact.Handler` also wrote the printable bytes of a raw key, showed what a nested type had hidden in `LogValue`, and showed what a `slog.Attr` inside another value held, whatever its key | |
| 0.5.0 to 0.8.4; 1.0.0-rc.1 to rc.6 | 0.8.5, 1.0.0-rc.7 | `httpauth` could send the credential to a host that was not listed, if a listed name has a Greek sigma: the two forms of that letter make two domains | |
| before 0.8.4; 1.0.0-rc.1 to rc.5 | 0.8.4, 1.0.0-rc.6 | `ReadFrom` and `NewBufferFromReader` accepted a secret cut short by a dropped connection as complete, with a nil error. On a release candidate, compare the length with what you expect | [GHSA-9m7h-5h3v-x3fm](https://github.com/deadpoets/secmem/security/advisories/GHSA-9m7h-5h3v-x3fm) |
| before 0.8.3; 1.0.0-rc.1 to rc.4 | 0.8.3, 1.0.0-rc.5 | Legacy builds: a garbage collection inside `Scrub` could leave the key in freed stack memory | [GHSA-hrq3-3h3x-4236](https://github.com/deadpoets/secmem/security/advisories/GHSA-hrq3-3h3x-4236) |
| before 0.8.0 | 0.8.0 | Windows: after `Seal` and `Unseal` a buffer was no longer locked, and could be written to the pagefile | [GHSA-3r5h-2wp7-397v](https://github.com/deadpoets/secmem/security/advisories/GHSA-3r5h-2wp7-397v) |
| before 0.8.0 | 0.8.0 | After `WipeAllSecrets`, reads succeeded and returned zeros, so a surviving process could sign or encrypt under an all-zero key | |
| before 0.8.0 | 0.8.0 | Two goroutines releasing the same `ArenaSlot` could wipe the slot's next owner's secret | |
| before 0.8.0 | 0.8.0 | Linux: `HardenProcess` set `no_new_privs` on one thread and reported it for the process | |
| before 0.8.0 | 0.8.0 | Windows: `Seal` on 4 GiB or more encrypted only part of it and reported success | |
| 0.2.0 to 0.7.0 | 0.8.0 | An `Unseal` that failed at its last step left a read-only buffer marked sealed with its plaintext readable | |
| before 0.7.0 | 0.7.0 | `InstallTerminationWipe`: with a signal inherited as ignored (`cmd &` in a script), the process wiped its keys and ran on with zeros | |
| before 0.7.0 | 0.7.0 | A `WipeAllSecrets` that ran while `NewBuffer` was copying missed the new secret | |
| 0.6.0 | 0.7.0 | `redact.Handler` wrote the bytes of a `SecureBuffer` in an unexported field to the log | [GHSA-jp56-435h-vxfj](https://github.com/deadpoets/secmem/security/advisories/GHSA-jp56-435h-vxfj) |
| 0.5.0 and later in the 0.x line, 0.8.5 included | 1.0.0-rc.1 | `httpauth` with no hosts named sent the credential to every host, redirect targets included. This was documented; it is now an error. **On 0.8, always name the hosts** | |
| 0.5.0 | 0.6.0 | `httpauth` sent the credential over cleartext `http://` to a listed host | |
| before 0.6.0 | 0.6.0 | When the function passed to `Scrub` panicked, its stack was not wiped | |
| before 0.6.0 | 0.6.0 | A released `ArenaSlot` handle that waited for the lock could read or overwrite the next owner's secret | |
| before 0.6.0 | 0.6.0 | Reading or copying a secret left it in CPU registers, which the Go scheduler could save to the stack | |
| before 0.6.0 | 0.6.0 | `redact.Handler` passed structs, maps and `[]byte` through unredacted, and ignored attribute names such as `password` | |
| 0.4.0 to 0.5.0 | 0.6.0 | 32-bit: after 2³² allocations, one buffer's `Destroy` could wipe and free another live buffer | |
| before 0.4.0 | 0.4.0 | A constructor that failed left the caller's plaintext unwiped, though documented to wipe it | |
| before 0.4.0 | 0.4.0 | Windows: after Ctrl-C the keys were wiped and the process ran on with zeros | |
| 0.3.0 | 0.4.0 | `WipeAllSecrets` could zero a different, live buffer without holding its lock | |
| before 0.4.0 | 0.4.0 | One long borrow could keep `WipeAllSecrets` from wiping other secrets | |
| before 0.4.0 | 0.4.0 | Linux: a child process started during an allocation could inherit the descriptor of a `memfd_secret` buffer | |
| before 0.4.0 | 0.4.0 | `redact` did not match JSON such as `{"password": "x"}` | |
| before 0.4.0 | 0.4.0 | Windows: after two failures inside one `Seal`, the buffer handed out ciphertext as the secret | |
| before 0.3.0 | 0.3.0 | Off amd64 and arm64, the compiler was free to remove the wipe. No Go release is known to have done so | |

These could end the process or refuse to work, and exposed nothing:

| Affected | Fixed in | What was wrong |
|---|---|---|
| before 0.8.5; 1.0.0-rc.1 to rc.6 | 0.8.5, 1.0.0-rc.7 | `reflect.DeepEqual` on two values with equal secrets, or `%s` on a struct that holds a buffer by value in an unexported field, crashed the process. (With `WithInsecureFallback`, on a platform without secure memory, `%s` printed the secret) |
| 0.8.0 to 0.8.4; 1.0.0-rc.1 to rc.6 | 0.8.5, 1.0.0-rc.7 | `WipeAllSecrets` during the first `Seal` of the process could crash it, with other secrets still unwiped. In the release candidates also while a `WithClosedAtRest` buffer was made |
| 0.8.0 to 0.8.1; 1.0.0-rc.1 to rc.3 | 0.8.2, 1.0.0-rc.4 | Linux with 64 KiB pages: every `Seal` failed |
| before 0.8.1; 1.0.0-rc.1 | 0.8.1, 1.0.0-rc.2 | Linux, on kernels that charge `memfd_secret` memory per page fault: an allocation over the limit killed the process with `SIGBUS` |
| before 0.8.0 | 0.8.0 | Linux: a refused `memfd_secret` allocation could unmap memory in use elsewhere in the program and crash it |
| 0.1.0 | 0.2.0 | Writing to a buffer or releasing a slot after `ReadOnly` crashed the process |

## [Unreleased]

## [1.0.0-rc.7] - 2026-12-28

The seventh release candidate for 1.0: fixes from an audit of the whole library, and
from the first outside users. Everything under "Changed" can alter what a program sees
when it upgrades from rc.6. Check these first:

- `==` on two `Secret` values, and a `Secret` as a map key, no longer compile.
- `HardenProcess` returns an error on macOS and on other systems where it does nothing.
- `CopyIn` refuses input that does not fit, where it stored a part.
- `SetQuarantineLimits(QuarantineLimits{})` no longer turns the quarantine off.
- `httpauth.WithHosts` refuses several hosts in one string.

Four of the fixes are also in 0.8.5: the ones for `reflect.DeepEqual` and `%s`, for
`WipeAllSecrets` during the first `Seal`, for `redact` on lists and cut values, and for
`httpauth` and the Greek sigma. A pre-release is never selected by `go get` on its own;
ask for `@v1.0.0-rc.7` to try it. To come from `v0.8`, read
[docs/upgrading-to-v1.md](docs/upgrading-to-v1.md).

### Changed

- **`HardenProcess` returns an error wrapping `errors.ErrUnsupported` where it
  applied nothing**: on macOS and on every other system except Linux and Windows. It
  returned `HardenNone` and a nil error, so a program that checked only the error
  believed it was hardened. If your program exits on any error from `HardenProcess`
  and also runs on macOS, let this one pass. A Linux binary that links cgo still
  gets a nil error and a level without `HardenNoNewPriv`.
- **`httpauth`: a name with letters outside ASCII matches only as written**, apart
  from the case of A to Z. A URL that spells it another way fails with
  `ErrHostMismatch`. Unicode rules take the two Greek letters sigma for one letter
  and DNS holds them as two domains, so an entry could send the credential to the
  other one. List the `xn--` form to avoid the question. ASCII names are not
  affected.
- **`httpauth.NewHeader` refuses `Host`, `Content-Length`, `Transfer-Encoding` and
  `Trailer`** with `ErrInvalidConfig`. `net/http` never sends those from a request's
  `Header`, so the credential was dropped without a word.
- **`redact` hides more**, so logs can look different:
  - By key: the plurals (`tokens`, `secrets`, `passwords`, `api_keys`, …),
    `encryption_key`, and names in one word (`dbpassword`, `accesstoken`,
    `sessionid`, …).
  - In text: the same plurals, `encryption_key`, `passcode`, and names with a few
    suffixes (`password_confirmation=`, `password2=`, `DB_PASSWORD_PROD=`).
  - A number or a bool under a plural is taken for a count and stays
    (`total_tokens=512`), except under a key you added with `WithSensitiveKeys`.
  - A private key block without its footer now hides the rest of the text. It was
    left as it was.
  - When the length limit cuts a token in two, the first part is dropped too. The
    marker `[REDACTED:truncated]` is now always at the end of a cut message. Text
    that is one unbroken run of token characters longer than the limit leaves only
    the marker.
  - `Handler` asks a nested value for `LogValue` before `Format`, `Error` and
    `String`. A type that hid its value in `LogValue` and showed it in `String` was
    shown.
  - `Handler` writes bytes that are not UTF-8 as one `[REDACTED:binary]`. Of a raw
    key, every byte that happened to be printable was in the log.
- **`Capabilities.String` lists `runtime-secret`, when it is off, as
  `not-built:[runtime-secret]`** and no longer under `missing:`. It is chosen when the
  program is built and is not a fault of the host. The list comes last, and `missing:`
  is absent when nothing is missing. The `Warnings` line keeps its beginning and adds
  that this is a build choice. If you parse the text, use the bool fields instead.
- **`SecureBuffer.CopyIn` refuses input that does not fit.** It stores nothing and
  returns 0 and an error that matches `io.ErrShortBuffer` and gives both sizes. It
  stored the part that fits and returned a nil error, so a key copied into a buffer
  that is too small was cut without a word. If you relied on the cut, pass
  `src[:n]`. `CopyOut`, `ReadFrom` and `NewBufferFromReader` work as before.
- **`QuarantineLimits`: a zero field means the default for that field.** It turned the
  quarantine off, so setting only one limit switched the protection off. To turn it
  off, set `Regions` to a negative value. **If you call
  `SetQuarantineLimits(QuarantineLimits{})` to turn it off, change that call**: it
  still compiles, and now restores the defaults. Passing the returned limits back
  restores the previous state, also when the quarantine was off.
- **`IsDestroyed` is true after `WipeAllSecrets`**, for `SecureBuffer` and
  `SecureArena`. Every use was already refused with an error that matches
  `ErrDestroyed`, but the method said false. `Destroy` is still what releases the
  memory, so do not skip it because `IsDestroyed` is true. With a `secmem-crypto`
  before v0.14.0, some operations on a wiped key then return an error that matches
  `ErrDestroyed` but not `ErrWiped`.
- **`HardenProcess` tries every step.** It stopped at the first one that failed, so a
  program that logs the error and runs on had less protection than it could have. It
  now joins the errors of all steps that failed, and the level has those that
  succeeded.
- `ReadOnly`, `ReadWrite`, `Seal`, `Unseal` and `Truncate` on a nil `*SecureBuffer`,
  and `ReadOnly` and `ReadWrite` on a nil `*SecureArena`, return an error that
  matches `ErrDestroyed`, as the other methods already did.
- `Capabilities.DestroyQuarantine` is false, and `Warnings` says so, for a buffer or
  arena larger than `QuarantineLimits.Bytes`. Such a region is unmapped at once, but
  was reported as held. With the default limits this concerns regions over 4 GiB, or
  over 16 MiB on 32-bit platforms.
- **Breaking: a `Secret` cannot be compared with `==` or used as a map key**, and
  neither can a struct that holds one by value. Such code no longer compiles. Through
  an interface it still does, and panics when it runs: a key in a `map[any]T` or a
  `sync.Map`, `==` on two `any` values, `slog.Value.Equal`. The comparison looked at
  which buffer two Secrets share and never at the contents, so `if got == revoked` was
  false for equal tokens. Compare contents with `Secret.ConstantTimeEqual`. To see
  whether a Secret can be used, there is `s.Buffer().IsDestroyed()`: true for one that
  was never set, and also after `Destroy` and `WipeAllSecrets`.
- **`ReadFrom` counts what it took from the source whenever it returns an error.** If
  the buffer was destroyed, wiped, sealed or made read-only while the source was
  read, or could not be opened, it returned 0 although the source was used up.
- **`httpauth.WithHosts` refuses more entries that are not one host name**, with
  `ErrInvalidConfig`: a list in one string (`"a.com,b.com"`, as an environment variable
  gives it), and a name with an ASCII character other than letters, digits, `-`, `.` and
  `_`, such as a quote, `$HOST` or `%2e`. The constructor accepted them, and requests to
  the intended host went out without the credential. Split a list and pass one host per
  argument.
- `httpauth.WithHosts` reads the zone of an IPv6 address as a URL writes it:
  `[fe80::1%25eth0]` now matches the URL it was copied from. `[fe80::1%eth0]` works as
  before. If your entry has a numeric zone that starts with 25, write it with `%25`:
  `[fe80::1%251]` is now zone 1, and zone 251 is `[fe80::1%25251]`. The `Host` field of
  a parsed URL has the zone without the `25`, so for an address with a zone pass the
  URL as it was written instead, without its path.
- `redact.Handler` marks a value that it cuts at 64 KiB with `[REDACTED:truncated]`, and
  drops the token that the cut falls inside. Part of a token could stay, with no sign of
  the cut. This shows only if `WithMaxLen` is off or above 64 KiB. A value that is one
  unbroken run of token characters longer than that leaves only the marker.

### Fixed

- **`reflect.DeepEqual` on two values that hold equal secrets no longer kills the
  process.** It read past the secret into a guard page, which is a fatal error that
  `recover` does not catch. Comparing an old and a new configuration was enough, and
  it happened only when the secret had not changed. Two sealed buffers, and test
  libraries that dump values with reflection, crashed in the same way. `DeepEqual`
  now compares identity: two buffers are different even with equal contents. Use
  `ConstantTimeEqual` to compare secrets.
- Printing a struct that holds a `SecureBuffer`, `SecureArena` or `ArenaSlot` by
  value in an unexported field with `%s` or `%q` crashed in the same way. On a
  platform without secure memory, with `WithInsecureFallback`, it printed the secret.
- **On 386, `Scrub` wipes the stack and clears the registers.** It only ran the
  function there, as `Capabilities` said. What an operation left on its stack
  stayed there, and the last block it copied stayed in the vector registers, which
  the kernel saves to ordinary memory when it delivers a signal. In `1.0.0-rc.6` that
  included the end of the keystream that encrypts a sealed buffer and, after
  `Unseal`, half of the root key. `WithBytes`, `CopyIn`, `CopyOut` and the other
  borrow and copy paths now clear the registers on 386 too, and `Capabilities`
  reports `FrameScrub`, `VectorRegisterClear` and `GPRegisterClear`. Architectures
  other than amd64, arm64 and 386 still have none of the three:
  [docs/threat-model.md](docs/threat-model.md) says what that means.
- **`WipeAllSecrets`, and so the termination handler, could crash the process** if it
  ran at the moment another goroutine constructed a `WithClosedAtRest` buffer, or
  made the first `Seal` of the process or the first after a wipe. Secrets it had not
  reached yet stayed unwiped. If the wipe comes first, the constructor, or `Seal`,
  now returns `ErrWiped`.
- **`httpauth`: a request whose URL has no scheme got the credential** if the host
  was listed without one, or with `WithInsecureHTTP`. It now fails with
  `ErrInsecureScheme`, whatever was opted in. `net/http`'s own transport refuses such
  a request, so only a custom base transport could send it. The first case is in
  `0.5.0` and `1.0.0-rc.6` only.
- **`httpauth`: a header already on the request under another spelling was sent as
  well**, for example `Header["authorization"]`. Every spelling is now replaced.
- **`httpauth`: the error for a host entry with a user name and password quoted the
  password.**
- **`redact` left part of a credential in the text** in these forms: the second and
  later values of a list (two cookies in a printed `http.Header`, a JSON array); a
  quoted value whose closing quote was cut off; a URL password with an unescaped `@`;
  every parameter of `Authorization: Digest` but the first; a key in terminal
  colours; a PGP private key block. An opening quote or bracket after a credential
  key that is never closed now takes the rest of the text with it.
- **`redact`: some texts took time in the square of their length**, with
  `WithMaxLen(0)` or a large limit: open brackets after `Authorization:`, and
  private key headers without a footer.
- **`redact.Handler`: a `LogValuer` that returns a group containing itself used up
  the memory or the stack.** Groups nested more than 16 deep are replaced by
  `[REDACTED:depth]`.
- A buffer or arena that nothing else refers to can no longer be collected while it
  is borrowed. Its cleanup waited for the callback, and could hold up the cleanup of
  other forgotten buffers, and of unrelated packages, until it returned.
- Linux: a `memfd_secret` buffer is excluded from fork directly after it is mapped,
  not after its pages are filled. A child that C code forked in between, without an
  exec, shared the buffer although `NoFork` was true. A very short window remains;
  the `NoFork` documentation describes it.
- **`examples/hardened-ssh-agent`:**
  - What a client can make the agent hold is bounded. Comments and the number of keys
    had no limit: a client could fill the agent's memory, and two large comments made
    `ssh-add -l` fail. An add is refused when the list of identities would no longer
    fit in one 256 KiB agent message.
  - An expired `-t` key goes also after the clock was set back. The timer ran once
    and could come too early; the key then stayed, sealed and unusable, until the
    next request. Each constrained add also left a timer behind for its whole
    lifetime. There is now one timer for the keyring.
  - An agent that could be locked can be unlocked. Unlocking needed one more locked
    buffer, and failed when there was no room for it.
  - Closing the terminal ends the agent in order. SIGHUP wipes the keys and removes
    the socket, as Ctrl-C does. An agent started with `nohup` still survives it.
- **`examples/password-login`: `register` refuses an empty password**, and a colon in
  the user name, which on Windows names a stream of another file. A record that could
  not be written completely is removed, and a termination signal wipes the password.
- **`Seal` returned `ErrWiped` for a buffer that was not wiped**, if a
  `WipeAllSecrets` that began before the buffer was made took the seal key at that
  moment. The secret was still there, unsealed. `Seal` now takes a new key. If the
  wipe takes the key while `Seal` is already encrypting, it still returns `ErrWiped`,
  and the contents are lost.
- **`redact.Handler` showed what a `slog.Attr` or `slog.Value` inside another value
  held**, for example in a logged `[]any` of arguments. The key was not checked against
  your sensitive keys, and a type that hides its value in `LogValue` was printed with
  its fields. Pointers to both types are covered too.
- `redact` finds the credentials of a URL whose `&` is written as `\u0026`, as
  `encoding/json` does, or as `&amp;`: `code=`, `key=`, `sig=` and the others passed.
- `redact` removes a `Cookie` header whole when a cookie value is quoted and has a space
  in it. The cookies after that one stayed in the text.
- `redact` keeps the other fields of compact JSON. A URL with a port, followed by a
  field with an email address, lost everything between the two, and `null`, `true` or
  `false` under a credential key took the fields after it along. In return, a URL
  password with a double quote followed directly by `,`, `:`, `}` or `]` is no longer
  recognised, and a credential that begins with `true,` stays from the comma on if it is
  unquoted and its key is quoted; the package documentation lists both.

### Added

- **`NewBufferFromReaderExact(r, size)` reads a secret of a known length.** It fails
  unless `r` holds exactly `size` bytes and then ends. A short or empty source gives an
  error matching `io.ErrUnexpectedEOF`, a longer one an error that says so.
  `NewBufferFromReader` shortens the buffer for the first and cuts the second, both
  with a nil error, and still does. The new function waits for the end of the source,
  so it does not suit a pipe that stays open, an endless source or a framed stream.
- **`ErrLockBudget`: `errors.Is` tells "over the lock budget" from other failures.**
  Every error whose message already named the budget matches it: from constructors,
  `Probe().ProbeErr` and the first `Seal`, and on Windows from `Unseal` and uses of a
  `WithClosedAtRest` buffer. The system's error still matches. A refusal with another
  cause, such as a seccomp filter, does not match.
- **The error for a refused lock gives the size that was asked for.** On Linux and
  macOS, when the limit is already the hard limit, it says that `EnsureMemlockLimit`
  cannot raise it without privilege, where it recommended that call.
- **`ErrWipeFailed`: `errors.Is` tells that a secret was not wiped**, because the
  system refused to make its memory writable. `Destroy` and `WipeAllSecrets` said so
  only in the message.
- `HardenLevel.String`, for logs: `no-dump|no-new-privs`, or `none`.
- **`httpauth.Transport.CloseIdleConnections`** passes the call on to the base
  transport. `http.Client.CloseIdleConnections`, which the package recommends for
  dropping the copies of the credential that idle connections hold, did nothing through
  a `Transport` and did not say so. A base without the method keeps its connections.

### Documentation

- **[docs/upgrading-to-v1.md](docs/upgrading-to-v1.md)**: how to move a program from
  `v0.8` to `v1`, with the changes the compiler does not show first.
- The README says what version 1 promises, and what it does not.
- **[docs/cnsa.md](docs/cnsa.md)**: which algorithms of `secmem-crypto` are in the
  NSA's CNSA 2.0 suite, which are not, and what secmem does not claim.
- [docs/adoption.md](docs/adoption.md) has the measured number of locked buffers and
  bytes for each constructor and parser, and why a 64 KiB limit cannot hold an ML-DSA
  key. It says who frees a long-lived key, and when
  to wipe in a server that drains its requests on SIGTERM.
- `NewBufferFromReader` and `ReadFrom` say plainly that longer input is cut
  without an error, and how to notice. `CopyOut` says that a partial copy is allowed.
  `Destroy` says what to do with its error. `WipeAllSecrets` covers what is live when it
  starts. `Seal` and `Unseal` are not counted. `Seal` says that a very large buffer
  can pause the program.
- `NewBuffer` and `NewSecret` say that their input must not be a slice borrowed from
  another buffer: that wipes the other buffer. `InstallTerminationWipeNoExit` no
  longer suggests itself for draining connections. `ErrWiped`, `ErrLockBudget`,
  `CopyIn` and `SecureArena.LiveCount` describe cases they left out. `HardenProcess`
  says that its set of mitigations is fixed for version 1.
- `Capabilities` says that its bool fields are the form for programs, and how to
  print all of them.
- The `redact` package comment lists more of what the rules do not catch: a value
  separated from its key by a space, a DSN without a scheme, a token as a URL's user
  name, an unescaped `/`, `?` or `#` in a URL password.
- The `httpauth` package comment says that destroying the token does not reach the
  copies `net/http` keeps, that `http2debug=2` logs the header, that the filter reads
  the URL and not the `Host` field, and that a proxy sees a credential sent over
  `http://`.
- Links from the README and `docs/` to the other modules and the examples are full
  URLs, so that they work from the module cache.
- `redact`: the names of the built-in rules are kept throughout v1, so a program can
  pick rules by name. A minor release can add rules.
- `redact`: the package documentation names what some ordinary messages lose, such as
  the position in `unexpected token: [ at line 3`. `WithoutDefaultSensitiveKeys` says
  that adding the default keys back is not the same as keeping them.
- [docs/pitfalls.md](docs/pitfalls.md): passing a borrowed slice to `NewBuffer` or
  `NewSecret` wipes the buffer it came from; a deferred `SecureWipe(x)` before an
  `append` to `x` wipes nothing; `==` on two `Secret` values.
- [docs/adoption.md](docs/adoption.md): how to refuse a key that would not be in
  `memfd_secret` memory.
- [SECURITY.md](SECURITY.md) says that not every fix is backported to `v0.8`.

### Repository

- **The release script checks more before it tags.** `release.sh` refuses a version
  that does not continue its branch's history, a commit whose CI is not green, a
  `replace` directive, an undated changelog entry, and a dependency floor older than
  the newest tag. It builds and tests an export of the commit, and tags exactly that
  commit. It also refuses a final core release whose README or SECURITY.md speaks of a
  release candidate, asks `gorelease` about the version number after a stable v1
  release, and warns when the changelog's date is not today. `release-test.sh` tests it.
- **CI notices a proof that disappeared.** Jobs that select tests by name now list
  the tests that must pass, and a test that never finishes is an error.
- **CI and `release.sh` no longer take a test result from the cache.** The runners
  restore the Go cache of an earlier run. The linter's tests read the sources of the
  other modules, which that cache does not track, so a missing table entry could pass.
  A cached pass also says nothing about the kernel of the machine.
- **The secret scan covers all history.** It covered only the first 30 commits of a
  pull request, and no merge commits.
- **The core's tests need far less memory**: 0.5 GB with the race detector, where they
  took 2.6 GB. The scans of another process read it in small pieces, and the test that a
  failed constructor wipes its input sets a small lock limit instead of asking for
  512 MiB. That test now also runs on macOS, where it always skipped.

## [0.8.5] - 2026-12-28

*Correction, 2026-12-28:* this release was tagged on 2026-12-27.

A maintenance release from the `release/v0.8` branch: the fixes below, on top
of 0.8.4. Every program should take it.

### Fixed

- **`reflect.DeepEqual` on two values that hold equal secrets no longer kills
  the process.** It read past the secret into a guard page, which is a fatal
  error that `recover` does not catch. Comparing an old and a new configuration
  was enough, and it happened only when the secret had not changed. Two sealed
  buffers, and test libraries that dump values with reflection, crashed in the
  same way. `DeepEqual` now compares identity: two buffers are different even
  with equal contents. Use `ConstantTimeEqual` to compare secrets.
  Affected: every release before this one, and `1.0.0-rc.1` to `rc.6`.
- **Printing a struct that holds a `SecureBuffer`, `SecureArena` or `ArenaSlot`
  by value in an unexported field with `%s` or `%q` no longer crashes.** On a
  platform without secure memory, with `WithInsecureFallback`, it printed the
  secret.
  Affected: every release before this one, and `1.0.0-rc.1` to `rc.6`.
- **`WipeAllSecrets`, and so the termination handler, could crash the process**
  if it ran at the moment another goroutine made the first `Seal` of the
  process, or the first after a wipe. Secrets it had not reached yet stayed
  unwiped. The page protection is now changed under the region's lock. If the
  wipe came first, `Seal` returns `ErrWiped`.
  Affected: `0.8.0` to `0.8.4`, and `1.0.0-rc.1` to `rc.6`.
- **`redact` left part of a credential in the text** when the value was a list,
  such as two cookies in a printed `http.Header` or a JSON array: only the first
  one was removed. The same happened to a value of several words whose closing
  quote or bracket was cut off. An opening quote or bracket after a credential
  key that is never closed now takes the rest of the text with it. The marker
  `[REDACTED:truncated]` stays at the end of a cut message.
  Affected: every release before this one, and `1.0.0-rc.1` to `rc.6`.
- **`redact`: open brackets after `Authorization:` cost time in the square of
  the length** with `WithMaxLen(0)`.
- **`httpauth` could send the credential to a host that was not listed**, if a
  listed name has letters outside ASCII. Two Greek names that differ only in the
  form of the letter sigma are two domains, and `Hosts` took them for one. Now
  only the letters A to Z match in either case; list a name with other letters
  as the URL spells it, or in its `xn--` form.
  Affected: every release with `httpauth`, up to `0.8.4` and `1.0.0-rc.6`.

## [1.0.0-rc.6] - 2026-12-27

The sixth release candidate for 1.0. `Seal` now encrypts on every platform, and
the findings of a review of the whole library are fixed. Four changes can break a
program that upgrades from rc.5: `Secret.ConstantTimeEqual` returns an error too,
`httpauth` refuses a listed host on an unlisted port, `WithHosts` refuses entries
that could never match, and a `redact` rule without a pattern panics when the
`Sanitizer` is built. A pre-release is never selected by `go get` on its own; ask
for `@v1.0.0-rc.6` to try it.

### Changed

- **`Seal` encrypts the buffer on every platform**, not only on Windows. A
  sealed secret was plaintext behind `PROT_NONE`, which `/proc/<pid>/mem`, a
  dump and a RAMBleed side channel all go around; they now get ciphertext. The
  key is derived from the 16 KiB prekey the seal tag already used, and exists
  only while `Seal` or `Unseal` runs, so decrypting takes an exact read of the
  whole prekey. It does not protect against a complete memory image, which has
  the prekey too. On Windows `CryptProtectMemory` stays, on top. No API changes
  and no more locked memory. What does change:
  - A `Seal` and `Unseal` pair costs about 0.12 ms more for a one-page buffer
    (59 to 176 µs on a 2025 desktop), and about 1.3 ms more for 64 KiB.
  - `WithUnauthenticatedSeal` turns off the encryption with the tag, since both
    need the prekey. Off Windows such a buffer is still plaintext while sealed.
  - A buffer that is sealed when `WipeAllSecrets` wipes it, or when the garbage
    collector frees it, no longer has its overflow canary checked, as was
    already so on Windows. `Destroy` still checks it.
- **`Secret.ConstantTimeEqual` returns `(bool, error)`**, like
  `SecureBuffer.ConstantTimeEqual`. It returned `false` for a destroyed, wiped or
  sealed `Secret`, which reads as "wrong password". Everyone who calls it has to
  take the second result, and check it first: `ErrDestroyed`, `ErrWiped` and
  `ErrSealed` mean that nothing was compared.
- **`httpauth`: a request to a listed host on a port that no entry admits fails
  with `ErrHostMismatch`.** It went out without the credential and came back as a
  401. The same now holds for a listed name with a trailing dot, a listed address
  written another way, and an https request to a host listed only as `http://`
  (that one was `ErrInsecureScheme`). The error names the request, the entries,
  and the entry to add. Hosts that no entry names still pass through without the
  credential. If you use one client for two ports of one host and want the
  credential on only one, use a second client for the other.
- **`httpauth`: the default port matches whether or not it is written.**
  `api.example.com` and `api.example.com:443` admit the same https requests, and
  likewise port 80 for http. Nothing else gets the credential that did not
  before.
- **`httpauth`: `WithHosts` refuses entries that could never match**: an IPv6
  address without brackets, a port that is not a number from 1 to 65535, and
  wildcards. The constructor returns `ErrInvalidConfig` and says what to write.
- **`Capabilities.Warnings` has other text.** The Windows line about an idle
  process being paged out is gone, because Microsoft documents that locked pages
  stay out of the pagefile. A `WithClosedAtRest` buffer on Windows gets a line,
  because its page is unlocked, and in plaintext, between uses. The "no kernel
  isolation" line now says that hibernation writes the memory to disk, and on
  linux/amd64 and arm64 that `memfd_secret` needs the boot option
  `secretmem.enable=y` before Linux 6.5. Do not match these strings in code; use
  the fields.
- **`redact`: a rule or an allowlist entry with a nil pattern panics when the
  `Sanitizer` is built**, and the message says which one. It used to panic in the
  first call that logged something.
- **`redact` redacts four more keys by default**: `secretkey`, `secretaccess`,
  `secretaccesskey` and `signingkey`, written as one word. The text rules knew
  them and the key list did not. The documentation now says what v1 freezes: the
  API, not the set of strings that get redacted.

### Added

- **`Secret.Buffer`** returns the `*SecureBuffer` behind a `Secret`, for
  `httpauth` and `secmem-crypto`, which take one. It is the same buffer, not a
  copy: destroying either destroys both. For the zero `Secret` it is a destroyed
  buffer, never nil.
- **`Secret.WithBytesErr`**, like the method of `SecureBuffer`.
- **`Secret.Format`**, so that verbs such as `%d` print `[REDACTED]`. They
  printed the address of the buffer, never its contents.
- **`httpauth.ErrHostMismatch`**; see above.
- **An example of how to take a token out of a JSON document** without leaving
  it in the document. The `Secret` documentation told you to decode it into a
  `[]byte`, which `encoding/json` treats as base64.

### Fixed

- **A secret read from a source that failed part-way was accepted as complete.**
  `SecureBuffer.ReadFrom` and `NewBufferFromReader` treated `io.ErrUnexpectedEOF`
  from the source as the end of the data. `net/http` returns that error when a
  connection drops in the middle of a response, so a key fetched over HTTP could
  come back shortened, with a nil error. An error returned together with the last
  bytes was lost too. Both functions now return every error but `io.EOF`, and
  store nothing. Every release before `v0.8.4` is affected, and `rc.1` to `rc.5`. If you fill a buffer
  from a network source, upgrade, or compare the length with what you expect. A
  source that ends early with a plain `io.EOF` is still not an error.
- **`ArenaSlot.IsLive` returned true after the arena was destroyed or wiped.** It
  returns false now. No access was possible either way: every method already
  returned an error.
- **The termination wipe did not report its own errors.** An overwritten canary
  that it found was dropped. It is logged with `slog.Error` before the process
  ends.
- **A refused lock now says what to do.** The error gives the lock budget and
  names `EnsureMemlockLimit`, when the budget can be the cause. `errors.Is`
  still finds the system's error.
- **`redact`: a nil option is ignored** by `NewSanitizer` and `NewHandler`; it
  was a nil dereference.
- **`examples/password-login` could register a shortened password.** A read error
  part way through was treated as Enter. It now aborts and uses nothing. Input
  that ends without a newline is refused as well, for `register` and `login`,
  because a pipe whose writer died looks the same. `printf secret |` needs a
  `\n`; `echo secret |` works.

### Repository

No effect on users of the modules.

- **CI fails a change that breaks the API of a stable v1 release.** For 0.x and
  pre-releases it still only warns. A v2 changes the module path to `/v2` in the
  same pull request, which the check accepts.
- **CodeQL analyzes `secmem-crypto` and `secmem-lint`.** Neither had been analyzed
  before: the job passed while extracting no file of either.
- **`make fuzz` works**, for every fuzz target in the core and `secmem-crypto`.
  `make fuzz FUZZTIME=5s` sets the time per target. The nightly job uses the same
  script.
- **The pre-push check looks at every commit**, so a key file added in one commit
  and removed in a later one is found. Contributors: run
  `bash .github/scripts/install-hooks.sh` again.
- **Staticcheck is 2026.2.2**, installed as released. The separate tool module is
  gone.

## [0.8.4] - 2026-12-27

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.3. Every program that fills a buffer with `ReadFrom` or
`NewBufferFromReader` should take it.

### Fixed

- **`ReadFrom` and `NewBufferFromReader` report a source that was cut off.** They
  took `io.ErrUnexpectedEOF` for a normal end, and that is what `net/http`
  returns when a connection drops partway through a response. A shortened secret
  was stored with no error; only the byte count showed it. Now any error but a
  plain `io.EOF` is returned and nothing is stored. That includes an error that
  arrives with the last bytes. A source that ends early with `io.EOF` still
  succeeds, so keep checking the count.
  Affected: every release before this one, and `1.0.0-rc.1` to `rc.5`.

## [1.0.0-rc.5] - 2026-12-26

The fifth release candidate for 1.0: one fix on top of rc.4, for keys left on
the stack on builds without `GOEXPERIMENT=runtimesecret`. The same fix is in
0.8.3 for the 0.8 line. A pre-release is never selected by `go get` on its own;
ask for `@v1.0.0-rc.5` to try it.

### Changed

- **`golang.org/x/sys` moves to v0.51.0.**

### Fixed

- **`Scrub` and `ScrubErr` keep the collector from moving the stack on a legacy
  build.** A garbage collection inside the window could move the goroutine to a
  smaller stack and free the old one with `fn`'s secrets on it, out of reach of
  the exit wipe. This was listed as a theoretical limit; measured, it left keys
  behind from every `secmem-crypto` type that relies on `Scrub`: Ed25519, X25519,
  HKDF, HMAC, Argon2 and key parsing. On amd64 and arm64 the window now holds
  enough of the stack in use that the collector leaves it alone. A window costs
  about 1.5 µs more. `runtime/secret` builds were never affected.
  Affected: every release before 0.8.3, and the first four 1.0 release
  candidates.

## [0.8.3] - 2026-12-26

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.2. Every program that uses `Scrub` or `secmem-crypto` on a build
without `GOEXPERIMENT=runtimesecret` should take it.

### Fixed

- **`Scrub` and `ScrubErr` keep the collector from moving the stack on a legacy
  build.** A garbage collection inside the window could move the goroutine to a
  smaller stack and free the old one with `fn`'s secrets on it, out of reach of
  the exit wipe. This was listed as a theoretical limit; measured, it left keys
  behind from every `secmem-crypto` type that relies on `Scrub`: Ed25519, X25519,
  HKDF, HMAC, Argon2 and key parsing. On amd64 and arm64 the window now holds
  enough of the stack in use that the collector leaves it alone. A window costs
  about 1.5 µs more. `runtime/secret` builds were never affected.
  Affected: every release before this one.

## [1.0.0-rc.4] - 2026-12-25

*Correction, 2026-12-27:* this release was tagged on 2026-12-26.

The fourth release candidate for 1.0: one fix on top of rc.3, for Linux
kernels with pages larger than 16 KiB. The same fix is in 0.8.2 for the 0.8
line. A pre-release is never selected by `go get` on its own; ask for
`@v1.0.0-rc.4` to try it.

### Changed

- **`KERNELS.md`: the first row for 1.0.0-rc.3**, Ubuntu 26.04.1's
  7.0.0-44-generic on amd64, a kernel that charges `memfd_secret` per fault.
  Every stage passed, 3/3 proofs.
- **`go.mod` carries `toolchain go1.27.5`**, the release CI pins. CI moves to
  go1.27.5 and go1.26.12, both security releases.

### Fixed

- **Linux: `Seal` works on kernels with pages larger than 16 KiB.** Sealing
  keeps a 16 KiB prekey in locked memory, and the code required that to fill
  its pages exactly. On a 64 KiB-page kernel (some arm64 and ppc64
  distributions) it does not, so every `Seal` returned "seal prekey:
  allocation is not page-exact". Nothing else was affected: buffers,
  arenas and borrows work there, and the failure is an error, not a leak.
  Affected: 0.8.0, 0.8.1 and the three 1.0 release candidates. Found by the
  gauntlet on Ubuntu's 7.0.0-38-generic-64k; 4 KiB and 16 KiB pages were
  never affected.

## [0.8.2] - 2026-12-25

*Correction, 2026-12-27:* this release was tagged on 2026-12-26.

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.1, and the Go toolchain move.

### Changed

- **`go.mod` carries `toolchain go1.27.5`**, the release CI pins. CI moves to
  go1.27.5 and go1.26.12, both security releases.

### Fixed

- **Linux: `Seal` works on kernels with pages larger than 16 KiB.** The fix
  described under 1.0.0-rc.4 above, backported. Affected: 0.8.0 and 0.8.1.

## [1.0.0-rc.3] - 2026-11-22

The third release candidate for 1.0. One addition to the API, so that a
refused `Probe` reports the refusal, and no change to what the library does
with a secret. The rest is a dependency bump, tests and documentation. A
pre-release is never selected by `go get` on its own; ask for `@v1.0.0-rc.3`
to try it.

### Added

- **`Capabilities.ProbeErr`: a refused probe says it was refused.** When the
  allocation `Probe` makes is refused, at a zero `RLIMIT_MEMLOCK` or with the
  lock budget spent, the report used to be an allocation with no protection,
  and `Warnings` said the memory was on the Go heap and could reach swap. No
  constructor does that: each returns the error and allocates nothing.
  `ProbeErr` now carries that error, `Warnings` leads with the refusal and
  keeps only the process-wide lines, and `String` prints `REFUSED(...)` in
  place of a list of missing protections. Reports about a buffer or arena
  are unchanged.

### Changed

- **`golang.org/x/sys` moves to v0.50.0.**
- **`kernel-gauntlet.sh`: the run a `KERNELS.md` row records is now a
  script.** Its first run, on Ubuntu 26.04's 7.0.0-44-generic, found two
  things in the tests and nothing in the library: the KSM opt-out test looked
  its control mapping up by start address, which fails when the kernel merges
  that mapping into a neighbour, and the allocation-count proofs ran under
  `-asan`, where they count the sanitizer's allocations. Both are fixed; no
  CI lane runs `-asan`.

  *Correction, 2026-12-27:* `KERNELS.md` is now `docs/kernels.md`, and
  `ENVIRONMENTS.md`, named below, is `docs/linux-environments.md`.

- **`ENVIRONMENTS.md`: rootless containers are measured, not reasoned.** The
  suites were run in rootless podman at its default memlock limit, where
  everything passes on `memfd_secret`, and at 64 KiB, where six small buffers
  fit, the library fails closed after them, and the test suites do not pass.
- **Tests skip on a refused lock instead of failing.** The core and
  `secmem-crypto` tests now skip when the OS refuses to lock memory, so a
  host with a small lock budget reports skips with the kernel's reason and
  not failures. CI is unchanged: its lanes fail on any skip that is not
  allowlisted. Runnable examples cannot skip and still exit on a refusal.
  Tests only.

### Fixed

- **The vector-register proofs no longer fail when the runtime copies the
  stack under them.** A collection can move a goroutine to a smaller stack,
  and the copy goes through the vector registers. When it landed between a
  window's clear and the test's dump, the dump showed stack words and the
  proof failed, about once in 3,000 runs. The proofs now repeat an attempt
  if, and only if, the stack is shown to have moved during it; residue with
  the stack in place still fails at once. Tests only, in the core and
  `secmem-crypto`.

## [1.0.0-rc.2] - 2026-11-14

The second release candidate for 1.0: one fix on top of rc.1, for Linux
kernels that charge `memfd_secret` per fault. The same fix is in 0.8.1 for the
0.8 line. A pre-release is never selected by `go get` on its own; ask for
`@v1.0.0-rc.2` to try it.

### Fixed

- **Linux: an over-budget `memfd_secret` allocation is an error again, not a
  `SIGBUS`.** Kernels carrying "mm/secretmem: properly account locked pages"
  (mainline since September 2026, backported to stable kernels as a security
  fix; Ubuntu 26.04's 7.0.0-1019-azure has it) no longer refuse a secretmem
  mapping that exceeds `RLIMIT_MEMLOCK`. They charge each page when it is
  first faulted and answer a fault over the limit with `SIGBUS`. Every
  earlier release left the pages to fault on first use, so on such a kernel a
  constructor succeeded and the process died at a later write, where the old
  kernels returned an error. The allocator now faults every page in before it
  returns, through a syscall so that a refusal is an errno, and falls through
  to mmap+mlock as for any other `memfd_secret` refusal. On those kernels the
  secretmem budget is per user, `CAP_IPC_LOCK` does not lift it, and the
  guard pages are no longer charged; `ENVIRONMENTS.md` and `ADOPTION.md` have
  the details.

### Changed

- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins. CI moves to
  go1.27.4 and go1.26.11.

## [0.8.1] - 2026-11-14

A maintenance release from the `release/v0.8` branch: the one fix below, on
top of 0.8.0.

### Fixed

- **Linux: an over-budget `memfd_secret` allocation is an error again, not a
  `SIGBUS`.** Kernels carrying "mm/secretmem: properly account locked pages"
  (mainline since September 2026, backported to stable kernels as a security
  fix; Ubuntu 26.04's 7.0.0-1019-azure has it) no longer refuse a secretmem
  mapping that exceeds `RLIMIT_MEMLOCK`. They charge each page when it is
  first faulted and answer a fault over the limit with `SIGBUS`. Every
  earlier release left the pages to fault on first use, so on such a kernel a
  constructor succeeded and the process died at a later write, where the old
  kernels returned an error. The allocator now faults every page in before it
  returns, through a syscall so that a refusal is an errno, and falls through
  to mmap+mlock as for any other `memfd_secret` refusal. On those kernels the
  secretmem budget is per user, `CAP_IPC_LOCK` does not lift it, and the
  guard pages are no longer charged; `ENVIRONMENTS.md` and `ADOPTION.md` have
  the details.

### Changed

- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins.

## [1.0.0-rc.1] - 2026-10-22

The first release candidate for 1.0. 1.0 is the stability commitment:
after it, removing or renaming anything exported needs a new module path, so
this release makes every break the API pass decided on, and each entry below
that breaks callers says what to write instead. Also here: the destroy-time
quarantine and `WithClosedAtRest`, an `httpauth` that will not be built
without being told which hosts get the credential, and every package's
documentation checked against the code. A pre-release is never selected by
`go get` on its own; ask for `@v1.0.0-rc.1` to try it.

### Added

- **`WithoutMemfdSecret`**, a constructor option that skips the Linux
  memfd_secret tier and allocates the locked anonymous mapping directly. The
  kernel refuses to pin secretmem pages, so a buffer handed to O_DIRECT I/O,
  io_uring registered buffers, `vmsplice` or `process_vm_readv` needs it. It
  replaces `NewSyscallSafeBuffer` and also applies to `NewEmptyBuffer`,
  `NewBufferFromReader` and `NewArena`, which the old constructor could not
  serve.
- **`WithClosedAtRest`: a buffer that is no-access except while in use.** A
  construction option for `SecureBuffer`. The pages are `PROT_NONE` /
  `PAGE_NOACCESS` at rest, opened for a borrowing callback or an access
  method and closed when the last concurrent one ends, so a stray read
  elsewhere in the process, or a slice kept from an earlier callback, faults
  instead of reaching the secret. It costs two page-protection system calls
  per use that finds the buffer closed (about 2 µs per borrow against 13 ns
  measured on both Linux and Windows); buffers built without it are not
  slowed. On Windows a closed page is not locked, so its plaintext is
  pageable while closed; `Seal` encrypts for that reason and this option does
  not. It is off by default, reported as `Capabilities().ClosedAtRest`, and
  refused by `NewArena`.
- **Destroy-time quarantine (Linux, Windows).** `Destroy` used to unmap a
  region, and the next allocation was usually given the same addresses, so a
  slice wrongly retained from a callback became a view of a different live
  buffer. A destroyed region is now wiped and then kept as a no-access
  reservation with nothing behind it: such a slice faults, and nothing can be
  allocated there. A held region costs address space only, no memory and no
  lock budget. The quarantine is a FIFO bounded by `SetQuarantineLimits`
  (default 4096 regions / 4 GiB of address space, 64 regions / 16 MiB on
  32-bit; zero turns it off), so the protection covers the most recently
  destroyed regions and lapses on eviction. Reported as
  `Capabilities().DestroyQuarantine`; not implemented on macOS, where the
  replacement mapping has not been run. On Linux the region is replaced with
  `MAP_FIXED`; if that fails, the range is left as it is and `Destroy`
  returns the error, because a failed `MAP_FIXED` can leave a hole another
  mapping now occupies (the case fixed for allocation in 0.8.0).

### Changed

- **`NewBufferFromReader` returns `(*SecureBuffer, error)`, and the buffer's
  `Len` is the number of bytes read.** A source shorter than `size` used to
  give a buffer of `size` bytes with a zero-filled tail and a count the caller
  had to check, so a 20-byte file read as a 32-byte key became a key padded
  with zeros. Now it gives a 20-byte buffer; where a secret must have an
  exact length, check `Len`. An empty source is still refused with `io.EOF`.
  Write `buf, err := NewBufferFromReader(r, size)`.
- **`Capabilities.RegisterScrub` is `Capabilities.RuntimeSecret`**, and its
  `String()` flag is `runtime-secret`. It reports `runtime/secret`, not
  register clearing: since the register clears shipped, `RegisterScrub=false`
  next to `GPRegisterClear=true` read as a contradiction.
- **`HardenProcess` takes no arguments.** Its `context.Context` was unused.
  Write `secmem.HardenProcess()`.
- **`HardenLevel` bits have fixed values:** `HardenNoDump` 1, `HardenNoNewPriv`
  2, `HardenStrictHandles` 4, `HardenNoDynamicCode` 8. They were assigned by
  `iota` after `HardenNone`, which left bit 0 unused and would have moved them
  had a constant been inserted. Code that tests bits by name is unaffected.
- **`redact.Option` is `redact.SanitizerOption`, and it configures the
  constructor only.** Options were functions of `*Sanitizer`, so
  `redact.WithMaxLen(n)(shared)` changed a Sanitizer documented as immutable
  and safe for concurrent use. They now act on unexported settings, and
  `NewSanitizer` copies the rules and allowlist slices, so later changes to
  the caller's slices do not reach it. The new name sits beside
  `HandlerOption`. Code that only passes options to `NewSanitizer` is
  unaffected; code that names the type writes `redact.SanitizerOption`.
- **The memfd_secret tier is attempted on linux/amd64 and linux/arm64 only.**
  It was attempted on every 64-bit Linux, although the isolation proofs have
  only run on those two and the documentation said so. Other architectures
  get the locked anonymous mapping, as 32-bit builds always did.
- **`httpauth`: a `Transport` is built only by its constructors, is
  immutable, and requires a host decision.** It was configured through
  exported fields, so a Transport in use could be changed under concurrent
  requests, could be built incoherently (a Basic transport with a `Prefix`
  it ignored), and, when the host list was left out, injected the
  credential into every request, including after a redirect to another
  domain: this transport sits below `http.Client`, so the Client's own
  stripping of `Authorization` on such a redirect does not apply. Now
  `NewBearer`, `NewHeader` and `NewBasic` take options and return
  `(*Transport, error)`; construction fails with the new `ErrNoHosts` unless
  `WithHosts(...)` or, deliberately, `WithAnyHost()` is given, and with the
  new `ErrInvalidConfig` for a header name that is not an HTTP token, a
  prefix containing CR, LF or NUL, or a malformed host entry; a nil token is
  `ErrNoToken` and a ':' in a Basic username `ErrBasicUsername`, both at
  construction. Migration: `httpauth.NewBearer(tok, nil, "api.example.com")`
  becomes `httpauth.NewBearer(tok, httpauth.WithHosts("api.example.com"))`;
  a `base` argument becomes `WithBase(rt)`, and `AllowInsecureHTTP = true`
  becomes `WithInsecureHTTP()`.
- **`httpauth`: an empty token is refused as "httpauth: token is empty".**
  A live token truncated to nothing used to fail the request with an
  offset-out-of-range error from the buffer. A destroyed, wiped or sealed
  token still reports that state.
- **Error messages:** `ErrDestroyed` reads "secure memory has been destroyed"
  (it covers arenas too); `ErrRuntimeSecretInactive` and the errors
  `HardenProcess` returns carry the `secmem:` prefix like every other error.
  `errors.Is` is unchanged.
- **Documentation:** comments at the top of platform files no longer render
  as part of the package documentation, and exported docs no longer name
  unexported identifiers or source files. Every package's godoc and every
  repository document was checked against the code; the corrections are too
  many to list and change no behaviour.
- **`SecureArena` reuses released slots first-in, first-out.** The free list
  was last-in, first-out, so the slot a caller had just released was the next
  one handed out, and a slice wrongly kept from the old tenant's callback
  pointed at the new tenant's secret at once. A released slot now goes to
  the back of the list. That delays the reuse and does not prevent it: the
  arena documentation now says slots are not isolated from a retained slice
  (the quarantine and `WithClosedAtRest` work on whole mappings), and to give
  a secret its own `SecureBuffer` where that matters. Measured cost: none on
  the contended path, up to about 10% on a serial acquire/release loop over
  a large arena.
- **The core's `go.mod` carries `toolchain go1.27.3`**, the release CI pins.
  A local `go` switches to it by itself; consumers ignore the line. CI moves
  to go1.27.3 and go1.26.10 (GO-2026-6809, `crypto/x509`).
- **The Go pins are checked, not remembered.** `go-current.sh` fails when a
  pin is not the newest patch of its release, when the pin sites disagree, or
  (with `--local`) when the go that runs is not the pin. It runs on every PR
  and every six hours, in `release.sh`, and in the pre-push hook.

### Removed

- **`ErrArenaDestroyed`.** `SecureArena` and `ArenaSlot` methods return
  `ErrDestroyed` after `Destroy`, as buffers do, and `ErrWiped` (which wraps
  it) after `WipeAllSecrets`, so one `errors.Is(err, ErrDestroyed)` covers
  every way an object dies; before, neither sentinel caught both for an
  arena. Use `ErrDestroyed`.
- **`NewSyscallSafeBuffer`.** Use `NewBuffer(raw, WithoutMemfdSecret())`; the
  option (Added, below) works on every constructor.

  *Correction, 2026-12-27:* "Added, below" here and "Changed, below" in the next
  item refer to sections above this one.
- **`HardenSeccomp`.** It was reserved and never set. The remaining
  `HardenLevel` bits have explicit values (Changed, below).
- **`RuntimeSecretEnforced` and the `devmode` build tag.** Whether an
  inactive `runtime/secret` layer is fatal is the application's policy:
  treat `AssertRuntimeSecret`'s error as fatal, or downgrade it behind a flag
  or tag of your own.
- **`HasCLFLUSHOPT`.** It only reported a speed detail; whether the wipe
  flushes is `Capabilities.FlushedWipe`.
- **`TerminationWipeTimeout`.** An exported constant's value is frozen with
  the API. The termination handler still waits five seconds for
  `WipeAllSecrets`, as documented on `InstallTerminationWipe`.

## [0.8.0] - 2026-10-11

Fixes from the October stabilization review, and `Seal` now authenticates
what it leaves at rest. The Windows half of the review's two security
findings is here: a buffer that had been sealed was no longer locked after
`Unseal`, and is again (GHSA-3r5h-2wp7-397v). `Seal` takes a keyed tag over
the dormant bytes and `Unseal` refuses a changed one with `ErrIntegrity`, so a
bit flipped while a key was dormant is never handed out. A borrow on an
emergency-wiped buffer returns `ErrWiped`; a copy of a `SecureBuffer` or
`SecureArena` is an alias of the original, and the zero values are
destroyed; the termination handler's wait is bounded by
`TerminationWipeTimeout`; `ArenaSlot.Release` cannot wipe the slot's next
owner; `no_new_privs` is set on every thread; a refused `memfd_secret`
allocation no longer unmaps memory it does not own. Minor: `ErrIntegrity`,
`WithUnauthenticatedSeal`, `Capabilities.UnauthenticatedSeal` and
`TerminationWipeTimeout` are added; `golang.org/x/sys` moves to v0.49.0,
which raises the floor for every consumer; CI runs on go1.27.2 and go1.26.9.

### Added

- **`Seal` authenticates the dormant bytes; `Unseal` refuses a changed one
  with `ErrIntegrity`.** A Rowhammer flip or a DRAM soft error in a sealed
  page used to come back from `Unseal` as the secret, and a signing key with
  one known bit changed leaks that bit of the real key per signature. `Seal`
  now takes an HMAC-SHA-512 tag over the whole region as it sits at rest —
  on Windows, over the `CryptProtectMemory` ciphertext — under a key derived
  from a 16 KiB prekey locked once per process on the first `Seal` (the
  OpenSSH key-shielding shape, chosen to carry an at-rest cipher later), with
  a fresh nonce per seal and the buffer's identity bound in. `Unseal`
  verifies in constant time before it reads or decrypts; on a mismatch the
  buffer stays sealed and a later `Unseal` verifies again, so a restored bit
  recovers. `Destroy` verifies and reports too, and never skips the wipe.
  `WipeAllSecrets` zeroes the prekey with everything else; the next `Seal`
  allocates a fresh one rather than deriving from zeros.

  Costs and the new surface, a minor bump: the prekey is 16 KiB of lock
  budget per process, and `Seal` and `Unseal` each pay one hash of it and one
  of the region — about 20 µs for a page on a 2025 desktop. If the prekey
  cannot be locked, `Seal` fails. **`WithUnauthenticatedSeal`** is the
  per-buffer opt-out for a process that cannot spare the budget; it is
  reported by the new **`Capabilities.UnauthenticatedSeal`** and named by
  `Warnings()`. **`ErrIntegrity`** is the new sentinel. The derivation
  allocates nothing (pinned by a test) and runs inside a `Scrub` window;
  THREAT-MODEL.md gains a section on Rowhammer and RAMBleed stating what this
  detects, what it does not, and what remains a gap.

### Changed

- **`redact`: the Handler honours `MarshalJSON`, `LogValue` and `GoString`
  inside an `Any` value.** A type whose only self-redaction was one of these
  was walked field by field, so `"***"` behind a bare JSON handler became
  `{v:abc123}` behind this one. The method is now called (on the pointer too
  when it is declared there, and at any depth for a `LogValuer`); a method
  that fails leaves `[REDACTED:marshal_error]`, never the fields. The doc now
  says that a struct with no such method has every field printed, unexported
  and `json:"-"` ones included.

- **`httpauth`: `RoundTrip` no longer modifies the request after the base
  transport returns.** Deleting the header from the clone raced a transport
  still writing it (a response that arrives before the request head is out, a
  cancelled HTTP/2 stream): a data race, and a request head sent without the
  credential. The response's `Request` field is now the caller's request,
  which never carried the value; the clone is left to the transport.

- **A borrow on an emergency-wiped buffer or arena returns `ErrWiped`.**
  After `WipeAllSecrets` the region is left mapped, and until now only the
  mutating methods refused: `WithBytes`, `WithBytesErr`, `CopyOut`, `ByteAt`,
  `ConstantTimeEqual` and `WriteTo` kept succeeding and handed out the zeros,
  as did `ArenaSlot.WithBytes` on a slot acquired before the wipe. A process
  that survived the wipe (`InstallTerminationWipeNoExit`, a handler of its
  own, a recovered panic) could therefore run AES-GCM, X25519, ML-KEM or
  Ed25519 under an all-zero key and be told it worked. All of them now return
  `ErrWiped`, which wraps `ErrDestroyed`, and the callback is not called. The
  pre-wipe slot handle that could still write a fresh secret into a wiped
  slab is closed by the same check. This is a behaviour change: code that
  read a wiped buffer to see zeros gets an error instead. `Len`,
  `IsDestroyed`, `Capabilities`, `Destroy` and `ArenaSlot.Release` are
  unaffected.

- **A copy of a `SecureBuffer` or `SecureArena` value is an alias of the
  original, and a zero value is a destroyed one.** The types are used through
  pointers, but nothing stopped `c := *buf`, and vet's copylocks check does
  not see it. The copy carried its own liveness fields over the shared
  mapping, so after `buf.Destroy()` it still handed out a slice, now over
  unmapped memory or over whatever mapping had reused the address; a copied
  arena kept handing out slots in a slab that was gone. All state now lives
  behind one pointer, as in `os.File`: a copy or an overwrite (`*a = *b`) is
  a second handle on the same buffer, state changed through one is seen
  through all, and `Destroy` on any of them destroys it for all. The
  finalization fallback follows the shared state, so the region is released
  when the last handle is gone. A zero-value `SecureBuffer`, `SecureArena` or
  `ArenaSlot`, which used to dereference a nil lock on every method, now
  behaves as a destroyed buffer or arena, or a released slot. Method sets and
  signatures are unchanged.

- **The local git hooks check what a push would publish.** `install-hooks.sh`
  now installs a `pre-push` hook that runs `check-commits.sh` over exactly the
  commits being pushed — blocked paths, gitleaks per commit, attribution
  trailers, signatures, gofmt — reading the commits rather than the working
  tree, and skipping commits `origin` already has; `pre-commit` scans the
  staged diff for secrets and checks gofmt on staged Go files. All remain
  bypassable with `--no-verify`, deliberately.

### Fixed

- **Windows: a buffer that had been sealed was no longer locked.**
  `PAGE_NOACCESS` takes a page out of the working set and Windows drops its
  `VirtualLock` with it; `Unseal` restored the protection but never the lock,
  so after one `Seal`/`Unseal` the plaintext sat in a pageable page while
  `Capabilities().Mlocked` still said true. `Unseal` now locks the page again
  before it decrypts and stays sealed if the lock is refused. A sealed page
  itself is unlocked ciphertext, which `WINDOWS.md` now says.

- **A refused `memfd_secret` allocation could unmap memory it did not own and
  crash the Go runtime.** The allocator mapped the secretmem file `MAP_FIXED`
  into a guard reservation; when that mmap failed (for example once
  `RLIMIT_MEMLOCK` was spent), the kernel had already removed the middle, and
  the cleanup unmapped the whole reservation, including anything another
  thread had mapped into the hole. The secret and both guards are now one
  secretmem mapping, so no hole exists. **Budget change:** the kernel charges
  the guard pages of that mapping, so each `memfd_secret` buffer costs two
  more pages of `RLIMIT_MEMLOCK`. With one-page secrets and the 8 MiB systemd
  default, that is about 680 `memfd_secret` buffers instead of 2048; past
  that, allocations fall back to mmap+mlock. Other tiers are unchanged.

- **`redact`: a panicking `MarshalText` no longer panics out of the log
  call.** A nil pointer to a type with a value-receiver `MarshalText` (and no
  `String`), or any `MarshalText` that panics, took `logger.Info` down with
  it. The handler now recovers it as slog's own handlers do and writes
  `<nil>` or `[REDACTED:panic]`.

- **`redact`: every byte slice and byte array is rendered as text.** A
  defined byte-slice type, a `[]byte` in an unexported field and a byte array
  reached the sink as a list of decimals that no value rule could match.

- **`redact`: attribute keys split on any punctuation, and `cookies` is a
  sensitive key.** `user[password]`, `user(password)` and similar were one
  glued component and passed the key match, including as `url.Values` map
  keys. The key list now covers every key name the text rules know.

- **`redact`: `Authorization` inside a printed header map, single-quoted
  keys and bracketed keys are caught.** `map[Authorization:[Bearer x]]` lost
  only its scheme and left the credential; `{'password': 'x'}` and
  `user[password]=x` were not matched at all.

- **`redact`: the render cap bounds many small members.** Map keys and field
  names were written past the cap, and a large map had every key formatted
  and sorted before anything was cut.

- **`redact`: the package doc states the entropy rules' single-case and
  prefixed-hex gap.**

- **`httpauth`: `ForceHTTP1` overrides `Transport.Protocols`.** A base that
  enabled HTTP/2 through `Protocols` still negotiated h2 after `ForceHTTP1`,
  because that field is consulted ahead of `ForceAttemptHTTP2` and
  `TLSNextProto` and `Clone` copies it.

- **`httpauth`: the request body is closed when `RoundTrip` fails before
  calling the base transport** (cleartext refusal, missing token, token read
  error), as the `RoundTripper` contract requires.

- **CI: `secmem-crypto`'s `//go:build !race` allocation proofs ran on no
  audited 64-bit lane.** `test-noescape` selected `TestNoHeapEscape` only, so
  the classification, parser, marshal and `BcryptPBKDFInto` proofs ran only on
  linux/386. That job now runs the module's whole suite without `-race`, less
  the residue scans, and gains windows/amd64 legs on both toolchains.

- **CI: the Windows and Darwin source files are linted** (`GOOS=windows` and
  `GOOS=darwin` golangci-lint passes), and windows/amd64 gets the full
  `go vet`.

- **Docs: ADOPTION.md no longer says every helper in the boundary table runs
  in a `Scrub` window.** `NewBuffer`, `NewBufferFromReader`, `ReadFrom` and
  `WriteTo` clear registers on return and open none. ADOPTION.md and
  ENVIRONMENTS.md named `ErrNoSecureMemory` for a refused lock; it is the
  wrapped `mlock`/`VirtualLock` error.

- **Docs: TESTING.md names the `go test` steps that are not skip-audited**,
  and CONTRIBUTING.md no longer hard-codes a required-check count.

- **`examples/hardened-ssh-agent`: a message that fails to arrive in full is
  wiped.** It used to be dropped with whatever part of a key had arrived. The
  example's headline now says keys are never *at rest* on the heap.

- **`examples/hardened-ssh-agent`: `ssh-add -t` lifetimes are enforced on
  the wall clock.** The deadline carried Go's monotonic reading, which stops
  during a suspend, so a key outlived its lifetime by the time asleep.

- **`examples/hardened-ssh-agent`: the default socket directory has a random
  name and is removed on exit.** The pid-named one was left behind and made a
  restart under the same pid fail.

- **`examples/password-login`: `register` refuses a name that already has a
  record** instead of replacing its verifier, and the password prompt removes
  a whole character on backspace, clears on ^U, ends on ^D and refuses other
  control keys instead of storing them in the password.

- **`InstallTerminationWipe` could hang behind one borrowing callback.** The
  handler called `WipeAllSecrets` synchronously, and that call waits for every
  borrow. A callback blocked on I/O, or one that called `Len` or `IsSealed` on
  its own buffer while the wipe was queued, kept the handler from reaching
  the re-raise: every other secret was zeroed, the process ran on, and later
  signals were swallowed by the handler's own registration. The handler now
  waits `TerminationWipeTimeout` (5 s, a new exported constant) and then
  terminates as it would have, with a warning logged. Everything that was not
  borrowed is zeroed by then; the secret inside the stuck callback is not,
  and the installer's documentation says so.

- **Linux: `HardenProcess` set `no_new_privs` on one thread and reported it
  for the process.** The attribute belongs to a thread and is inherited by
  what that thread creates. A Go program has several threads before `main`
  runs and forks a child from whichever one the calling goroutine is on, so
  `os/exec` could still start a setuid binary from another thread while the
  returned level said it could not (measured: 9 of 10 threads without it).
  It is now set on every thread. A binary that links cgo cannot do that; there
  it is set on the calling thread only and `HardenNoNewPriv` is no longer in
  the returned level, where it used to be reported regardless.

- **`DisableCoreDumps` documentation: `RLIMIT_CORE=0` does not stop a piped
  core dump.** The godoc said it stops the entire process from dumping. Linux
  ignores the limit when `core_pattern` is a pipe, the default with
  systemd-coredump or apport, and hands the image to that program. The godoc
  and `ADOPTION.md` now say so and point at `HardenProcess`, whose
  `PR_SET_DUMPABLE=0` does stop it.

- **`ArenaSlot.Release` on one handle from two goroutines could wipe the
  slot's next owner.** The liveness check ran before the region lock and the
  wipe after it, so a Release that waited behind a queued writer resumed
  after the other Release had finished and the slot had been re-acquired, and
  zeroed the new secret. Release now retires the handle by compare-and-swap
  under the lock, before the wipe; the loser does nothing.

- **The package did not compile for `plan9`.** The termination handler named
  `syscall.Signal`, which Plan 9's `syscall` does not have, so a build there
  failed instead of reaching the documented `ErrNoSecureMemory` stub. The
  inherited-ignore record is now per platform.

- **`SecureBuffer.ReadFrom` returned `io.EOF` for a source with nothing in
  it.** `io.ReaderFrom` does not report EOF as an error, and a source with one
  byte was already a successful partial fill. It now returns `(0, nil)`, and
  the count is the number of bytes stored when a concurrent `Truncate` left
  room for fewer than were read. `NewBufferFromReader` still refuses an empty
  source with `io.EOF`, now by decision and documented.

- **`SecureArena.IsDestroyed` turned true before the slab was wiped.** It
  returned the fail-fast flag `Destroy` raises before taking the lock, so it
  said "destroyed" while `Destroy` was still waiting on a borrow that was
  reading plaintext. It now reports true once the slab is wiped and unmapped,
  as `SecureBuffer.IsDestroyed` does. `Acquire` and new borrows are still
  refused from the moment `Destroy` is called.

- **A failed `Unseal` could leave a buffer flagged sealed over unprotected
  plaintext.** On a buffer that was read-only when sealed, `Unseal` decrypts
  and then re-applies the read-only protection; if that last step failed it
  returned with the sealed flag set and the page read-write, and a `Seal` in
  response returned nil without protecting anything. The failure path now
  seals the buffer again (cipher and page protection) before it returns.

- **An emergency wipe that could not run left the region filed as wiped.**
  The pass moves a region to the janitor's wiped set, with its canary layout
  erased, before it wipes. When write access could not be restored and the
  wipe was skipped, the region stayed there: a later `Destroy` would not
  report an overflow, and the set documented as "already zero" held a live
  secret. A skipped region now goes back to the live set as it was.

- **Windows: a `kernel32` without the WER exclusion exports panicked every
  allocation.** The two calls were made without checking that the export
  resolves, which `LazyProc` answers with a panic. Absence is now what the
  comment always promised: the allocation is reported as not excluded
  (`Capabilities().NoDump` false).

- **Windows: `Seal` on an area of 4 GiB or more encrypted only part of it.**
  `CryptProtectMemory` takes its length as a DWORD and the length was passed
  unchecked, so the cipher covered the size modulo 2^32 and the buffer was
  recorded as ciphertext. Such an area is now refused and `Seal` returns the
  error.

- **Windows: `EnsureMemlockLimit` turned a hard working-set limit soft.** It
  read the process's quota flags and then wrote both limits back with the
  soft flags, so a minimum the application or its launcher had made hard grew
  in size and lost its enforcement. The flags that were read are now written
  back unchanged.

- **`Capabilities.Warnings` no longer warns about fork inheritance on
  Windows, which has no fork**, and the Go-heap line names the real exposure
  (not locked, dumpable, not wiped on free) instead of a collector that
  copies secrets, which Go's does not. `Probe`'s documentation now says that
  a failed probe allocation and an unsupported platform produce the same
  report.

- **Linux: a Scrub window that could not block the preemption signals was
  reported as suppressing them, and ran unpinned.** `AsyncPreemptSuppressed`
  was a build-time constant and the window dropped its thread pin on the
  failure path. A failed mask call (a seccomp filter on `rt_sigprocmask`) now
  keeps the pin, which the register clear depends on, and
  `Capabilities().AsyncPreemptSuppressed` reports false from then on. The
  signal-set helper also takes its word width from the type instead of
  assuming 64 bits, which was wrong on 386 and arm for a signal above 32.

- **`Scrub` and `ScrubErr` swallowed `panic(nil)` under
  `GODEBUG=panicnil=1`.** With that setting the panic recovers as nil, which
  the window read as "fn returned": `Scrub` returned normally and `ScrubErr`
  returned a nil error for a function that never finished. Both builds of the
  window now track whether fn returned and re-raise when it did not.

- **Windows: an unknown page-protection value was applied as read-write.**
  The internal protection mapping sent everything other than "none" and
  "read" to `PAGE_READWRITE` and returned success. It now refuses a value it
  does not know.

- **Tests: the Windows residue scan could lose the kernel's answer**, counting a
  locked page as unlocked, because the `QueryWorkingSetEx` entries were
  stack-allocated and passed by raw address; the call now goes through
  `LazyProc.Call`, a failed query fails the scan, and a failing assertion
  prints each hit's address, region and raw attributes. The three
  `secmem-crypto` allocation-count tests compare measured floors rather than
  single `AllocsPerRun` samples against constants, after one failed on
  runtime noise.

## [0.7.0] - 2026-10-02

Fixes from the adversarial review, and CI on both supported Go releases.
`redact.Handler` no longer takes a `SecureBuffer` apart through an unexported
field — the path that put secret bytes into a log line and then faulted on the
guard page — and `InstallTerminationWipe` wipes when the process inherited an
ignored signal. Every secret byte written into a `SecureBuffer` is accounted
for, a read-only arena slab and the emergency wipe agree, `ByteAt`, `SetByteAt`
and `Truncate` are tightened, and `release.sh` signs its tag and cleans up. CI
runs every job on go1.27 and the toolchain-dependent ones on go1.26 as well.
Minor: `golang.org/x/sys` moves to v0.48.0, which raises the floor for every
consumer, and the `go` directive is `1.26.0`; no exported API changed.

### Changed

- **CI tests the two Go releases upstream supports.** Every job runs on the
  newest (go1.27.1, up from 1.26.6); the jobs whose answer depends on the
  toolchain — the test suite on Linux and Windows, the runtimesecret build,
  the no-heap-escape gates and the residue scans on both build modes and on
  Windows — also run on the oldest supported release (go1.26.8), which is
  the floor the modules declare, as an `[oldstable]` matrix leg named by a
  fixed label so a patch bump never renames a required check. Lint, the
  vulnerability and secret scans, cross-compilation, API compatibility, the
  examples and the 386/arm64 lanes run once. golangci-lint moves to v2.14.0,
  the first line built with go1.27 (v2.12.2 could not typecheck its standard
  library). The `go` directives stay at 1.26.0.

- **Documentation: what Windows measures, and that RSA and ECDSA stay
  gated.** Every entry point classified *Protected* leaves nothing on
  windows/amd64 either, and the *Protected at rest only* rows leave the same
  copies as a Linux legacy build. Two platform differences are now stated from
  measurement rather than reasoning: locked pages there are readable by any
  process with `PROCESS_VM_READ`, so the scan finds the buffers' own contents
  (there is no `memfd_secret` equivalent), and `Scrub` cannot block Go's
  asynchronous preemption, because Windows has no signal to block — a control
  that spins inside a window with a secret in the registers leaves about
  thirty copies of it in memory the window does not wipe, surviving collection
  and `Destroy`. No real entry point showed that, their operations being too
  short, but it is not ruled out for a long one. `PROTECTION.md` also records
  the decision on RSA and ECDSA: they stay refused on a build that cannot
  erase their copies, because the only fix is forking the standard library's
  fips140 signing paths and `bigmod` into this module — thousands of lines
  where a mistake leaks the key rather than failing a test — and it sets out
  what to do instead (a TPM, HSM or KMS; a short-lived signing process; or
  `AllowHeapTransients()` recorded as a residual for a rarely-used key).

- **CI: the `test-noescape` job runs the no-heap-escape gates through the
  skip audit**, so a rename that empties the `-run` pattern fails the step
  instead of passing as "no tests to run". The header comment now names
  exactly which test steps are audited and which run plain `go test`, and
  why; the skip-allowlist README's lane table gained `test-noescape` and the
  `windows-residue.txt` row.

- **`examples/hardened-ssh-agent`: bounded connections.** Each request has
  30 s to arrive in full (a per-message read deadline, re-armed every message,
  with a matching write deadline) and at most 64 connections are served at
  once, excess connections waiting in the kernel backlog, so a client that
  connects and sends nothing can no longer pin a goroutine indefinitely;
  shutdown closes live connections and returns promptly. The LOCK/UNLOCK
  Argon2id derivations deliberately stay serialised under the keyring lock,
  and the code and README now say what that bounds (one 64 MiB working set,
  one guess per derivation time) and what it costs. A new test file proves
  the deadline, the cap and the shutdown on the wire against the real accept
  loop; the README's threat model gained an availability section.

- **`examples/password-login`: one answer for a refused login.** The example
  returned "no such user" before any Argon2 work, so both the message and the
  timing revealed whether an account existed, in a file whose stated lesson
  is constant-time verification. A refused login now returns the single error
  "login failed" whether the user is unknown or the password is wrong, an
  unknown user costs the same Argon2id derivation (against a fixed dummy
  record), and the reason is available only at debug log level; tests pin
  both properties.

### Fixed

- **`redact`: the Handler no longer takes a `SecureBuffer` or `Secret` apart
  when it finds one in an unexported field.** The reflection walk that renders
  a `KindAny` value follows pointers at every depth, and could not call the
  redacting `Format`/`String` of a value reached through an unexported field,
  so it rendered the value's fields instead. For a struct such as
  `conn{id string; key *secmem.SecureBuffer}` that meant printing the secret's
  bytes as decimal numbers into the log line, then indexing `region.outer`,
  whose first element is the PROT_NONE guard page: an unrecoverable fault on
  a single `slog.Info` call, or — for a secret of about 16 KiB and up, where
  the render cap was reached first — the secret in the sink. The stdlib text
  handler on the same struct logs a pointer address, so the handler
  PITFALLS.md recommends as the backstop was worse than none for this shape.
  A value the walk cannot Interface() whose type (or pointer type) implements
  `fmt.Formatter`, `fmt.Stringer`, `fmt.GoStringer`, `error`,
  `slog.LogValuer`, `encoding.TextMarshaler` or `json.Marshaler` is now
  replaced by `[REDACTED:unexported]` and never descended into; a value it can
  Interface() honours `fmt.Formatter` as well as `error` and `fmt.Stringer`
  (only the latter two were honoured before). And a pointer reached through
  an unexported field is no longer dereferenced at all — it renders as
  `<ptr>`, as fmt renders any nested pointer as an address — so even a
  defined type with the methods stripped (`type mine secmem.SecureBuffer`)
  behind such a field is not taken apart; only a value of such a type held
  directly in a nested struct still is, exactly as fmt would. Regression
  tests log every secmem type from unexported fields through the handler, in
  text and JSON,
  and assert nothing of the secret reaches the sink in either form. The
  render cap now also bounds a single `[]byte`, `String()` or `MarshalText`
  result, where it bounded only their sum.

- **`InstallTerminationWipe` terminates a process that inherited its signal
  as ignored.** The Go runtime respects an inherited `SIG_IGN` for `SIGINT`
  and `SIGHUP`: `Notify` still delivers the signal, so the wipe ran, but
  `Stop` restored the ignore, and the re-raise then succeeded as a system call
  and was discarded by the kernel. The handler concluded the disposition owned
  the exit, and the process ran on with every buffer reading as zeros — the
  state the installer's documentation called worse than not wiping and
  believed only Windows could reach. Any `cmd &` in a non-interactive shell
  script hands its child SIGINT ignored in exactly this way. The installer now
  records, before `Notify`, which of its signals are ignored at install time
  (the only moment `os/signal.Ignored` reports the inherited state) and treats
  such a signal as impossible to re-raise: the default installer exits with
  `forcedExitStatus` (130 on unix, the shell convention for SIGINT, whichever
  of the handler's signals it was; `STATUS_CONTROL_C_EXIT` on Windows), the
  NoExit one warns and stays installed. A unix test re-executes the test
  binary through
  `sh -c 'trap "" INT; exec …'`, confirms the child inherited the ignore,
  signals it after the handler is installed, and requires it to exit with that
  status rather than report survival.

- **Every secret byte written into a `SecureBuffer` is written into a
  registered one.** `NewBuffer` and `NewSyscallSafeBuffer` copied the caller's
  bytes into the region and registered it with the janitor afterwards, so a
  `WipeAllSecrets` landing in between could not see the buffer, while the
  caller's copy had already been wiped. They now register first and copy
  under the exclusive lock; a copy that finds the region already
  emergency-wiped destroys the buffer and returns `ErrWiped`, the same refusal
  every other mutator gives a dead buffer.

- **A read-only arena slab and the emergency wipe compose.** The janitor
  restores write access to wipe and deliberately leaves the slab writable so a
  slot acquired before the wipe can still be released, but the arena's own
  read-only flag stayed set: `ArenaSlot.Release` refused with `ErrReadOnly`
  for a protection no longer in force, so the slot could never be returned,
  and `SecureArena.ReadOnly` was still accepted on the dead slab,
  re-protecting the page the janitor had left writable for that release.
  `ReadOnly` and `ReadWrite` now return `ErrWiped` after the emergency wipe,
  like every other state change on a dead object, and `Release` of a pre-wipe
  slot succeeds. The wiped flag is set only when the wipe actually ran: a pass
  that cannot restore write access leaves the region exactly as it was and
  reports it, so `Release` keeps refusing on a slab that is still read-only
  (pinned through a test seam, since `mprotect` does not fail on a live
  private mapping in practice).

- **`ByteAt` and `SetByteAt` clear the registers on return**, as every other
  accessor does; they were the two that did not, and one secret byte still
  passes through a register. The borrow-path register proof covers them.

- **`Truncate` clamps the borrowed slice's capacity to the new length**, so a
  callback cannot re-slice back over the tail it just wiped. The tail was zero
  and inside the buffer's own allocation, so nothing was exposed; the borrow
  now reaches exactly the live bytes.

- **Documentation: a write through a borrowed slice on a read-only buffer or
  slab faults.** `ErrReadOnly`'s doc said misuse "never crashes", which is
  true of the mutating methods and not of a write made through the slice
  `WithBytes` hands out — no supported OS has sub-page protection, and the
  accessor cannot know what the closure will do. `ReadOnly`, `ErrReadOnly` and
  PITFALLS.md §5 now say so.

- **CI: the nightly fuzz workflow fails when it fuzzes nothing.** The target
  listing ran under `|| true`, so a module that stopped compiling, or a
  failing `go list`, produced a green run with zero fuzzing; discovery
  failures and a run with no target now fail the job.

- **CI: the `argon2-workspace-ran` check cannot pass vacuously.** It grepped
  only for `--- SKIP` lines, so a renamed test matched nothing and passed; it
  now also requires at least one passing test per `-run` pattern
  (`ScrubClearsVectorRegs` only on amd64, the sole architecture whose files
  define it).

- **`release.sh` signs the tag and cleans up after a failed verify.** The
  tag was created with `git tag -a` (unsigned unless `tag.gpgSign` is set)
  and then verified; on failure the script died with the tag in place, and
  every later run died at "already exists locally" until it was deleted by
  hand. It now uses `git tag -s` and deletes the tag before dying. The
  `curl ... || echo "000"` fallbacks, which turned an unreachable proxy into
  HTTP "000000" and the wrong error message, are gone.

## [0.6.0] - 2026-09-13

Registers and residue. `Scrub` and `ScrubErr` clear the general-purpose
registers as well as the vector ones, and the borrow and copy paths clear both
when they return — each found by `secmem-crypto`'s new out-of-process residue
test and proven by a register dump. The `Scrub` panic path, a janitor race that
could strand a locked mapping and a stale arena handle are fixed.
`secmem/redact` redacts by attribute key and `secmem/httpauth` refuses to send
a credential over cleartext http. `PROTECTION.md` sets out what each key type
is protected against. Minor, with breaking changes: `redact.NewHandler` takes
options, `redact.Handler` and `redact.Rule` are no longer comparable, and
`httpauth` refuses cleartext injection unless the caller opts in.

### Added

- **Independent oracles for claims that rested on a syscall's return value,
  and a CI that cannot pass over a skipped proof.** On Linux the lock, dump,
  fork and THP flags are now read back from the kernel's own `/proc/self/smaps`
  record on both allocation tiers, and the KSM opt-out is proven under
  `PR_SET_MEMORY_MERGE` in the new root lane, which also repeats the
  `memfd_secret` extraction proof as root with every environmental skip turned
  into a failure. On Windows the process mitigations are read back through
  `GetProcessMitigationPolicy`, and the WER registration through WER's own
  unregister result. The region wipe itself is fuzzed
  (`FuzzWipe_RegionReadsBackZero`: `Truncate`, `WipeAllSecrets`, slot
  release, read back as zero). Every test step runs through
  `internal/skipaudit`, which prints each skip with its reason and fails the
  job on any skip not on the lane's allowlist; the vector-clear proof's
  control is pinned to `Scrub`'s source; the stub platforms are
  compile-checked; and `secmem-crypto` and `secmem-lint` are built and tested
  against their released dependencies on every PR. Test and CI changes only —
  no library code changed. Where a proof does not exist the wording now says
  so: the WER exclusion is reported by the registration call, not verified by
  a dump, and the wipe's cache flush is structural, not measured.

- **`PROTECTION.md`: what each key type is protected against, and by how
  much.** One page with three levels — protected, protected at rest only, not
  protected — for every key type and algorithm entry point, the residue
  scenario that measures each, and what each level leaves open per attack
  (swap, dumps, another process reading memory, an in-process disclosure bug,
  code execution, kernel and physical attacks, accelerators, side channels),
  with the measurement's own limits. Linked from the README, the threat model,
  the adoption guide and the `secmem-crypto` README.

- **`ADOPTION.md`, and two more pitfalls.** An adoption guide for putting the
  library into an existing service: inventory the secrets, classify each as
  INTERNAL (the plaintext never leaves a buffer) or EXTERNAL (it must cross
  out, so the job is one short-lived copy per crossing and a written residual),
  draw the boundary map of crossings against the helpers that handle them, and
  size the locked-memory budget with a formula over buffers, arenas,
  workspaces and transients. `PITFALLS.md` gains a secret inside a decoded
  JSON document (a field type that unmarshals straight into a buffer, and why
  `json.NewDecoder` and `io.ReadAll` defeat it) and writes to globals or
  caches inside a `Scrub` window. Documentation only.

- **`secmem/redact`: `Handler` redacts by attribute KEY, not only by value.**
  `slog.String("password", "hunter2")`, `logger.With("token", t)`,
  `slog.Group("db", slog.String("password", …))` and a `[]byte` or struct
  under a `client_secret` key all reached the sink in full, because the
  handler only ever looked at values and `hunter2` on its own has no
  credential shape. An attribute whose key is in the sensitive set now has
  its whole value replaced with `[REDACTED:key]` whatever its kind — string,
  bytes, number, group (as a whole), Any, or an unresolved `LogValuer`. Keys
  are compared case-insensitively as a whole and as components split on
  `_`, `-`, `.`, `/`, digit runs and CamelCase, so `DB_PASSWORD`,
  `db.password`, `accessToken` and `x-api-key` all match, and a
  multi-component entry such as `api_key` matches across a `WithGroup("api")`
  and a `key` attribute. A `WithGroup` whose name is sensitive redacts every
  attribute beneath it. `DefaultSensitiveKeys` lists the set (password,
  passwd, pwd, pass, passphrase, secret, token, access/refresh/id_token,
  api_key, authorization, auth, bearer, cookie, set_cookie, session,
  private_key, signing_key, credential(s), client_secret and a few more);
  `WithSensitiveKeys` extends it and `WithoutDefaultSensitiveKeys` drops the
  defaults. `NewHandler` takes the options variadically, so existing calls
  compile unchanged; a function value of the old type no longer matches, and
  `Handler` is no longer comparable. `gorelease` reports both as
  incompatible.

- **`secmem/redact`: `Rule.Filter`, and `Rule.Tag` documented as a template.**
  A `Filter func(match string) bool` on a rule vetoes individual matches, for
  heuristics a regex cannot express; the built-in base64 rule uses it. `Tag`
  has always been passed through `ReplaceAllString`, which expands `$1`; that
  is now documented, and the new URL rules rely on it to keep the part of a
  match that is not the credential. The func field makes `Rule` no longer
  comparable: comparing `Rule` values with `==`, or using them as map keys,
  no longer compiles.

- **`secmem/httpauth`: `ForceHTTP1`.** Returns a clone of an `*http.Transport`
  (or of `http.DefaultTransport`) that negotiates HTTP/1.1 only —
  `ForceAttemptHTTP2` off, an empty `TLSNextProto` map, `h2` dropped from the
  TLS config's ALPN list — for callers who want the credential kept out of
  HTTP/2's per-connection HPACK dynamic table. The package doc's residual list
  now states that table precisely: the bundled http2 client inserts every
  header field, `authorization` included, into the 4 KB table without marking
  it sensitive, where it lives until evicted or the pooled connection closes,
  and the encoder's scratch buffer holds it until the next request. The list
  also gains the HTTP/1 header writer's pooled sorter (the `[]string` holding
  the value stays reachable from a `sync.Pool` until the next header write
  anywhere in the process) and `httptrace.WroteHeaderField`. A test proves
  the recipe produces an HTTP/1.1 request against an h2-enabled server.

### Changed

- **`secmem/httpauth`: the credential is no longer sent over cleartext http
  unless the caller opts in.** `Transport.Hosts` compared only the host, so
  with `Hosts=["api.example.com"]` a plain `http://api.example.com/` URL, or
  an https→http redirect on that host, carried the bearer token in the clear.
  A request for an admitted host whose scheme is not https now fails with
  `ErrInsecureScheme` — it is not forwarded bare, because a silent 401 would
  hide the downgrade — unless `Transport.AllowInsecureHTTP` is set or the
  host is listed with an explicit scheme: `"http://localhost:8080"` admits
  cleartext for that host alone, `"https://api.example.com"` admits only TLS,
  and a bare entry admits https (and http only with the flag). The empty
  filter follows the same rule. A request to an unlisted host is still
  forwarded untouched. This breaks any caller that was injecting over plain
  http, which is the point; set `AllowInsecureHTTP` or an `http://` entry to
  keep doing it deliberately. A redirect test with a TLS server bouncing to a
  cleartext one pins the refusal.

- **`secmem/redact`: `Handler` renders `Any` values to one sanitized string.**
  A struct, map, slice, `[]byte`, `fmt.Stringer` or a `LogValuer` resolving
  to any of those used to pass through the handler untouched, carrying its
  secrets to both text and JSON sinks. Such a value is now rendered to a
  `%+v`-like text by a reflection walk — which applies the sensitive-key set
  to struct field names and map keys along the way and treats `[]byte` as
  text — then sanitized and emitted as a single string attribute. The
  structured shape is lost at the sink: a JSON handler writes a string where
  it used to write an object or array, and bytes as text rather than base64.
  Numbers, bools, times, durations and a nil `Any` are untouched.

- **`secmem/redact`: `WithMaxLen` truncates before the rules run.** The cut
  used to come after the rules on each pass, so it bounded the output but
  not the work. It now happens before the first pass (at a rune boundary),
  which is what makes the cap a bound on what a hostile input can cost, and
  again after each pass if the tags grew the result. `Sanitize` stays
  idempotent. The `pem_private_key` rule moves from `CommonProviderRules`
  to `DefaultRules` — the format is vendor-neutral — and the recommended
  order is now `append(CommonProviderRules(), DefaultRules()...)`, because
  the default base64 heuristic no longer needs `=` padding and would
  otherwise tag a real provider token as `base64_secret` first.

- **`Capabilities.Warnings` says what `VirtualLock` does not do.** On
  Windows a locked report now carries one more line: `VirtualLock` pins pages
  into the process working set, not into physical memory, and when the
  memory manager outswaps an idle process's working set as a whole, locked
  pages go to the pagefile with it. The README matrix cell, the package doc
  and the `Mlocked` field doc say the same; the `EnsureMemlockLimit` code
  records why the working-set minimum stays soft (a hard minimum does not
  reach locked pages, which the trimmer already skips).

  *Correction, 2026-12-27:* Microsoft's documentation of `VirtualLock` says that
  a page is not written to the pagefile while it is locked. This entry, and the
  warning it added, described an older reading. `WINDOWS.md` has the sources.

- **Documentation: `runtime/secret` erases at the next garbage
  collection.** Several places said a runtime/secret build made the
  standard-library-backed types "contained one GC cycle late" and that
  building with the experiment was the fix for a busy RSA or ECDSA signer. The erasure happens at the first collection after the
  copies become unreachable — up to two minutes in a quiet process — so a key
  used even once a second has copies on the heap almost all the time; the
  README, the threat model, pitfall 11 and the `secmem-crypto` type docs now
  say that.

- **Documentation corrections.** `DESIGN.md` and `PITFALLS.md` no longer say
  the garbage collector moves heap objects (it is non-moving for the heap, as
  `THREAT-MODEL.md` already said); the off-heap rationale is now the real
  one — heap pages cannot be locked, guarded or protected, the GC does not
  zero what it frees, and stacks *do* move. The cache-flush rationale is
  corrected the same way: caches are coherent, so the flush changes nothing a
  CPU read can see; it shortens the time the old bytes remain in DRAM, which
  matters only to DMA or cold-boot capture — out of the threat model, so the
  flush is defence in depth. The amd64 wipe is described as what it is
  (`REP STOSB` and fences, not non-temporal stores); the package doc no
  longer calls the wipe "architecture-specific assembly" on every platform;
  and the `SecureBuffer` header lists every method that takes the exclusive
  lock instead of claiming only `Destroy` does.

### Fixed

- **The borrow and copy paths clear the registers when they return.**
  `WithBytes`, `WithBytesErr`, `ArenaSlot.WithBytesErr`, `CopyIn`, `CopyOut`,
  `ConstantTimeEqual`, `WriteTo`, `ReadFrom`, `NewBuffer` and
  `NewSyscallSafeBuffer` left whatever the copy or the callback had moved
  through the vector and general-purpose registers in place. `secmem-crypto`'s
  residue test copied a 32-byte secret between two locked buffers with nested
  `WithBytesErr` calls and no `Scrub`, then let the goroutine be preempted after
  they returned: about forty fragments of the secret were saved onto its stack
  on every run, on both build modes. Each of those paths now clears both
  register files (on amd64 and arm64) as the last thing before it returns, and
  the same test finds nothing. A preemption landing while a `WithBytes` callback
  is still running is not covered — only a `Scrub` window blocks that — and
  `ByteAt` and `SetByteAt`, which move one byte, are unchanged. Proven by a
  register dump after each path with a plain-call control, shown to fail with
  the clear removed from `WithBytes` and `CopyIn`. Cost: about 2.6 ns per borrow
  (15.4 to 18.0 ns for a `WithBytes` on a Core Ultra 7 265KF).

- **`Scrub` and `ScrubErr` clear the general-purpose registers too.** On the
  legacy path they cleared only the vector registers, on the stated grounds
  that a clear of the general-purpose ones could not be shown to reach
  anything. `secmem-crypto`'s residue test showed the cost: on linux/arm64 a
  32-byte secret copied between two locked buffers inside a window left one of
  its halves in the registers `memmove` moved it through (R6/R7, R12/R13), and
  the next asynchronous preemption after the window — when the signal is no
  longer blocked — saved them onto a goroutine stack, where they survived GC
  and `Destroy`. The Go ABI has no callee-saved general-purpose registers, so
  nothing live is in them at the call: the window now zeroes every one a callee
  may clobber (all but SP, BP and R14 on amd64; all but R18, R28, R29, R30 and
  RSP on arm64) right after the vector clear, through one `clearRegisters`
  call. Proven like the vector clear, by planting a pattern and dumping the
  registers, with the same pinned no-clear control; shown to fail with the
  clear removed. Reported as `Capabilities.GPRegisterClear` (`gp-clear` in
  `String`), with a warning when neither it nor `RegisterScrub` is in force —
  a new exported field. The `runtime/secret` path calls it too, redundantly.

- **`secmem/redact`: the allowlist was quadratic in the message.** Every
  entropy match re-scanned `message[:matchStart]` with every allowlist
  pattern. On the default configuration 41 KB took 0.85 s, 205 KB 22 s and
  410 KB 145 s. The allowlist is now indexed once per rule application (one
  `FindAllStringIndex` per pattern, then binary search per match): the same
  inputs take 33 ms, 160 ms and 320 ms. An allowlist match still exempts an
  entropy match that begins where it ends, and now also one it contains
  entirely. A scaling test and a 400 KB benchmark pin it.

- **`secmem/redact`: the default rules missed common credential shapes.**
  Verified against the previous rule set: `Authorization: Bearer <JWT>` and
  `Authorization: Basic …` (the auth rule needed `=`/`:` right after `auth`,
  and a JWT has no `=` padding for the base64 rule); `AWS_SECRET_ACCESS_KEY=…`
  (only the non-secret `AKIA…` id was caught); `passwd=`, `pwd=`, `pass=`,
  `passphrase=`, `secret_key=`, `private_key=`, `signing_key=`,
  `credentials=`; `postgres://user:PASSWORD@host`; `?code=` and other
  credential query parameters; `Cookie:`/`Set-Cookie:`; `0x` + 64 hex (`\b`
  does not fall after `x`); unpadded and base64url tokens; `password => x`;
  JSON-escaped `\"password\":\"x\"`; `password%3Dx`; `OPENAI_API_KEY=` (`\b`
  does not fall after `_`); and every body line of a PEM block, because the
  CRLF rule tagged the line breaks before the base64 rule ran and the PEM
  rule only ever matched the header. Each has a rule now — Authorization
  with any scheme, Cookie, URL userinfo and query, the extra key spellings,
  JWT, bare Bearer, a PEM rule that matches header through footer and runs
  before CRLF, a base64 rule that accepts unpadded and base64url runs
  (screened by a mixed-case-plus-digit filter so paths and identifiers stay
  put), and a hex rule that accepts `0x`. `CommonProviderRules` gains
  fine-grained GitHub PATs, GitLab PATs, OpenAI-style `sk-` keys, `ASIA`
  temporary AWS ids and the AWS secret key by name. Tests cover both
  directions: every shape above is redacted, and UUIDs, allowlisted commit
  hashes, module and file paths, long identifiers, `bypass=`, `token_type=`,
  `password_length=` and `Bearer authentication required` survive unchanged.

- **`Scrub` and `ScrubErr` now scrub the frames that were live when the
  callback panicked.** The legacy (non-`runtime/secret`) window ran its
  stack wipe from a deferred call. When the callback panics, the runtime
  runs deferred calls from `gopanic`'s frame, which sits *below* the frames
  still live at the panic; the 32 KiB wipe therefore landed under the
  residue, not on it. Measured: a callback filling 2 KiB at each of four
  recursion levels and panicking from the deepest left 2048/2048 marker
  bytes behind — identical to no `Scrub` at all. The window now runs the
  callback through a helper that recovers the panic, clears the vector file
  and burns the band once those frames are dead, then re-raises — so the
  panic appears to originate from `Scrub`, as `runtime/secret.Do` does.
  `runtime.Goexit` inside the callback remains best-effort and is documented
  as such. Regression test: `TestScrub_ScrubsLiveFramesOnPanic`.

- **A GC cleanup racing `WipeAllSecrets` can no longer strand a locked
  mapping.** The cleanup consulted the registry before taking the region's
  lock, while the wipe passes took the lock first and briefly held the region
  in *neither* set. A cleanup that looked in that window found nothing,
  returned, and was consumed for good; the pass then parked the mapping in
  the wiped set with no path left to reclaim it — a leaked, still-locked
  mapping until process exit. The passes now move the region between sets in
  one registry operation, and the cleanup peeks, locks, then re-resolves
  under its own exclusive lock, the same order the passes use. Regression
  test: `TestJanitorRelease_ConcurrentWithWipePass_ReclaimsMapping`, which
  forces the interleaving.

- **`ArenaSlot.WithBytes` checks the handle's generation under the region
  lock.** The check ran first and the lock was taken afterwards, so a
  borrower that passed it and then waited for the lock (any queued writer
  parks new readers) resumed holding a slice into a slot that had meanwhile
  been released, wiped, re-acquired and written by a new owner — and read or
  overwrote that owner's secret with no error. The check now runs after the
  lock, immediately before the slice is produced. A release that runs
  concurrently with the callback itself remains the single-owner rule's to
  prevent, as documented. Regression test:
  `TestArenaSlot_StaleHandleRefusedUnderLock`, which forces the interleaving.

- **Janitor registration keys are 64 bits wide end to end.** The key was
  minted as `uintptr(counter)`; on a 32-bit target that wraps after 2^32
  registrations, after which a new registration silently overwrote a live
  one and the older buffer's `Destroy` would have wiped and unmapped a
  different live buffer with no lock held. The maps, the owners' fields, the
  cleanup argument and `LockOrder` are `uint64` now, and a registration whose
  key is already in use (or zero) is refused with an error from the
  constructor rather than absorbed.

- **`Probe` no longer fires the "INSECURE fallback in use" warning on
  platforms without secure memory.** The warning fired from the stub
  allocator, which `Probe` uses to report what the platform provides; it now
  fires from the constructor gate, only when `WithInsecureFallback` is
  actually used.

## [0.5.0] - 2026-09-07

Two boundary-hardening pieces: `Scrub` and `ScrubErr` clear the vector
registers after every window, and `secmem/httpauth` injects a credential per
request from a `SecureBuffer` instead of keeping it in an `http.Header`.
Adds `Capabilities.VectorRegisterClear` and a package, hence minor.

### Added

- **`Scrub` and `ScrubErr` clear the vector registers after the callback
  returns.** Vectorised crypto keeps its working state in the vector file — an
  AES round key in XMM, a BLAKE2b or ChaCha state in YMM, an Argon2 block row
  in X0–X7 — and nothing in the Go runtime ever clears it, so on the legacy
  path the last values a window computed stayed readable in the registers of
  whichever thread ran it until something else happened to overwrite them. The
  frame wipe cannot reach registers, and `scrub_legacy.go` carried a TODO
  refusing any register scrub without an empirical test that it reaches the
  residue, because the ABI reloads general-purpose registers around the call
  that would clear them. Vector registers are different: the Go ABI treats
  every one as caller-saved scratch (X15 is a fixed zero, and re-zeroing it is
  harmless) and reloads none of them around a call, so a clear destroys
  nothing live and does reach what the callback left. Both `Scrub` paths now
  run one as the first deferred call after `fn` — normal return and panic
  unwind alike, before the frame wipe and before the thread pin is released:
  `VZEROALL` on amd64 (sixteen `PXOR`s without AVX) plus `VPXORQ` over
  Z16–Z31 where AVX-512 is present, since `VZEROALL` does not reach them, and
  `VEOR` over V0–V31 on arm64. On the `runtime/secret` path it is redundant
  belt-and-braces and says so. The clear needs the goroutine on the thread
  that holds the residue, so the window now pins with `runtime.LockOSThread`
  on Windows and Darwin as well, where before nothing was pinned; the pin is
  not a suppression and `AsyncPreemptSuppressed` stays false there — a
  preemption landing before the clear can still copy the register file into
  runtime buffers, which the clear does not reach. Proven, per the TODO's
  rule, by `scrub_vecclear_test.go` with a test-only `internal/regprobe`
  package (its own package because a `_test.s` is assembled into the
  production package): a non-zero pattern is planted in the registers inside
  a window and read back all zero after `Scrub`, `ScrubErr`, and a `Scrub`
  whose `fn` panics; a control that runs the window's exact exit sequence
  without the clear must show the pattern surviving, and a zero there is a
  failure, not a skip. The panic case is bounded honestly: after the clear
  the runtime's own stack walk to the next frame with defers copies its
  bookkeeping through one vector register (`runtime.(*unwinder).initAt`, 16
  bytes of X14 on go1.26), so the proof measures that footprint with a
  panicking control and requires zero everywhere outside it. Executed on
  windows/amd64 with AVX (no AVX-512, so the Z16–Z31 proof skipped there and
  runs on the CI runners that have it); the arm64 clear is compile-checked
  locally and proven only by the CI arm64 job. Not covered, unchanged:
  general-purpose registers on the legacy path. Reported as
  `Capabilities.VectorRegisterClear` (`vector-clear` in `String`), with a
  warning when neither it nor `RegisterScrub` is in force. Adding a field is
  exported API, so the next core release is a minor bump. `secmem-crypto`'s
  Argon2 fork carries its own copy of the amd64 clear from before this
  landed; it can drop it once it requires the core release that includes it.

- **`secmem/httpauth` — an `http.RoundTripper` that injects the credential
  per request from a `SecureBuffer`.** Every cloud SDK and API client takes
  its token as a `string` and keeps it for the client's lifetime, which puts
  the secret on the GC heap — unlocked, unwiped, dumpable — for the life of
  the process. `httpauth.Transport` holds the token in a `SecureBuffer` and
  builds the header value on each request: `NewBearer` for `Authorization:
  Bearer`, `NewHeader` for any header and prefix (`X-API-Key`), `NewBasic`
  for RFC 7617 with the password never becoming a string of its own. The
  value is assembled in wiped scratch inside a `ScrubErr` window, so on a
  runtime/secret build the runtime erases it once unreachable, and the
  header is deleted from the sent request as soon as the base transport
  returns, whether it succeeded or not. The caller's request is never
  modified. The residual, stated in the package doc as plainly as
  `ExposeString` states its own: the per-request string is unavoidable and
  cannot be wiped, only made unreachable early; the bytes in the connection's
  write buffer and TLS records are out of reach. Also documented, and tested
  in both directions: the transport sits below `http.Client`, so the Client's
  rule of dropping `Authorization` on a cross-domain redirect does not cover
  what is injected here — with no host filter the credential follows a
  redirect to the other host. `Hosts` is the answer; the constructors take it
  as their trailing argument so the example form, `NewBearer(tok, nil,
  "api.example.com")`, is the safe one. Adding exported API makes the next
  core release a minor bump.

### Changed

- **Guard-page fault proofs run out-of-process.** Recovering a hardware fault
  in-process trips a Go runtime bug on windows/amd64 with AMX-capable CPUs
  ([golang/go#81238](https://github.com/golang/go/issues/81238)): the OS
  exception frame overruns the goroutine stack and corrupts the heap below it,
  which is what the Windows CI job's two crashes were. Each probe now faults in
  a re-exec'd child and is proven by the runtime's own `unexpected fault
  address` report at the announced address, not by the child merely dying;
  two control cases pin that. Test harness only — `SetPanicOnFault` is armed
  nowhere in library code, so using secmem was never affected. The daily
  Windows soak workflow, which existed to sample the crash, is retired. Scope
  and evidence in `WINDOWS.md`.

## [0.4.0] - 2026-09-07

The external security review, closed. Its one HIGH and every MEDIUM landed in
the train PRs; this release also carries the long tail of LOW and INFO findings,
each fix paired with a regression test shown to fail against the unfixed code —
except two where nothing observable from Go exists to test: the `memfd_secret`
close-on-exec flag (the descriptor is closed before the constructor returns)
and the placement of HKDF's Extract step inside its scrub window. Both are
listed under "Deliberately not proven" in `TESTING.md`.
Adds `InstallTerminationWipeNoExit` and `SecureBuffer.LockOrder`, hence minor.

*Correction, 2026-12-27:* the "one HIGH" was not named when this was written,
and which entry it was is not recorded.

### Changed

- **`release.sh` now refuses a stale in-repo dependency instead of passing it.**
  The ordering check only asked whether the required version was *published*.
  The failure it exists to prevent — the permanently inert
  `secmem-crypto/v0.3.0` — required a version that was published perfectly well;
  it was simply the previous one, because the tag was cut before the floor-raise
  PR merged. The gate therefore reported success on exactly the case it was
  written to catch. It now also requires that version to be the newest published
  one, fails closed when the proxy cannot be reached, and honours
  `SECMEM_ALLOW_STALE_DEP=1` for a deliberately older floor.

- **Nightly fuzzing covers every package and preserves failing inputs.** Targets
  were listed in the module root only, so `redact.FuzzSanitize` never ran, and a
  crash or hang input died with the runner — the reason a 2026-09-04
  `FuzzArgon2Params` timeout could not be diagnosed. The workflow now walks all
  packages and uploads any new `testdata/fuzz` input as an artifact.
  `staticcheck` is pinned to `2026.2.1` rather than tracking `latest`.

### Added

- **`InstallTerminationWipeNoExit`** — `InstallTerminationWipe` without the
  forced exit, for callers whose own handler owns termination. Adding exported
  API makes the next core release a minor bump.

- **`SecureBuffer.LockOrder`** — a process-unique, lifetime-stable ordinal.
  A caller that must hold two buffers' locks at once (a constant-time comparison
  of two secrets) can acquire them in ascending ordinal and never deadlock
  regardless of argument order. It lets `secmem-crypto` retire its address-based
  lock ordering, and the "sound while the GC does not relocate heap objects"
  caveat with it, at its next floor raise.

### Fixed

- **`Secret.ConstantTimeEqual` no longer deadlocks on a reversed comparison.**
  It took its two read locks in argument order, so `a.ConstantTimeEqual(b)` and
  `b.ConstantTimeEqual(a)` running concurrently acquired them in opposite
  directions; the writer-preferring lock makes the cycle routine (a `Destroy` or
  an emergency wipe queues a writer), and once wedged both buffers are
  unreachable for `Destroy` and `WipeAllSecrets` too. It now acquires in a fixed
  global order by `janitorKey`, a process-unique counter that assumes nothing
  about object placement — the ordinal `SecureBuffer.LockOrder` now exports.

- **Constructors now wipe the caller's input on failure, not only on success.**
  `NewBuffer`, `NewSyscallSafeBuffer` and `NewSecret` warn that the input is
  zeroed and must not be reused — but every error path returned with the
  plaintext intact. A caller following the warning does not wipe it themselves,
  so an allocation failure left the secret in an ordinary heap slice they
  believed was gone. The wipe is now deferred so future error paths cannot forget
  it. A retry after `ErrNoSecureMemory` therefore has nothing left to copy, and
  does not need one: that error depends only on the platform and on
  `WithInsecureFallback`, both knowable up front via `Probe`.

- **`Scrub`'s "nothing sensitive is on the abandoned copy" was false.** The entry
  wipe orders the stack growth, but `morestack` copies the *whole* stack, so the
  abandoned segment carries whatever the CALLER already had on its stack — a key
  in a local, or residue from an earlier operation — and returns to the stack
  pool unwiped, unreachable from Go. Added to the documented limits rather than
  left as a claim. Also corrects the stale "a no-op on other architectures",
  which has not been true since `scrubframe_arm64.s` landed.

- **`InstallTerminationWipe` now terminates the process on Windows instead of
  wiping and running on.** `os.Process.Signal` there implements only `os.Kill`
  and rejects `os.Interrupt` and SIGTERM, and the console event that triggered
  the handler has already been consumed — so the re-raise was a guaranteed
  no-op. Measured with a real `CTRL_C_EVENT` delivered to a child in its own
  process group: the first Ctrl-C wiped every secret and the process kept
  running, exiting only on a *second* one.

  That left it in the one state `WipeAllSecrets` does not support. The wipe
  deliberately leaves regions mapped so a late read returns zeros rather than
  faulting, a trade justified entirely by imminent termination — and reads
  still **succeed**. A surviving process therefore holds every key buffer
  readable and full of zeros, so an application treating the signal as "begin
  shutdown" can sign with an all-zero key or derive from zeros and be told it
  worked. Worse than either terminating or never wiping.

  secmem now exits with `0xC000013A` (`STATUS_CONTROL_C_EXIT`) — verified
  identical to the status Windows produces for an un-intercepted Ctrl-C, so no
  parent, batch file or CI step can tell a wrapped process from an unwrapped
  one. Unix is unchanged: the re-raise is a real `kill(2)` and already worked.

- **The emergency wipe could zero a different, live buffer without holding its
  lock.** The janitor keyed each registration by its mapping's base address.
  That is unique for a mapping's lifetime but not across lifetimes: free a
  region and the OS may hand the same base to the next allocation, which then
  registers under the identical key. `wipeInPlace` resolves a key, drops the
  janitor lock to wait on that region's lock, then resolves the key *again* — so
  a wipe blocked on a buffer that was destroyed during the wait could wake,
  resolve the key to the buffer now occupying that address, and zero it with
  `lockHeld=true`, i.e. with no lock on it at all. That races the new buffer's
  accessors and its `Seal`, which flips the pages to `PAGE_NOACCESS` mid-write.

  Reachable from the exact API combination the package documents as
  concurrency-safe: `WipeAllSecrets` running while one buffer is destroyed and
  another is allocated. Registrations are now identified by a counter, which
  cannot be reused, and the re-resolution additionally matches on the lock the
  caller actually holds — so the wipe is safe even if the key scheme changes
  again. Found by an external adversarial review; the reporter also flags it as
  a candidate mechanism for the unexplained one-off `windows/amd64` runtime
  corruption, since a stray write into re-handed address space lands in whatever
  the allocator gave that range next.

- **`memfd_secret` descriptors are now close-on-exec.** The fd was created with
  no flags and stayed inheritable across `ftruncate`, the guard reservation and
  the `MAP_FIXED` — so a `fork`+`exec` from any other goroutine in that window
  handed the child a live descriptor to the secret pages, making the strongest
  allocation tier the one that leaked across `exec`. The flag is `O_CLOEXEC`,
  not the `FD_CLOEXEC` the man page names: the kernel tests `flags & O_CLOEXEC`
  and `EINVAL`s anything else, so the wrong bit would have silently dropped
  every allocation to the weaker anon path. An `EINVAL` is retried bare with
  `fcntl(F_SETFD)` instead, so a kernel that disagrees still gets close-on-exec
  and never a tier downgrade.

- **`InstallTerminationWipe` no longer claims to terminate the process on
  Windows.** `os.Process.Signal` there supports only `os.Kill` and rejects both
  `os.Interrupt` and SIGTERM, so the re-raise was a guaranteed no-op whose error
  was discarded: the process ran on past Ctrl-C with every secret already
  zeroed, while the documentation said it exited. The failure is now logged and
  the platform limit is documented. The behaviour is deliberately not escalated
  to a forced `os.Exit`, because the installer promises never to take the exit
  away from a co-installed graceful shutdown.

  *Correction, 2026-12-27:* this describes a step on the way to the release, not
  0.4.0 itself. In 0.4.0 `InstallTerminationWipe` does end the process on
  Windows, as the earlier entry on the same subject says.

- **`redact` credential rules missed the shape structured logs actually emit.**
  The Tier-1 patterns were `field[=:]\s*\S+`, which requires the separator to
  follow the key immediately — so `{"password": "hunter2"}` matched nothing at
  all and went to the sink in full. `\S+` also stops at the first space, so
  `password="hunter 2 correct horse"` was only partly masked, leaving the rest
  of the secret in the message. All five fields are now built by one helper that
  allows a quoted key and consumes a quoted value whole.

- **`redact`'s CWE-117 backstop passed the C1 controls it claimed to strip.**
  `stripNonPrintable` tested `r >= 32 && r != 127`, which lets every C1 code
  point (U+0080–U+009F) through while the doc comment said C0/C1. That includes
  U+009B, the single-character CSI, which a terminal decoding the stream as
  Latin-1/ISO-2022 acts on exactly as it would on the two-byte `ESC [` the ansi
  rule strips — so the backstop was bypassable by spelling the escape
  differently. Invalid UTF-8 bytes are now reported as redacted rather than
  silently becoming U+FFFD.

- **`redact`'s allowlist switched itself off when its label appeared twice.**
  `isAllowlisted` used `FindStringIndex`, which returns the EARLIEST match, and
  compared that match's end against the credential's start. A message mentioning
  the label anywhere earlier therefore failed the comparison and redacted a
  value the allowlist existed to exempt. All occurrences are now considered.

- **`redact.Handler` misfiled `WithAttrs` attributes into groups opened later.**
  It held them and re-added them to every record, so the inner handler emitted
  them at whatever nesting it had reached — meaning
  `log.With("req", id).WithGroup("db").Info(...)` produced
  `{"db":{"req":…}}` instead of `{"req":…,"db":{…}}`, violating the positional
  guarantee in `slog.Handler`'s contract. They are now handed to the inner
  handler at the point they are added, which is where that decision belongs.

- `WipeAllSecrets` no longer lets one borrowed buffer strand another's secret.
  The emergency wipe's second pass blocked on the deferred regions sequentially,
  in map-iteration order. Because `tryWipeInPlace` defers a region whose lock is
  held at the instant it looks — including momentarily — a buffer that was
  merely mid-`WithBytes` during the first pass could be serialized behind a
  genuinely stuck borrow and keep its plaintext for as long as that borrow ran.
  That is precisely the hostage situation the two-pass split exists to prevent,
  reintroduced by the second pass itself. Each deferred region is now waited on
  independently, so ordering cannot matter. Present since the two-pass wipe
  landed, and reachable on any `WipeAllSecrets` call — including from
  `InstallTerminationWipe` — whenever a second buffer was in use at the moment
  the wipe began.

- **`ArenaSlot.Release` no longer reports a spurious canary violation after an
  emergency wipe.** `WipeAllSecrets` zeroes the whole slab, canary strips
  included, and leaves it mapped; `Release` re-verified the strip without
  checking the arena's wiped flag, so every release after an emergency wipe
  returned `ErrCanaryViolation` — documented as a memory-safety bug report — for
  an overflow that never happened. It now skips the check (not the wipe) once the
  arena is wiped, as the janitor side already did.

- **`Seal` fails closed when the cipher rollback also fails (Windows).** On an
  mprotect failure Seal rolled the in-place cipher back; if that decrypt also
  failed it returned unsealed with the contents still ciphertext, so accessors
  handed out ciphertext as the secret and a retried Seal double-encrypted. It now
  stays sealed — the only state whose invariants still hold, and `Unseal`
  recovers it — and never runs the cipher over already-encrypted contents.

- **`EnsureMemlockLimit` no longer truncates the request or lowers a raised
  limit.** On windows/386 a request above 4 GiB wrapped through `uintptr` and was
  still reported as met; and two concurrent callers could each read the old limit
  and have the smaller one clobber the larger raise. The request is now bounds-
  checked against `uintptr`, the value returned is what was actually set, and the
  read-check-set is serialized.

- **The Linux frame-release step is no longer inert.** `madviseBeforeFree`
  advised `MADV_DONTNEED` on a still-mlocked region, which the kernel refuses
  with `EINVAL`, so the documented "release frames" step — and the
  unwiped-release fallback that leaned on it — did nothing. It now uses
  `MADV_DONTNEED_LOCKED`, accepted on both the anonymous and `memfd_secret`
  tiers; the per-tier guarantee is documented, and a failure on the
  unwiped-release path is surfaced rather than swallowed.

- **`scrubframe_arm64.s` carries the build constraint its amd64 counterpart
  has**, so `go vet` no longer fails on the linux/arm64 `runtimesecret`
  configuration, where the assembly was compiled without its Go declaration.

- **CPU feature detection checks the maximum CPUID leaf before querying leaf 7.**
  On a processor whose maximum basic leaf is below 7 the unguarded query returned
  another leaf's data, which could be read as a false `CLFLUSHOPT` flag and
  select a wipe path the CPU does not support.

- **The preempt window refuses to restore on the wrong OS thread.** If the
  scrubbed `fn` unbalanced `runtime.LockOSThread`, the goroutine could migrate
  mid-window and the restore would unmask signals on the wrong thread, leaving the
  original thread's `SIGURG`/`SIGPROF` blocked for the process lifetime — no
  async preemption, invisible to the profiler. The contract is now documented and
  a violation is detected rather than silently leaking.

- **The termination-wipe handler stays installed after a survived signal.** It was
  one-shot: with `InstallTerminationWipeNoExit` on Windows, or a co-installed
  handler on Unix, the process survives the first signal — but the wipe handler
  had already exited, so a secret created afterward would not be wiped on a second
  signal. It now re-arms when the process is left running. With
  `InstallTerminationWipeNoExit` on Windows that means a second Ctrl-C wipes
  again rather than ending the process on the default disposition —
  termination is the caller's, as NoExit promised.

- **Darwin gets a zero-on-release backstop for the teardown that never reaches
  the wipe.** A region released while still mlocked — the janitor's
  release-unwiped branch, or the kernel tearing down a process that died before
  the janitor ran — is now advised `MADV_ZERO_WIRED_PAGES` at allocation, so the
  kernel zeroes its frames on unwire. `freeSecretMem` no longer munlocks first:
  munmap unwires as part of deletion and is the only unwire that honours the
  advice (an explicit munlock clears the flag without zeroing). The limits are
  documented in the code from the XNU sources: full coverage for a writable
  region on macOS 26+, one page per entry on older kernels, and nothing for a
  sealed or read-only region on new kernels — no Darwin mechanism zeroes frames
  behind a mapping the process cannot write.

## [0.3.0] - 2026-08-16

The result of the library's first adversarial audit. Every finding below was
reached from the source rather than reported in the field, so nothing here is
known to have bitten anyone — but two of them are the kind that would never have
announced themselves: a compiler barrier that was not one, and an emergency wipe
that leaked the mappings it wiped.

`ErrWiped`, `Capabilities.FrameScrub`, and `Capabilities.AsyncPreemptSuppressed`
are the only API additions and nothing was removed, so the change is backward
compatible (confirmed by `gorelease`). Behavior changes that the type surface
does not show are listed under **Changed** — read that section before upgrading.

### Fixed

- **The portable wipe's compiler barrier was not a barrier.** `secureWipe` on
  every architecture without wipe assembly — everything except amd64 and arm64
  — zeroed via `subtle.ConstantTimeSelect(1, 0, b[i])`. With a constant selector
  that whole expression folds to a constant `0` at compile time, leaving exactly
  the plain zeroing loop over never-read-again memory that it was written to
  protect from dead-store elimination. Go's compiler does not currently remove
  that loop, so this is a latent hole rather than a known leak, but "does not
  currently" is not a guarantee and the package's entire promise rests on the
  zeros reaching memory. The wipe now takes its zero byte from a package-level
  atomic (not a compile-time constant), reads every byte back into an
  accumulator, and publishes the accumulator to a second atomic, so the stores
  are provably observed. Verified in the GOARCH=386 disassembly: both loops and
  both atomics survive.
- **`WipeAllSecrets` no longer leaks the mappings it wipes.** It deliberately
  leaves regions mapped so a late read returns zeros instead of faulting on
  freed memory — but nothing ever completed the unmap, so the address space and
  the locked pages were held until process exit. Wiped regions are now retained
  separately, and a later explicit `Destroy` — or the GC cleanup once the
  wrapper is unreachable — finishes the reclaim. That is safe where the
  emergency path is not: both run with no accessor in flight.
- **One slow borrow no longer holds the whole emergency wipe hostage.** Wiping a
  region takes its exclusive lock, so a buffer parked inside a `WithBytes`
  callback cannot be wiped until that callback returns — correct, since zeroing
  memory a callback is reading is a data race. But the single blocking pass
  meant one slow borrow delayed every *other* secret in the process, in registry
  map order. The wipe now runs a non-blocking pass first and blocks only on what
  is left, so a stuck borrow delays only its own buffer.
- **A `Destroy` racing the emergency wipe no longer strands the mapping.** The
  blocking wipe pass removed a region from the registry *before* taking its
  lock, leaving a window in which the key was in neither the live set nor the
  wiped set. A `Destroy` already queued on that same lock reached the janitor
  inside that window, found nothing to free, reported success, and never
  unmapped; the retain that landed afterwards then filed the region where
  nothing collects it. The GC-cleanup path was worse, since its cleanup is
  stopped and never runs again. The lock is now held across the whole take /
  wipe / retain sequence. Reached by the exact API pair `WipeAllSecrets`
  documents as safe to use concurrently.
- **`memfd_secret` mappings now apply `MADV_DONTFORK`, and report whether it
  took.** The L4 mapping is `MAP_SHARED`, so a forked child did not inherit a
  copy-on-write snapshot of the secret pages — it shared the live ones. `noFork`
  was reported `false` without anything having been attempted. It is now
  attempted and the outcome reported honestly per allocation.
- **windows/386 did not compile.** The WER dump-exclusion size bound was written
  `int(^uint32(0))`, whose constant overflows `int` on a 32-bit word. Widened to
  `uint64`, and the cross-compile matrix gained the windows/386 row that would
  have caught it — nothing else in it is both Windows and 32-bit.

### Added

- `ErrWiped` — returned by every mutating method after `WipeAllSecrets` has
  emergency-wiped the object, and by `SecureArena.Acquire`. Previously those
  calls succeeded, which let a process that kept running write a *fresh* secret
  into a region the emergency wipe had already reported as handled. Reads still
  work and return the zeros. It wraps `ErrDestroyed`, so existing
  `errors.Is(err, ErrDestroyed)` checks keep working unchanged; test for
  `ErrWiped` only to tell "the process emergency-wiped this" apart from "the
  owner destroyed this".
- **Asynchronous-preemption suppression inside `Scrub` windows (Linux).** Go's
  non-cooperative preemption is signal-delivered, and `runtime.asyncPreempt`
  saves the entire user register file — general purpose and vector — onto the
  goroutine stack at an arbitrary instruction boundary. Land one inside a cipher
  round and a copy of live key material is written to the stack at an offset
  nothing chose and nothing tracks. `Scrub` now blocks SIGURG for the duration
  of its window, so that spill cannot happen. Cooperative preemption is
  untouched, so the collector still reaches the goroutine through ordinary calls
  — but a window whose callback contains an unbounded loop with no function
  calls offers no cooperative preemption point either and will stall `suspendG`;
  keep callbacks short and call-bearing, which the borrowing contract already
  asks for. Unavailable on Windows (preemption there rewrites thread context
  rather than delivering a signal, and nothing in userspace can mask that) and
  on Darwin (no `PthreadSigmask` in `x/sys/unix`).
- **arm64 scrub-frame assembly.** `Scrub`'s stack-band burn was amd64-only and
  silently did nothing elsewhere; arm64 now has a real implementation.
- `Capabilities.FrameScrub` and `Capabilities.AsyncPreemptSuppressed` — report
  whether the two mechanisms above are real on the running platform rather than
  leaving callers to infer it. Both feed `Warnings()`.
- **THREAT-MODEL.md gains a stack-residue section** enumerating what `Scrub`
  reaches, what it does not, and — stated separately — which of the gaps are
  constraints of the Go runtime or the OS rather than defects. KERNELS.md and
  TESTING.md record the verified kernels and the contention measurements behind
  the lock rework.

### Changed

- **`SecureArena` per-slot bookkeeping dropped from 90 to 16 bytes** — measured
  at 4096 × 32-byte slots, where the Go-heap index went from 1.88× the locked
  slab it describes to 0.34×. For a type whose stated purpose is hundreds of
  short-lived per-session keys, the metadata previously cost nearly twice the
  secrets. Three changes got there: `slotMeta` now carries one `atomic.Uint64`
  generation that encodes liveness in its low bit (even = free, odd = live)
  instead of a separate flag padded to a cache line; the free list is an
  intrusive `int32` link inside `slotMeta` rather than a separate `[]int`; and
  the canary zones are a fixed-size descriptor regenerated on demand rather than
  a materialized `[][2]int` costing 16 bytes per slot.
- **The arena borrow path is now lock-free.** Slot liveness is one atomic load
  and compare against the handle's generation, with no mutex on the read side.
- **`SecureArena.Acquire` and `LiveCount` are O(1)**, not a scan over every
  slot. A consequence worth knowing: after any `Release`, `Acquire` hands out
  the most recently freed slot rather than the lowest free index. A fresh arena
  still hands out 0, 1, 2, … Nothing documented the old order, but code that
  depended on it will observe the change.
- **`NewArena` now rejects `count > math.MaxInt32`** with an error, rather than
  overflowing the intrusive free link quietly.
- **The buffer read-write lock has an atomic read fast path.** The read side
  sits under every `SecureBuffer` access and every `ArenaSlot` borrow, and it
  previously took a mutex in both directions. Measured, that was ~85% of the
  cost of an arena borrow at 16 cores, and aggregate throughput *fell* as cores
  were added — goroutines borrowing entirely disjoint secrets were serializing
  on it. Readers now enroll with a single atomic add and take no mutex unless a
  writer is involved. Writers stay on the mutex-and-cond slow path, so every
  blocking state remains durably blocked under `testing/synctest`. Writer
  preference is unchanged.
- **`WipeAllSecrets` documents that it can block**, which it always could. A
  borrowing callback that never returns blocks it forever; the alternative would
  be zeroing memory a callback is actively reading. The two-pass wipe contains
  the cost to the offending buffer. If your shutdown path must be bounded, run
  it in its own goroutine and exit on a timer — the first pass will have done
  its work regardless.
- **`EnsureMemlockLimit` documents that it disarms an implicit guard.** A
  bounded `RLIMIT_MEMLOCK` is incidentally what stops an oversized `NewArena`
  from killing the process: `NewArena` requests its locked slab before its
  Go-heap slot index precisely because a refused slab returns an error while a
  refused heap allocation is `runtime.throw`, which no `defer` and no `recover`
  survives. Raising the budget raises that ceiling with it; raising it to
  unlimited removes it. If you raise it and then size arenas from something
  outside your control, bound the count yourself.
- **The `RLIMIT_MEMLOCK` guidance is now measured rather than folklore.** The
  ceiling is `RLIMIT_MEMLOCK / pagesize` buffers exactly, and current
  systemd-based distributions default it to 8 MiB — 2048 buffers at 4 KiB
  pages, measured on stock Ubuntu 26.04/amd64 and Armbian/arm64 — not the
  historical 64 KiB kernel default that allowed about a dozen. Read the runtime
  limit rather than designing against either number.

## [0.2.0] - 2026-07-19

A bug-fix release for the core `secmem` module, and the reason to upgrade
promptly: v0.1.0 could **crash the process** on a documented API sequence.
`ErrReadOnly` is the only API addition, so the change is backward compatible
(confirmed by `gorelease`).

### Fixed

- **Read-only buffers and arenas no longer fault the process on a mutating
  call.** `ReadOnly()` sets the region to `PROT_READ`, but the mutating methods
  did not check for it, so a `SecureBuffer.CopyIn`, `SetByteAt`, `Truncate`, or
  `ReadFrom` — or an `ArenaSlot.Release`, which wipes the slot — issued after
  `ReadOnly()` wrote to the read-only page and crashed the process with SIGSEGV.
  They now return the new `ErrReadOnly` at the API boundary instead, honoring
  the "misuse returns an error, never crashes" contract. `Release` refuses
  without wiping — the slot stays acquired, and `ReadWrite` then `Release`, or
  `Destroy`, completes the wipe. Surfaced by the new lifecycle fuzzers.
- **Read-only state now survives a `Seal`/`Unseal` cycle on every platform.**
  The Windows seal cipher (`CryptProtectMemory`) encrypts in place, so `Seal()`
  on a read-only `SecureBuffer` failed there while succeeding on Linux. `Seal`
  now lifts the read-only protection for the encrypt and `Unseal` restores it,
  so a read-only buffer sealed for dormancy is still read-only when it wakes —
  the physical page protection always matches the flag.

### Added

- `ErrReadOnly` — the sentinel returned by the mutating methods and
  `ArenaSlot.Release` when the buffer or arena is in the read-only
  (`PROT_READ`) state. Call `ReadWrite` before mutating.
- `FuzzBufferLifecycle` and `FuzzArenaLifecycle` — state-machine fuzzers that
  drive a buffer or arena through arbitrary operation sequences against a
  model, asserting that misuse always returns the right sentinel and never
  panics or faults. They found the read-only faults fixed above.
- `DESIGN.md` — why the layered protections are arranged as they are — and
  `PITFALLS.md` — the common secure-memory mistakes and their correct forms.

## [0.1.0] - 2026-07-16

First tagged release of the core `secmem` module.

### Added

- `SecureBuffer` — off-heap, page-locked secret storage with borrowing-closure
  access (`WithBytes`/`WithBytesErr`), copy-out/in, sealing, read-only
  protection, and deterministic wipe on `Destroy`.
- `WipeAllSecrets` and `InstallTerminationWipe` — opt-in emergency wiping. The
  library installs **no** signal handler by default (importing it never touches
  process-global signal state); a consumer either calls `WipeAllSecrets` from
  its own shutdown handler or opts into `InstallTerminationWipe`, a cooperative
  termination-signal handler that deregisters only its own channel and never
  resets or ignores other handlers.
- `SecureArena` — a single locked slab of fixed-size slots for many small,
  short-lived secrets at O(1) OS overhead, with ABA-guarded acquire/release.
- `Secret` — a leak-safe value type that renders as `[REDACTED]` through
  `fmt`, `encoding/json`, and `log/slog`.
- `Capabilities` and `Probe` — honest, per-allocation and per-platform
  reporting of which protections are actually in force, with `Warnings()` and a
  one-line `String()`.
- Guard pages and an overflow canary bracketing every allocation; a linear
  over/under-flow faults or is caught on destroy. On Linux this includes the
  `memfd_secret` `MAP_FIXED`-into-a-reservation construction.
- `Scrub` / `ScrubErr` — register, stack, and heap residue erasure via
  `runtime/secret` where available (`GOEXPERIMENT=runtimesecret`), with a
  best-effort stack-frame wipe elsewhere.
- Fail-closed policy on platforms with no lockable off-heap memory:
  constructors return `ErrNoSecureMemory` unless `WithInsecureFallback()` is
  passed.
- Process-hardening helpers: `HardenProcess` (dumpable=0 and no-new-privs on
  Linux; Arbitrary Code Guard and strict handle checks on Windows),
  `DisableCoreDumps`, and `EnsureMemlockLimit`.
- Platform dump/copy hardening applied by the allocator: `MADV_DONTDUMP` /
  `MADV_DONTFORK` / `MADV_NOHUGEPAGE` / `MADV_UNMERGEABLE` on Linux; WER dump
  exclusion and a kernel-keyed sealed-state cipher (`CryptProtectMemory`) on
  Windows.
- `secmem/redact` subpackage — a configurable `Sanitizer` and an `slog.Handler`
  wrapper for boundary-level log scrubbing (credential masking and CWE-117
  injection neutralization). Standard library only.
- `KERNELS.md` — a log of the Linux kernels the suite has been executed on, with
  the guard-fault, `memfd_secret`-isolation, and canary proofs recorded per row.
  Now includes real **arm64** (Ampere Altra) and a spread of amd64 kernels
  (5.10 → 7.x) run on disposable cloud hardware.
- `ENVIRONMENTS.md` — how secmem behaves across root / non-root / rootless and
  constrained `RLIMIT_MEMLOCK`, and why `memfd_secret` availability is a kernel
  `CONFIG_SECRETMEM` property rather than a version guarantee.

  *Correction, 2026-12-27:* both the build option and the version matter. Before
  Linux 6.5 a kernel with `CONFIG_SECRETMEM=y` still has the call switched off
  unless it is booted with `secretmem.enable=y`. `ENVIRONMENTS.md` has the
  details.
- `TESTING.md` — the verification companion to the guarantee matrix: every
  security claim mapped to the test that proves it, or the stated reason it
  cannot be (the fused wipe+munmap, the structural constant-time argument).
- CI now runs the `GOEXPERIMENT=runtimesecret` variant (so the
  register/stack/heap erasure integration tests actually execute) and executes
  the suite on 32-bit x86 rather than only compiling it; a
  `testing.AllocsPerRun` gate enforces no-heap-escape on the borrow/copy/
  compare paths.

### Fixed

- `SecureBuffer`, `SecureArena`, and `ArenaSlot` now redact themselves under
  every formatting and logging path (`fmt`'s `%v`/`%+v`/`%s`/`%x`, `Println`,
  error-wrapping, `log/slog`) — matching `Secret`'s existing behavior. Without
  this, `fmt`'s default struct printer reflected into the guarded region and
  crashed the process with an unrecoverable hardware fault rather than
  printing anything; the crash, not a plaintext leak, was the actual failure
  mode on every path tested. Found in a pre-release audit; regression tests
  cover all three types, both the pointer and (where a value copy is not
  itself a `go vet` copylocks violation) a dereferenced value.

[0.8.0]: https://github.com/deadpoets/secmem/compare/v0.7.0...v0.8.0
[Unreleased]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.7...HEAD
[1.0.0-rc.7]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.6...v1.0.0-rc.7
[1.0.0-rc.6]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.5...v1.0.0-rc.6
[1.0.0-rc.5]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.4...v1.0.0-rc.5
[0.8.4]: https://github.com/deadpoets/secmem/compare/v0.8.3...v0.8.4
[0.8.3]: https://github.com/deadpoets/secmem/compare/v0.8.2...v0.8.3
[1.0.0-rc.4]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.3...v1.0.0-rc.4
[0.8.2]: https://github.com/deadpoets/secmem/compare/v0.8.1...v0.8.2
[1.0.0-rc.3]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/deadpoets/secmem/compare/v1.0.0-rc.1...v1.0.0-rc.2
[0.8.1]: https://github.com/deadpoets/secmem/compare/v0.8.0...v0.8.1
[1.0.0-rc.1]: https://github.com/deadpoets/secmem/compare/v0.8.0...v1.0.0-rc.1
[0.7.0]: https://github.com/deadpoets/secmem/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/deadpoets/secmem/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/deadpoets/secmem/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/deadpoets/secmem/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/deadpoets/secmem/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/deadpoets/secmem/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/deadpoets/secmem/releases/tag/v0.1.0
