# Security policy

## Supported versions

Fixes go into the latest release of each module. The three modules are versioned
separately.

| Module | Receives security fixes |
|---|---|
| `secmem` | the latest `v0.8` release and the latest `v1.0.0` release candidate |
| `secmem-crypto` | the latest release |
| `secmem-lint` | the latest release |

Once `secmem` v1.0.0 is released, `v0.8` gets security fixes for another 90 days
and then no more. The date will be stated here. Not every fix is backported to
`v0.8`: the table in the core's changelog says which are.

The changelogs of [the core](CHANGELOG.md#security-fixes) and
[secmem-crypto](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md#security-fixes) list every security fix and the
versions it affects.

## Audit status

secmem has **not** had an independent third-party security audit. The project's
own tests are described in [docs/testing.md](docs/testing.md).

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private reporting instead:

1. Go to the [Security tab](https://github.com/deadpoets/secmem/security).
2. Click **"Report a vulnerability"**.
3. Describe the issue: affected version(s), platform (this matters — see
   [the guarantee matrix](README.md#the-platform-guarantee-matrix), a real
   flaw might only affect one platform/kernel path), and reproduction steps
   or a PoC if you have one.

This opens a private advisory visible only to you and the maintainer, with
its own discussion thread, and supports coordinated disclosure and CVE
assignment through GitHub Security Advisories once a fix lands.

## What counts as a security issue here

In scope:

- A protection the [guarantee matrix](README.md#the-platform-guarantee-matrix)
  claims is provided but is not — e.g. a secret reachable through
  `/proc/self/mem` when `memfd_secret` is reported live, a wipe the compiler
  can elide, a guard page that does not fault.
- A case where `Capabilities`/`Probe` report a protection as active when it
  is not, or where `WithInsecureFallback()` is *not* required but a secret
  ends up on the unprotected heap anyway.
- A copy of key material left outside locked memory by an entry point that
  [docs/protection.md](docs/protection.md) calls *Protected*.

Out of scope: the limits listed in
[docs/threat-model.md](docs/threat-model.md#what-secmem-does-not-protect-against--on-any-platform),
such as cold-boot capture, a privileged reader on a platform without
`memfd_secret`, or code already running inside your process. If you think one of
them is wrong or can be closed, open a public issue.

## Response

Expect a first response within a few days. How long a fix takes depends on its
severity and on whether there is a workaround. Updates go in the private advisory
thread.
