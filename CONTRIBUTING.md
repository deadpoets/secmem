# Contributing to secmem

Bug fixes, hardening, tests and documentation corrections are welcome.

## Before you write code

For anything beyond a small, obvious fix (typo, off-by-one, a missing test),
open an issue first describing what you want to change and why. A short design
discussion can save a rewritten PR.

## Governance

secmem is BDFL-maintained. **Contributed PRs require an approving review from
[@deadpoets](https://github.com/deadpoets)** — enforced by `CODEOWNERS` plus
branch protection, not by convention.

Changes reach `main` through a PR that passes every required check, on a branch
that also requires signed commits and linear history. The required set covers
Linux, macOS, Windows, arm64, 386, `GOEXPERIMENT=runtimesecret`, the
no-heap-escape gates, the key residue scans, cross-compilation, the examples and
secret scanning. The exact list is in the branch protection settings; not every
job in `ci.yml` is on it.

This is a single-maintainer project, and GitHub does not permit self-approval,
so the maintainer merges their own PRs without a second reviewer, using the
administrator bypass of branch protection. A ruleset on `main` that nobody can
bypass still applies to those merges. It requires signed commits and every
required check except `released-deps`. That job tests `secmem-crypto` against
the published core, so when the published core is what is broken, only a new
core release can turn it green.

## Workflow

1. Fork, then branch off `main`: `feat/…`, `fix/…`, or `docs/…` are the usual
   prefixes.
2. Make the change. Keep the PR scoped to one logical change — a bug fix
   doesn't need a drive-by refactor riding along.
3. Run the full local check before pushing:
   ```sh
   make all    # fmt + vet + test
   make lint   # golangci-lint + staticcheck
   make vuln   # govulncheck
   ```
   CI runs the same checks on every PR, plus the other platforms and a secret
   scan. If your change touches the examples, also run `make examples` (Linux
   and macOS only). If it touches `.github/scripts/release.sh`, run
   `bash .github/scripts/release-test.sh`; CI does not.
4. **Sign your commits.** `main` requires verified signatures. GPG or SSH
   signing both work:
   ```sh
   git config commit.gpgsign true
   git config gpg.format ssh                        # or leave unset for GPG
   git config user.signingkey ~/.ssh/your_key.pub    # SSH signing key
   ```
   GitHub signs the squashed commit it puts on `main`, but it also checks the
   commits on your branch, and [an unsigned one can block the
   merge](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-signed-commits).
5. Open the PR against `main`. Fill in the template — it's short on purpose.
6. Address review feedback as new commits (don't force-push mid-review;
   squash happens automatically at merge).

## What a good change looks like here

The rules in the README's [Honesty first](README.md#honesty-first) apply to
contributions:

- **A guarantee you add must be backed by a test that actually exercises
  it** — a claim in a doc comment with no corresponding test doesn't merge.
  See [`guard_canary_test.go`](guard_canary_test.go) and
  [`memfd_isolation_linux_test.go`](memfd_isolation_linux_test.go) for the
  pattern: don't assert the mechanism worked, prove it (fault the guard page,
  read `/proc/self/mem`, etc).
- **A platform limitation gets reported, not silently skipped.** If a
  protection isn't available on some platform/kernel, that shows up in
  `Capabilities`/`Probe`, not as a quiet no-op.
- **New kernel/OS coverage goes in [`docs/kernels.md`](docs/kernels.md)** — only real
  hardware or a real VM, never cross-compiled-and-assumed.
- No new dependencies without discussion first — the whole point of `secmem`
  is a minimal, auditable surface. The core depends on `golang.org/x/sys`
  only; `secmem-crypto` adds `filippo.io/edwards25519`, `golang.org/x/crypto`
  and `golang.org/x/sys`; `secmem-lint` depends on `golang.org/x/tools` only.
- **A `secmem-lint` finding that is meant carries `//secmem:allow` and the
  reason**, not `//nolint:secmem-lint`, which makes golangci-lint warn.
- **A new exported function in `secmem-crypto`** needs a `Suite:` line in its
  documentation and a line in `cnsaRules` (`secmem-lint/cnsa20.go`). A test
  fails without either.

## Maintaining the forks

`secmem-crypto` carries copies of other people's code: x/crypto's `argon2`,
`blake2b`, `bcrypt_pbkdf`, `blowfish` and `scrypt`, the standard library's
X25519 ladder, ML-DSA key expansion and ML-KEM decapsulation, and the EFF
wordlist. Each code copy exists because the upstream leaves key material in
memory that nothing exported can reach — the reasons are in each fork's
`doc.go`. A copy means the upstream's later fixes are not ours
automatically, so this is the standing procedure for noticing.

**What watches what.**

| Question | Answered by | When |
|---|---|---|
| Does the manifest still match the tree and its own prose? | `secmem-crypto/forks_test.go` | every CI run, offline |
| Are the verbatim parts still identical to the x/crypto the module resolves? | each fork's `upstream_identity_test.go` | every CI run, and on every Dependabot bump |
| Has the standard library changed a function we carry *modified*, or the files beside it? | `TestForks_UpstreamOfModifiedCode`, by recorded hash | every CI run, against the newest Go release |
| Has upstream changed the copied packages since the fork point? | `internal/forkcheck`, via the **Fork Watch** workflow | weekly, and on demand |
| Is there an advisory against the forked code at its fork point (for a standard library copy, in the current Go release)? | the same workflow | weekly |
| Would the next Go release break a stdlib copy or a reflection layout? | Fork Watch's canary job | weekly, against the newest toolchain including release candidates |

`forks.json` is the manifest all of that reads. Run the checker by hand with:

```sh
cd secmem-crypto && go run ./internal/forkcheck        # add -offline to skip the network
```

It diffs upstream **against itself** between the fork point and upstream's
newest release — never against our copy, because a fork-versus-upstream diff
is permanently large (the modifications are the point) and so goes unread.
Upstream against itself is empty in the steady state, which is why a
non-empty result is worth your attention.

**Why Fork Watch reports instead of failing.** An upstream release is an
event outside this repository; a required check for it would block unrelated
work for a reason no pull request can fix. It opens or updates one
tracking issue. The deterministic checks above it stay inside `ci.yml`, where
they are required.

**When upstream has moved.** The diff in the report is the input to one
decision, and the decision is yours, not the tool's:

1. If the change touches code this module carries but does not affect it —
   tests, comments, or a new backend for a platform the fork runs portably,
   say — nothing needs porting, but the record must say why. Add an entry
   to the fork's `reviewed` list in `forks.json` with the release you read
   through and a `reason`, set `unchanged_through` to the same release, and
   say so on the issue. forkcheck then diffs from that review instead of
   from `fork_point`, and prints the reason on every run, so the next change
   is the only thing it reports. When the copied paths did not change at
   all, there is nothing to review: `go run ./internal/forkcheck -update`
   advances `unchanged_through` by itself.
2. If it touches the algorithm, port it by hand. The fork's differential tests
   against upstream (`TestMatchesUpstream` in `internal/argon2` and
   `internal/scrypt`, `TestBlowfish_MatchesUpstream`) and its RFC vectors are
   what tell you the port is faithful; run them before and after. Then move
   `fork_point` in `forks.json` **and** the prose that states it — the manifest
   lists those files, and `forks_test.go` fails while any of them disagrees.
   Drop any `reviewed` entries at or below the new fork point; the manifest will
   not load while one is left.
3. If it is a fix for a vulnerability, treat it as a security fix in this
   module, not as housekeeping: [SECURITY.md](SECURITY.md) applies, and the
   release that carries it says so.

**Never** resolve a drift report by moving `fork_point` without porting the
change, or by advancing `unchanged_through` past a change without a
`reviewed` entry for it. The fields mean "taken from X, upstream's changes
through R read and not ported, and nothing further through Y", and they are the
only record of what the copies contain.

**What none of this covers.** `govulncheck` reads a module's dependency
graph, and a fork is not in one: an advisory against x/crypto's `argon2`
would never be reported against this module's copy by the `vuln` job. That is
what Fork Watch's advisory query is for.

## Reporting a security issue

Do **not** open a public issue for a vulnerability. See
[SECURITY.md](SECURITY.md).

## Code of conduct

Participation in this project is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md).
