# secmem documents

Start with the [project README](../README.md). It has the platform table and says when
not to use secmem.

**Using it**

- [adoption.md](adoption.md): putting secmem into an existing service, and sizing the lock budget
- [pitfalls.md](pitfalls.md): the mistakes that quietly defeat it
- [upgrading-to-v1.md](upgrading-to-v1.md): moving a program from `v0.8` to `v1`

**What it does and does not protect**

- [protection.md](protection.md): what is protected, per key type and per attack
- [threat-model.md](threat-model.md): what is not protected, and why
- [design.md](design.md): why each mechanism exists, and a glossary
- [cnsa.md](cnsa.md): which algorithms are in CNSA 2.0, and what secmem does not claim

**Evidence**

- [testing.md](testing.md): how each claim is tested, and which are not
- [kernels.md](kernels.md): the Linux kernels the suite has run on
- [linux-environments.md](linux-environments.md): root, non-root and containers on Linux, and turning on `memfd_secret`
- [windows.md](windows.md): how Windows differs, and the builds the suite has run on

Release notes are in the changelog of each module: [secmem](../CHANGELOG.md),
[secmem-crypto](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/CHANGELOG.md) and [secmem-lint](https://github.com/deadpoets/secmem/blob/main/secmem-lint/CHANGELOG.md).
