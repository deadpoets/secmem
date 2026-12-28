# secmem examples

Runnable programs, smallest first. Each is a separate `main` package in one
`examples` module that always builds against the checkout it lives in.

| example | what it shows | secmem surface exercised |
|---|---|---|
| [`password-login/`](password-login/) | register/login flow that wipes the plaintext password after use, and where a refused login says the same thing, and does the same Argon2 work, whether the account exists or not | `SecureWipe`, `NewEmptyBuffer`, `Argon2DeriveInto`, `ConstantTimeEqual` |
| [`hardened-ssh-agent/`](hardened-ssh-agent/) | **a working SSH agent** — keys off-heap, sealed (encrypted and `PROT_NONE`) while idle, unreadable by other processes where the platform allows; interops with real `ssh-add`/`ssh`; bounds what a hostile local client can cost it (per-message deadline, connection cap, a limit on the list of identities) | nearly all of it: `SecureBuffer`, `Seal`/`Unseal` (dormant-key pattern), `HardenProcess`, `DisableCoreDumps` (via harden), `EnsureMemlockLimit`, `InstallTerminationWipe`, `Probe().Warnings()`, `SecureWipe`, `redact.NewHandler`, `secmem-crypto` signers + `AsSSH` + `Argon2DeriveInto` |

Start with `password-login` to learn the borrowing and wiping idioms in
about 400 lines; read `hardened-ssh-agent` to see them carry a real service.
The agent is a minimal core, with a guide to extending it. It is an example, not
a supported product.

```console
cd examples
go test ./...
go run ./hardened-ssh-agent    # Linux and macOS
```

The godoc `Example*` functions in the library packages remain the quickest
API reference; these programs show the idioms composed under real I/O,
concurrency, and shutdown paths.
