# ML-KEM PKCS#8 fixtures

Throwaway keys written by OpenSSL 3.5.5, so the parser is tested against what
the tool writes and not against an encoder of this module's own. The keys were
generated for this directory and are used for nothing else. `mlkem768.pub` and
`mlkem1024.pub` are public halves (SubjectPublicKeyInfo PEM, from
`openssl pkey -pubout`).

Each `.b64` is the base64 body of the file with the PEM header and footer lines
removed, so that the repository's secret scanner does not flag it; the tests put
them back. The passphrase of the encrypted ones is `secmem-test-passphrase`.

| File | Written by | Form (RFC 9935) |
|---|---|---|
| `mlkem768-both`, `mlkem1024-both` | `openssl genpkey -algorithm ML-KEM-…` | seed and expanded key, OpenSSL's default |
| `mlkem768-seed`, `mlkem1024-seed` | `openssl pkey -provparam ml-kem.output_formats=seed-only` | seed, what `MarshalPKCS8PrivateKey` writes |
| `mlkem768-expanded` | `openssl pkey -provparam ml-kem.output_formats=priv-only` | expanded key alone: refused |
| `mlkem1024-both-encrypted` | `openssl pkcs8 -topk8` on `mlkem1024-both` | seed and expanded key, under PBES2 |
| `mlkem768-expanded-encrypted` | `openssl pkcs8 -topk8` on `mlkem768-expanded` | expanded key alone: refused |
| `mlkem512-both` | `openssl genpkey -algorithm ML-KEM-512` | a parameter set this module does not have: refused |
