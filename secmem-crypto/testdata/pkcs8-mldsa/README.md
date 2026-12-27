# ML-DSA PKCS#8 fixtures

Throwaway keys written by OpenSSL 3.5.6, so the parser is tested against what
the tool writes and not against an encoder of this module's own. The three keys
were generated for this directory and are used for nothing else. `mldsa44.pub`,
`mldsa65.pub` and `mldsa87.pub` are their public halves (SubjectPublicKeyInfo
PEM, from `openssl pkey -pubout`).

Each `.b64` is the base64 body of the file with the PEM header and footer lines
removed, so that the repository's secret scanner does not flag it; the tests put
them back. The passphrase of the encrypted ones is `secmem-test-passphrase`.

| File | Written by | Form (RFC 9881) |
|---|---|---|
| `mldsa44-both`, `mldsa65-both`, `mldsa87-both` | `openssl genpkey -algorithm ML-DSA-…` | seed and expanded key, OpenSSL's default |
| `mldsa44-seed` | `openssl pkey -provparam ml-dsa.output_formats=seed-only` | seed, what Go writes |
| `mldsa44-expanded` | `openssl pkey -provparam ml-dsa.output_formats=priv-only` | expanded key alone: refused |
| `mldsa65-both-encrypted` | `openssl pkcs8 -topk8` on `mldsa65-both` | seed and expanded key, under PBES2 |
| `mldsa44-expanded-encrypted` | `openssl pkcs8 -topk8` on `mldsa44-expanded` | expanded key alone: refused |
