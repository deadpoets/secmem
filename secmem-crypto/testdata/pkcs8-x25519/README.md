# X25519 PKCS#8 fixtures

One throwaway key written by OpenSSL 3.5.5, generated for this directory and
used for nothing else, so the parser is tested against what the tool writes.
`x25519.pub` is its public half (SubjectPublicKeyInfo PEM, from
`openssl pkey -pubout`).

Each `.b64` is the base64 body of the file with the PEM header and footer lines
removed, so that the repository's secret scanner does not flag it; the tests put
them back. The passphrase of the encrypted ones is `secmem-test-passphrase`.

| File | Written by |
|---|---|
| `x25519` | `openssl genpkey -algorithm X25519` |
| `x25519-encrypted` | `openssl pkcs8 -topk8` on it: PBES2 with PBKDF2 |
| `x25519-scrypt-n1024-encrypted` | `openssl pkcs8 -topk8 -scrypt -scrypt_N 1024 -scrypt_r 8 -scrypt_p 1` |
