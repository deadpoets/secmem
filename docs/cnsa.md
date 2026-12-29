# secmem and CNSA 2.0

CNSA 2.0 is the list of cryptographic algorithms that the NSA approves for US
national security systems. This page says which algorithms in
[`secmem-crypto`](https://pkg.go.dev/github.com/deadpoets/secmem/secmem-crypto)
are on that list, which are not, and what secmem does not claim.

You need this page if you build something for such a system, or for a customer who
asks for CNSA 2.0. The list is written for those systems. The profiles that
describe it say that it "will not be appropriate for all use cases".

This is a technical reading of public documents. It is not legal or compliance
advice.

## What secmem does not claim

- **secmem is not validated.** No module here has a FIPS 140-3 certificate or any
  other. It has not been [independently audited](../SECURITY.md) either.
- **secmem is not "CNSA 2.0 compliant", and does not make a program so.** Using the
  right algorithm is one part. Validation, protocol settings and approval of the
  whole product are others, and they are not in the hands of a library.
- **ML-KEM and ML-DSA here run outside Go's FIPS 140-3 module**, wholly or in part.
  That is how these types avoid leaving copies of the key on the heap. If a
  validated module has to do the work, use `crypto/mlkem` and `crypto/mldsa`
  directly: see [below](#if-you-need-a-validated-module).

## What is on the list

The suite is ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512, AES-256, LMS and XMSS
([NSA advisory](#sources), table I). As a hash of its
own, SHA-3 is allowed only inside hardware.

| For | In CNSA 2.0 | In `secmem-crypto` |
|---|---|---|
| Signatures | ML-DSA-87 | `MLDSASigner` with `mldsa.MLDSA87()`. Needs Go 1.27 |
| Key exchange | ML-KEM-1024 | `MLKEM1024Key`, `Encapsulate1024` |
| Encryption | AES-256, with GCM in the profiles | `WithAESGCM` with a 32-byte key, with `SealFrom` and `OpenInto` |
| Hashes, and HMAC and HKDF over them | SHA-384, SHA-512 | `HMACSHA384Into`, `HMACSHA512Into`, `HKDFSHA384Into`, `HKDFSHA512Into` (from v0.14.0 on), or `HMACInto` and `HKDFInto` with `sha512.New384` or `sha512.New` |
| Signing software and firmware | LMS, XMSS | not offered |

HashML-DSA is not permitted in the profiles. `MLDSASigner` refuses it. The profiles
leave the ML-DSA context string empty, which is what `MLDSASigner` does unless you
set one.

## What secmem offers that is not on the list

| Helper | Quantum-resistant | NIST-approved | For CNSA 2.0, use |
|---|---|---|---|
| `Ed25519Signer` | no | yes | `MLDSASigner` with ML-DSA-87 |
| `ECDSASigner`, `RSASigner` | no | yes | `MLDSASigner` with ML-DSA-87 |
| `MLDSASigner` with ML-DSA-44 or ML-DSA-65 | yes | yes | ML-DSA-87 |
| `X25519Key` | no | no | `MLKEM1024Key` |
| `MLKEM768Key`, `Encapsulate768` | yes | yes. NIST recommends it as the default size | `MLKEM1024Key`, `Encapsulate1024` |
| `HMACSHA256Into`, `HKDFSHA256Into` | not affected in the same way | yes | `HMACSHA384Into`, `HMACSHA512Into`, `HKDFSHA384Into`, `HKDFSHA512Into` |
| `WithAESGCM` with a 16- or 24-byte key | not affected in the same way | yes | a 32-byte key |
| Argon2, scrypt, bcrypt_pbkdf | not affected in the same way | no | the list names no function for passwords |
| Key files encrypted with PBKDF2, as written by default | not affected in the same way | yes | the list names no function for passwords. `PKCS8PBKDF2SHA512` (from v0.14.0 on) replaces SHA-256, which is not on the list, with SHA-512, which is. The cipher is AES-256-CBC in both |

"Not affected in the same way" means that a large quantum computer breaks RSA and
elliptic curves outright, and does not break hashes and AES. These helpers are off
the list because of their size or their design, not because of quantum computers.

**CNSA 1.0**, the older suite, has ECDSA on P-384 and RSA from 3072 bits
([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151), which itself allows 3072 and
4096 bits only). `ECDSASigner` and `RSASigner` can do both. P-256 is not in it, and RFC 9151 does not name P-521. Neither suite
has Ed25519 or X25519.

Each of these helpers has a line in its Go documentation that starts with `Suite:`
and says the same in short.

## Find the calls in your code

[`secmem-lint`](https://github.com/deadpoets/secmem/blob/main/secmem-lint/README.md#cnsa-20)
has a flag for this, from its v0.9.0 on. It is off by default:

```sh
go vet -vettool="$(go tool -n secmem-lint)" -cnsa20 ./...
```

It reports each call to a `secmem-crypto` function whose algorithm is not in CNSA 2.0,
and names the replacement if there is one. For ECDSA on P-384 and RSA from 3072 bits
it adds that they are in CNSA 1.0.

It does not see everything. It says nothing about:

- the key that a parser finds in a file, and the signer you give to `AsSSH`. An
  exception is `ParseX25519Key`, which reads one kind of key and is reported;
- the length of the key for `WithAESGCM`, and the cipher you give to `OpenInto` or
  `SealFrom`;
- an ML-DSA parameter set, a hash or a key-file KDF that comes from a parameter, a
  field, or a variable that is written more than once;
- a function that is passed as a value and not called;
- calls to Go's own packages, such as `crypto/ed25519`, and TLS and SSH settings.

Nothing refuses a key at run time either: secmem has no switch that allows only CNSA 2.0.
A key file can hold any kind of key, so check what the parser returned:

```go
signer, err := secmemcrypto.ParsePrivateKey(data)
if err != nil {
    return err
}
key, ok := signer.(*secmemcrypto.MLDSASigner)
if !ok || key.Parameters() != mldsa.MLDSA87() {
    return errors.Join(errors.New("not an ML-DSA-87 key"), signer.Destroy())
}
```

The linter does not report `PKCS8PBKDF2SHA512`. No findings does not mean that a system meets
the NSA's requirements.

## Ed25519 and X25519 stay

They are supported, and there is no plan to remove them.

- Most users of secmem do not build national security systems, and the list is not
  written for them.
- Existing keys, OpenSSH, and the common TLS setups depend on them.
- They are the elliptic-curve keys that secmem protects best: both work on the key
  where it lies, and leave [no copy](protection.md) behind.

NIST has a separate plan for everyone who follows its standards.
[IR 8547](https://doi.org/10.6028/NIST.IR.8547) no longer allows ECDSA, EdDSA (which
includes Ed25519) and RSA signatures after 2035, nor elliptic-curve and RSA key
exchange. It does not name X25519. In December 2026 NIST
[said](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
that it will soon release an earlier timeline. If a new design has to last, plan for
ML-DSA and ML-KEM.

## Two limits in Go itself

These hold with or without secmem. They were checked with Go 1.27.5 and
`golang.org/x/crypto` v0.62.0.

- **TLS 1.3 cannot be limited to AES-256.** `crypto/tls` documents that its TLS 1.3
  cipher suites "are not configurable", and the profile says that no other suite may
  be accepted. You can limit the key exchange (`CurvePreferences` with
  `tls.MLKEM1024`) and use an ML-DSA-87 certificate. After the handshake,
  `ConnectionState().CipherSuite` says which cipher was chosen, and your program can
  close the connection.
- **SSH has no ML-KEM-1024.** `golang.org/x/crypto/ssh` offers ML-KEM-768 with
  X25519 as its only post-quantum key exchange. Host and user keys can be ML-DSA-87,
  through [`AsSSH`](https://pkg.go.dev/github.com/deadpoets/secmem/secmem-crypto#AsSSH).

So a Go program that uses these two packages cannot meet the whole TLS or SSH
profile today.

## If you need a validated module

Go's own cryptographic module is what gets validated, one frozen version at a time.
You choose the version when you build, with `GOFIPS140`
([Go's documentation](https://go.dev/doc/security/fips140)).

- **ML-KEM**: `crypto/mlkem`, with `GOFIPS140=certified` or a later validated version.
- **ML-DSA**: `crypto/mldsa`, with `GOFIPS140=v1.26.0`. With Go 1.27,
  `GOFIPS140=certified` selects version v1.0.0, which has no ML-DSA: every call
  returns an error.

The standard library then does the work, and leaves copies of the key on the heap. A
build with `GOEXPERIMENT=runtimesecret` erases them at a later garbage collection,
for calls made inside `secmem.Scrub`. In FIPS mode, the `secmem-crypto` types that
work outside the module refuse with `ErrFIPSMode`. The
[README](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/README.md#fips-140-3-mode)
has the list.

## Sources

Everything above was read in the original document, in December 2026.

- NSA, [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
  (PP-26-4956, version 1.0, December 2026). Its appendix lists the algorithms of CNSA
  2.0 and 1.0.
- NSA, [CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF)
  (PP-26-3194, version 2.2, October 2026). It has the dates and says what a national
  security system has to do.
- CNSA 2.0 profiles, written by NSA staff:
  [TLS](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/) (version 07),
  [SSH](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/) (08),
  [X.509](https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/) (08) and
  [S/MIME](https://datatracker.ietf.org/doc/draft-becker-cnsa2-smime-profile/) (06).
  They are Internet-Drafts, not IETF standards, and can change.
- [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151), the CNSA 1.0 profile for TLS.
- [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547), the transition plan, and the
  NIST statement linked above.
- [Go's FIPS 140-3 page](https://go.dev/doc/security/fips140), and the Go source.
