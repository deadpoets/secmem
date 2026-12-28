// Package secmemcrypto adapts secmem's hardened memory primitives to the
// standard library's crypto interfaces. Key material is held in a
// [secmem.SecureBuffer] between operations. During an operation it is in
// one of three places.
//
// Kept in locked memory and on the stack of a Scrub window: Ed25519 signing
// (messages up to 4 KiB), X25519, ML-KEM decapsulation, ML-DSA signing, HKDF
// and HMAC over SHA-2 or SHA-3, the plaintext of [OpenInto] and [SealFrom],
// the parsers' decoded key structure, and the KDFs that run in a locked
// workspace ([Argon2Workspace], [Argon2Pool], [BcryptPBKDFInto]).
//
// Held in a heap object this module wipes before return: [Argon2Into]'s
// working set, [WithAESGCM]'s key schedule while its callback runs, the AES
// key schedule of the functions that read or write a passphrase-protected key
// file, the shared key as [Encapsulate768] and [Encapsulate1024] get it from
// the standard library, and the nonce pre-image of an Ed25519 signature over
// a message longer than 4 KiB.
//
// Or copied through the Go heap by a standard-library primitive that has no
// in-place API, with every copy this module can reach wiped before return and
// every copy it cannot named in the documentation: RSA, ECDSA, and HKDF or
// HMAC over any other hash. Those are refused, unless opted in, on a legacy
// build: one without GOEXPERIMENT=runtimesecret. The module README classifies
// every entry point.
//
// Signers: [Ed25519Signer] (RFC 8032, signs in place), [ECDSASigner] and
// [RSASigner] (custody at rest; each Sign re-materialises the key through
// the standard library and wipes what it can reach — see their docs).
// Because the copies it cannot reach are never erased on a build without
// GOEXPERIMENT=runtimesecret, the ECDSA and RSA constructors and the
// parsers refuse those keys there with [ErrHeapTransients] unless the caller
// passes [AllowHeapTransients]. Ed25519 is never refused. Nor is
// [MLDSASigner] (ML-DSA, FIPS 204; built with Go 1.27 or later only), which
// signs in place from a locked copy of the expanded key.
// [AsSSH] adapts any of them to an ssh.Signer without ever offering SHA-1
// ssh-rsa.
//
// Key files: [ParsePrivateKey] opens a signer, [ParseDecapsulationKey] an
// ML-KEM key and [ParseX25519Key] an X25519 key, each with a WithPassphrase
// form. The keys stored as a seed or scalar (Ed25519, X25519, ML-DSA, ML-KEM)
// export into a buffer with MarshalPKCS8PrivateKey and its passphrase forms,
// and Ed25519 also with [Ed25519Signer.MarshalOpenSSHPrivateKey].
//
// Derivation into a buffer: [HKDFInto] and [HMACInto] (in place over SHA-2
// and SHA-3; any other hash is gated like RSA and ECDSA), and Argon2 on an
// in-tree fork of golang.org/x/crypto/argon2 that wipes its working state
// ([Argon2Into], [Argon2Workspace], [Argon2Pool]); each has a context form
// that sheds a derivation nobody is waiting for ([Argon2Pool.DeriveContext]).
//
// AEAD: [OpenInto] and [SealFrom] keep the plaintext in locked memory, and
// [WithAESGCM] lends AES-GCM whose key schedule is wiped when the callback
// returns. Key agreement: [X25519Key], and ML-KEM (FIPS 203) via
// [MLKEM768Key] and [MLKEM1024Key], with [Encapsulate768] and [Encapsulate1024]
// for the sender. None is refused for what it leaves on the heap.
// Passphrases: [GenerateDicewarePassphrase].
//
// Much of this runs outside Go's FIPS 140-3 module. When that module's mode is
// on, those entry points return [ErrFIPSMode], which lists them, unless given
// [AllowOutsideFIPSModule].
//
// A line starting "Suite:" in the documentation of each type and function says
// whether its algorithm is in CNSA 2.0, the NSA's list for US national security
// systems. docs/cnsa.md in the repository explains the words. Nothing here
// claims to be compliant or validated.
//
// Every type states in its own documentation what it does not cover — the
// heap transients the standard library makes that no wipe here can reach.
// The module README collects them, docs/protection.md in the repository lists
// what a scan of a process's whole memory finds after each operation, and
// docs/threat-model.md there says which attackers any of this helps against.
package secmemcrypto
