//go:build unix

// keyring.go holds the agent's keys. This is the file that earns the word
// "hardened" in the directory name; the policy it enforces is:
//
//  1. Private key material is kept only in secmem.SecureBuffer — off the Go
//     heap, mlocked (memfd_secret where the kernel offers it), guard-paged,
//     canaried, excluded from core dumps, wiped on Destroy. Two things
//     pass outside one: the wire message a key arrives in, which main.go
//     wipes, and the copies an ECDSA signature makes when
//     -allow-heap-transients admits it, which nothing wipes.
//
//  2. Keys are SEALED whenever the agent is not actively signing. A sealed
//     buffer is PROT_NONE — a read primitive anywhere in the process
//     faults instead of disclosing the key — and its contents are
//     ciphertext. The unsealed window is one signature, under the keyring
//     lock. This file calls that the dormant-key pattern.
//
//  3. The agent-protocol LOCK passphrase is never stored. Locking stores
//     an Argon2id derivation (RFC 9106 parameters) in a SecureBuffer;
//     unlocking derives the candidate into a second SecureBuffer, allocated
//     when the agent was locked, and compares in constant time.
//     Wrong-passphrase attempts each cost a full Argon2id derivation, which
//     is the throttle — and the derivations run one at a time, under the
//     keyring lock, on purpose; see Unlock for what that costs and what it
//     buys.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

var (
	errLocked       = errors.New("keyring: agent is locked")
	errNotLocked    = errors.New("keyring: agent is not locked")
	errBadPass      = errors.New("keyring: incorrect passphrase")
	errKeyNotFound  = errors.New("keyring: key not found")
	errKeyMismatch  = errors.New("keyring: provided public key does not match private key")
	errShuttingDown = errors.New("keyring: shutting down")
	errFull         = errors.New("keyring: the list of identities would not fit in one agent message")
)

// record is one held identity.
type record struct {
	// signer owns the SecureBuffer with the seed (Ed25519) or scalar (ECDSA).
	// The dormant-key pattern is its Seal and Unseal: sealed at rest,
	// unsealed only inside Keyring.Sign.
	signer  secmemcrypto.Signer
	ssh     ssh.Signer
	blob    []byte // wire-format public key; the protocol's identity handle
	comment string

	// expiresAt is when the identity self-destructs; zero means never.
	// Enforcement is destruction: at the deadline the SecureBuffer is
	// wiped and unmapped, not merely hidden from List. It is a wall-clock
	// time with no monotonic reading (see Add).
	expiresAt time.Time
}

func (r *record) destroy() {
	// Destroy on a sealed buffer is documented to work (it unprotects and
	// decrypts internally before wiping), so no Unseal is needed here.
	_ = r.signer.Destroy()
}

// Keyring is the agent's in-memory key store. All methods are safe for
// concurrent use. Signing is serialized by design: the unseal→sign→seal
// window must be exclusive or one connection's seal would fault another
// connection's in-flight signature. An ssh-agent is a human-rate service;
// exclusivity costs nothing and keeps the invariant checkable.
type Keyring struct {
	mu        sync.Mutex
	keys      []*record
	destroyed bool

	// expiry runs expire at the earliest deadline among keys. There is one
	// timer for the whole keyring, whatever clients add; nil until the first
	// constrained add.
	expiry *time.Timer

	// Lock state. lockCheck holds Argon2id(passphrase, lockSalt) — 32
	// bytes in secure memory. The passphrase itself is never retained.
	// lockTry is where Unlock derives a candidate. Lock allocates both, so
	// an agent that could be locked can be unlocked when no more memory can
	// be locked.
	lockCheck *secmem.SecureBuffer
	lockTry   *secmem.SecureBuffer
	lockSalt  [16]byte

	// allowHeapTransients admits ECDSA identities on a build where every
	// ECDSA signature leaves unwiped copies of the private scalar on the Go
	// heap: any build without GOEXPERIMENT=runtimesecret. Off by default,
	// so this agent's "keys never at rest on the heap" holds for what it
	// accepts; the operator turns it on with -allow-heap-transients.
	allowHeapTransients bool
}

// timeNow is the clock identity lifetimes are measured on. A variable
// rather than a call to time.Now only so the tests can stand in a clock that
// has been through a suspend; nothing outside the tests assigns to it.
var timeNow = time.Now

// lockCheckLen is the Argon2id output size for the lock derivation.
const lockCheckLen = 32

// NewKeyring returns an empty keyring. allowHeapTransients admits ECDSA
// identities on builds where their signatures leave key copies on the heap;
// see the Keyring field and secmemcrypto.AllowHeapTransients.
func NewKeyring(allowHeapTransients bool) *Keyring {
	return &Keyring{allowHeapTransients: allowHeapTransients}
}

// Locked reports whether the agent-protocol lock is engaged.
func (k *Keyring) Locked() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.lockCheck != nil
}

// Add moves the private key material in req into secure memory and
// registers the identity. req's byte fields alias the wire message, which
// the caller wipes after Add returns — by then the only live copy of the
// key is inside a SecureBuffer, sealed.
func (k *Keyring) Add(req *addIdentityRequest) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return errShuttingDown
	case k.lockCheck != nil:
		return errLocked
	}
	k.expireLocked()

	rec, err := buildRecord(req, k.allowHeapTransients)
	if err != nil {
		return err
	}
	if k.listReplyLenWith(rec) > maxAgentMessage {
		rec.destroy()
		return errFull
	}
	if req.lifetimeSecs > 0 {
		d := time.Duration(req.lifetimeSecs) * time.Second
		// Round(0) strips the monotonic reading, so the deadline is
		// compared on the wall clock. The monotonic clock stops while the
		// machine is suspended; a deadline kept on it would give a laptop
		// that slept through "-t 3600" the rest of its hour after resume.
		rec.expiresAt = timeNow().Add(d).Round(0)
		defer k.armExpiryLocked()
	}

	// Replace an existing identity with the same public key (ssh-add
	// semantics) rather than accumulating duplicates.
	for i, old := range k.keys {
		if bytes.Equal(old.blob, rec.blob) {
			old.destroy()
			k.keys[i] = rec
			return nil
		}
	}
	k.keys = append(k.keys, rec)
	return nil
}

// listReplyLenWith is the length of the reply to a list request once rec has
// been added, in place of the identity it replaces if there is one. Add keeps
// it within maxAgentMessage, the longest message OpenSSH's client reads. That
// one limit bounds the number of identities, the comments, which are ordinary
// heap memory, and the reply each connection can have waiting.
func (k *Keyring) listReplyLenWith(rec *record) int {
	n := identitiesHeaderLen + identityLen(rec.blob, rec.comment)
	for _, r := range k.keys {
		if !bytes.Equal(r.blob, rec.blob) {
			n += identityLen(r.blob, r.comment)
		}
	}
	return n
}

// buildRecord constructs the sealed record for a parsed add request. On
// any failure every intermediate SecureBuffer is destroyed before return.
func buildRecord(req *addIdentityRequest, allowHeapTransients bool) (*record, error) {
	switch string(req.keyType) {
	case "ssh-ed25519":
		return buildEd25519Record(req)
	default:
		return buildECDSARecord(req, allowHeapTransients)
	}
}

func buildEd25519Record(req *addIdentityRequest) (*record, error) {
	seedBuf, err := secmem.NewEmptyBuffer(ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("keyring: allocating seed buffer: %w", err)
	}
	if _, err := seedBuf.CopyIn(req.edSeed, 0); err != nil {
		_ = seedBuf.Destroy()
		return nil, fmt.Errorf("keyring: copying seed: %w", err)
	}

	signer, err := secmemcrypto.NewEd25519Signer(seedBuf)
	if err != nil {
		_ = seedBuf.Destroy() // ownership was not transferred on failure
		return nil, fmt.Errorf("keyring: %w", err)
	}

	// Cross-check: the wire message carries both seed and public key.
	// NewEd25519Signer derived the public key from the seed; if it does
	// not match what the client claimed, the message is corrupt or
	// malicious — reject rather than serve an identity the client did
	// not intend.
	derived, _ := signer.Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, req.edPub) {
		_ = signer.Destroy()
		return nil, errKeyMismatch
	}

	return finishRecord(signer, req.comment)
}

func buildECDSARecord(req *addIdentityRequest, allowHeapTransients bool) (*record, error) {
	var curve elliptic.Curve
	switch string(req.ecCurveName) {
	case "nistp256":
		curve = elliptic.P256()
	case "nistp384":
		curve = elliptic.P384()
	case "nistp521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("keyring: unsupported curve %q", req.ecCurveName)
	}
	scalarLen := (curve.Params().BitSize + 7) / 8
	if len(req.ecScalar) == 0 || len(req.ecScalar) > scalarLen {
		return nil, fmt.Errorf("keyring: scalar length %d invalid for %s", len(req.ecScalar), req.ecCurveName)
	}

	scalarBuf, err := secmem.NewEmptyBuffer(scalarLen)
	if err != nil {
		return nil, fmt.Errorf("keyring: allocating scalar buffer: %w", err)
	}
	// mpints are minimal-length; left-pad by writing right-aligned into
	// the zero-initialized buffer, exactly what big.Int.FillBytes would
	// do — without a big.Int copy of the scalar on the heap.
	if _, err := scalarBuf.CopyIn(req.ecScalar, scalarLen-len(req.ecScalar)); err != nil {
		_ = scalarBuf.Destroy()
		return nil, fmt.Errorf("keyring: copying scalar: %w", err)
	}

	// NewECDSASigner validates the scalar (rejects 0 and ≥ group order)
	// and derives the public point; the wire Q is not trusted or used.
	//
	// It also refuses, with ErrHeapTransients, on any build where an ECDSA
	// signature's copies of the scalar are never erased — unless the
	// operator passed -allow-heap-transients. The refusal comes before the
	// scalar is read, and the buffer is destroyed just below.
	var opts []secmemcrypto.Option
	if allowHeapTransients {
		opts = append(opts, secmemcrypto.AllowHeapTransients())
	}
	signer, err := secmemcrypto.NewECDSASigner(curve, scalarBuf, opts...)
	if err != nil {
		_ = scalarBuf.Destroy()
		return nil, fmt.Errorf("keyring: %w", err)
	}
	// Belt-and-braces equivalent of the Ed25519 cross-check is implicit:
	// the public key served in List is derived from the scalar, so a
	// corrupted Q in the message cannot cause a mismatched identity.
	if _, ok := signer.Public().(*ecdsa.PublicKey); !ok {
		_ = signer.Destroy()
		return nil, errors.New("keyring: unexpected public key type")
	}

	return finishRecord(signer, req.comment)
}

// finishRecord wraps the signer for SSH, records the public blob, and —
// the load-bearing line — seals the key before the record becomes visible to
// anything.
func finishRecord(signer secmemcrypto.Signer, comment string) (*record, error) {
	sshSigner, err := secmemcrypto.AsSSH(signer)
	if err != nil {
		_ = signer.Destroy()
		return nil, fmt.Errorf("keyring: wrapping for ssh: %w", err)
	}

	if err := signer.Seal(); err != nil {
		_ = signer.Destroy()
		return nil, fmt.Errorf("keyring: sealing key: %w", err)
	}
	return &record{
		signer:  signer,
		ssh:     sshSigner,
		blob:    sshSigner.PublicKey().Marshal(),
		comment: comment,
	}, nil
}

// expire destroys every identity past its deadline. Runs regardless of
// the agent-protocol lock: memory hygiene does not wait for a passphrase.
func (k *Keyring) expire() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.expireLocked()
	k.armExpiryLocked()
}

// armExpiryLocked sets the timer for the earliest deadline left. Every sweep
// the timer runs is followed by this, so a sweep that comes too early, because
// the wall clock was stepped back, is not the last one.
//
// Sign and List additionally sweep lazily, closing the race at the boundary —
// a signature can never be produced by an expired key even if the timer
// goroutine is delayed. The timer itself runs on the monotonic clock, so after
// a suspend it fires late by the time asleep: until then the lazy sweep is what
// destroys the key.
func (k *Keyring) armExpiryLocked() {
	var next time.Time
	for _, r := range k.keys {
		if !r.expiresAt.IsZero() && (next.IsZero() || r.expiresAt.Before(next)) {
			next = r.expiresAt
		}
	}
	if k.destroyed || next.IsZero() {
		return // a timer still running finds nothing to do, once
	}
	d := next.Sub(timeNow().Round(0)) // wall clock, like the deadlines
	if k.expiry == nil {
		k.expiry = time.AfterFunc(d, k.expire)
		return
	}
	k.expiry.Reset(d)
}

func (k *Keyring) expireLocked() {
	if k.destroyed {
		return
	}
	now := timeNow().Round(0) // wall clock, like the deadlines; see Add
	kept := k.keys[:0]
	for _, r := range k.keys {
		if !r.expiresAt.IsZero() && !now.Before(r.expiresAt) {
			r.destroy()
			continue
		}
		kept = append(kept, r)
	}
	k.keys = kept
}

// Identity is one entry of a List answer: public data only.
type Identity struct {
	Blob    []byte
	Comment string
}

// List returns the held identities. While locked it returns an empty list
// and no error, matching OpenSSH ssh-agent's observable behavior.
func (k *Keyring) List() []Identity {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.destroyed {
		return nil
	}
	k.expireLocked()
	if k.lockCheck != nil {
		return nil
	}
	out := make([]Identity, 0, len(k.keys))
	for _, r := range k.keys {
		out = append(out, Identity{Blob: r.blob, Comment: r.comment})
	}
	return out
}

// Sign signs data with the identity whose public blob matches keyBlob.
// The key is unsealed for exactly the duration of the signature, under
// the keyring lock, and resealed before Sign returns — including on error.
func (k *Keyring) Sign(keyBlob, data []byte) (*ssh.Signature, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return nil, errShuttingDown
	case k.lockCheck != nil:
		return nil, errLocked
	}
	k.expireLocked()

	var rec *record
	for _, r := range k.keys {
		if bytes.Equal(r.blob, keyBlob) {
			rec = r
			break
		}
	}
	if rec == nil {
		return nil, errKeyNotFound
	}

	if err := rec.signer.Unseal(); err != nil {
		return nil, fmt.Errorf("keyring: unsealing key: %w", err)
	}
	defer func() {
		// Reseal unconditionally. If sealing itself failed the key would
		// remain resident-but-unsealed; treat that as fatal-for-this-key
		// rather than a silent downgrade.
		if err := rec.signer.Seal(); err != nil {
			rec.destroy()
			k.removeRecordLocked(rec)
		}
	}()

	sig, err := rec.ssh.Sign(rand.Reader, data)
	if err != nil {
		return nil, fmt.Errorf("keyring: signing: %w", err)
	}
	return sig, nil
}

// Remove destroys the identity matching keyBlob.
func (k *Keyring) Remove(keyBlob []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return errShuttingDown
	case k.lockCheck != nil:
		return errLocked
	}
	for _, r := range k.keys {
		if bytes.Equal(r.blob, keyBlob) {
			r.destroy()
			k.removeRecordLocked(r)
			return nil
		}
	}
	return errKeyNotFound
}

// RemoveAll destroys every identity.
func (k *Keyring) RemoveAll() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return errShuttingDown
	case k.lockCheck != nil:
		return errLocked
	}
	for _, r := range k.keys {
		r.destroy()
	}
	k.keys = nil
	return nil
}

func (k *Keyring) removeRecordLocked(rec *record) {
	for i, r := range k.keys {
		if r == rec {
			k.keys = append(k.keys[:i], k.keys[i+1:]...)
			return
		}
	}
}

// Lock engages the agent-protocol lock. The passphrase bytes alias the
// wire message and are wiped by the caller; only the Argon2id derivation
// survives, in secure memory.
//
// The derivation runs under k.mu, like Unlock's, so signing stalls for one
// derivation time while the agent locks — and is then refused until it is
// unlocked, which is what the LOCK request asked for. See Unlock for why
// the serialization is kept.
func (k *Keyring) Lock(passphrase []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return errShuttingDown
	case k.lockCheck != nil:
		return errLocked // already locked; OpenSSH also refuses
	}

	if _, err := rand.Read(k.lockSalt[:]); err != nil {
		return fmt.Errorf("keyring: lock salt: %w", err)
	}
	check, err := secmem.NewEmptyBuffer(lockCheckLen)
	if err != nil {
		return fmt.Errorf("keyring: lock buffer: %w", err)
	}
	try, err := secmem.NewEmptyBuffer(lockCheckLen)
	if err != nil {
		_ = check.Destroy()
		return fmt.Errorf("keyring: buffer for the unlock: %w", err)
	}
	if err := secmemcrypto.Argon2DeriveInto(passphrase, k.lockSalt[:], check); err != nil {
		_ = check.Destroy()
		_ = try.Destroy()
		return fmt.Errorf("keyring: lock derivation: %w", err)
	}
	k.lockCheck, k.lockTry = check, try
	return nil
}

// Unlock disengages the lock if passphrase matches. The comparison is
// constant-time over Argon2id derivations; a wrong guess costs the full
// RFC 9106 work factor.
//
// The derivation runs while holding k.mu, and that serialization is
// deliberate. Argon2DeriveInto allocates a 64 MiB working set for every
// call; under the lock at most one exists at a time, however many
// connections send LOCK or UNLOCK at once, so a client cannot make the
// agent allocate (connections × 64 MiB), and the guess rate is capped at
// one derivation per derivation time process-wide. What it costs is stated
// plainly: while a derivation runs, every other keyring call waits behind
// it — a Sign or List that would have been refused at once (the agent is
// locked, or is being locked) is refused a derivation time later, and a
// legitimate UNLOCK queues behind whatever UNLOCKs other connections sent
// first, at most maxConns of them (main.go). Anything that can connect can
// do that, as it can with OpenSSH's agent, and the lock itself already
// refuses signing; the serialization delays refusals, it does not deny
// service that would otherwise be granted. Running the derivation outside
// k.mu would buy a prompt errLocked for those calls at the price of a
// generation check around the lock state and, without a shared workspace,
// unbounded workspaces; a fork that wants the derivation's memory locked
// and shared has secmemcrypto.Argon2Workspace, whose own mutex bounds
// concurrency to one derivation per workspace.
func (k *Keyring) Unlock(passphrase []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.destroyed:
		return errShuttingDown
	case k.lockCheck == nil:
		return errNotLocked
	}

	defer func() {
		if k.lockTry != nil { // still locked: keep the buffer, not the guess
			_ = k.lockTry.WithBytes(secmem.SecureWipe)
		}
	}()
	if err := secmemcrypto.Argon2DeriveInto(passphrase, k.lockSalt[:], k.lockTry); err != nil {
		return fmt.Errorf("keyring: unlock derivation: %w", err)
	}

	var equal bool
	err := k.lockTry.WithBytesErr(func(cand []byte) error {
		ok, cmpErr := k.lockCheck.ConstantTimeEqual(cand)
		equal = ok
		return cmpErr
	})
	if err != nil {
		return fmt.Errorf("keyring: unlock comparison: %w", err)
	}
	if !equal {
		return errBadPass
	}

	k.dropLockLocked()
	return nil
}

// dropLockLocked destroys the lock state, which unlocks the agent.
func (k *Keyring) dropLockLocked() {
	if k.lockCheck == nil {
		return
	}
	_ = k.lockCheck.Destroy()
	_ = k.lockTry.Destroy()
	k.lockCheck, k.lockTry = nil, nil
	k.lockSalt = [16]byte{}
}

// DestroyAll wipes every key and the lock state, and marks the keyring
// unusable. Called on shutdown; secmem's termination-wipe handler is the
// backstop for a termination signal that ends the process before this runs.
// A SIGKILL or a crash runs neither; the kernel then reclaims the pages.
func (k *Keyring) DestroyAll() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.destroyed {
		return
	}
	k.destroyed = true
	for _, r := range k.keys {
		r.destroy()
	}
	k.keys = nil
	k.dropLockLocked()
	if k.expiry != nil {
		k.expiry.Stop()
	}
}
