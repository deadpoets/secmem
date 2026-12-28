package secmemcrypto

import "github.com/deadpoets/secmem"

// bufferGone returns nil while b can still hold a secret, sealed or not, and
// otherwise the core's own error for it: [secmem.ErrWiped] after
// [secmem.WipeAllSecrets], [secmem.ErrDestroyed] after Destroy and for a nil b.
//
// Before core v1.0.0-rc.7, IsDestroyed is false for a wiped buffer: this returns
// nil, and the borrow that follows gives ErrWiped. From then on it is true, and
// does not say which of the two happened, so a borrow is asked here. Never call
// this inside a borrow of b: like IsDestroyed, it takes the lock.
func bufferGone(b *secmem.SecureBuffer) error {
	if !b.IsDestroyed() {
		return nil
	}
	if err := b.WithBytesErr(func([]byte) error { return nil }); err != nil {
		return err
	}
	return secmem.ErrDestroyed // not reached: neither state can be left again
}
