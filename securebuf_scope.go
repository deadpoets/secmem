// securebuf_scope.go provides deterministic lifetime management for
// SecureBuffer via Scope and ScopeWith.

package secmem

import "errors"

// Scope creates a zero-filled [SecureBuffer] of the given size, calls fn, then
// destroys the buffer, also when fn panics. The buffer must not be used after
// fn returns.
//
// If the buffer cannot be created, fn is not called and the error is that of
// [NewEmptyBuffer]. An error from fn is returned as it is when Destroy
// succeeds. An error from [SecureBuffer.Destroy] is never dropped: it is
// combined with fn's by [errors.Join], so test the result with [errors.Is]
// rather than with ==.
func Scope(size int, fn func(*SecureBuffer) error) (retErr error) {
	if fn == nil {
		return errors.New("secmem.Scope: nil fn")
	}
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		return err
	}
	defer func() {
		if dErr := buf.Destroy(); dErr != nil {
			retErr = errors.Join(retErr, dErr)
		}
	}()
	retErr = fn(buf)
	return retErr
}

// ScopeWith is [Scope] with a buffer made by ctor, for a buffer that needs
// contents or options at construction.
//
// If ctor returns an error, fn is not called and the error is returned.
// Errors from fn and from Destroy are combined as in Scope.
//
// Example:
//
//	var match bool
//	err := secmem.ScopeWith(
//	    func() (*secmem.SecureBuffer, error) {
//	        return secmem.NewBuffer(rawToken)
//	    },
//	    func(buf *secmem.SecureBuffer) (err error) {
//	        match, err = buf.ConstantTimeEqual(presented)
//	        return err
//	    },
//	)
//
// Keep what fn does with the secret in place, as above. Building a cipher
// from borrowed bytes (aes.NewCipher(key) inside WithBytesErr) copies the
// expanded key onto the heap, where nothing wipes it; docs/pitfalls.md lists that
// pattern as one to avoid, and secmem-crypto's WithAESGCM is the alternative.
func ScopeWith(ctor func() (*SecureBuffer, error), fn func(*SecureBuffer) error) (retErr error) {
	if ctor == nil {
		return errors.New("secmem.ScopeWith: nil ctor")
	}
	if fn == nil {
		return errors.New("secmem.ScopeWith: nil fn")
	}
	buf, err := ctor()
	if err != nil {
		return err
	}
	defer func() {
		if dErr := buf.Destroy(); dErr != nil {
			retErr = errors.Join(retErr, dErr)
		}
	}()
	retErr = fn(buf)
	return retErr
}
