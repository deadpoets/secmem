package secmem

import (
	"reflect"
	"testing"
)

// TestSecret_IsNotComparable: == on two Secrets would compare the buffer they
// share, so a check such as `if got == revoked` would never be true. It must not
// compile. The field that forbids it takes no space.
func TestSecret_IsNotComparable(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeFor[Secret]()
	if typ.Comparable() {
		t.Error("Secret can be compared with ==")
	}
	if got, want := typ.Size(), reflect.TypeFor[*SecureBuffer]().Size(); got != want {
		t.Errorf("Secret is %d bytes, want %d", got, want)
	}
}
