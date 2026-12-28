package secmemcrypto

// capabilities.go is Capabilities for the keys held in one buffer, and the
// comparison MLDSASigner, which holds two, needs for its own.

import (
	"reflect"

	"github.com/deadpoets/secmem"
)

// noKeyCapabilities is the report for a nil key: what the core reports for a nil
// buffer, which is also what the methods below get from a zero-value key. The
// core's method takes no buffer lock, so none of these can wait for an operation
// in progress or for a Seal behind it.
func noKeyCapabilities() secmem.Capabilities {
	return (*secmem.SecureBuffer)(nil).Capabilities()
}

// weakerCapabilities is the weaker of a and b, field by field, for a key that
// two buffers hold: a protection is in force if both have it, and a weakness if
// either does. It goes by reflection because the set of fields differs between
// the core releases this module builds against, and a field copied from one of
// the two would be wrong without a sign of it.
// TestWeakerCapabilities_EveryField fails for a field it has not been told of.
func weakerCapabilities(a, b secmem.Capabilities) secmem.Capabilities {
	av, bv := reflect.ValueOf(&a).Elem(), reflect.ValueOf(b)
	for i := range av.NumField() {
		f := av.Field(i)
		if f.Kind() != reflect.Bool {
			continue // the platform's name, and an error only Probe sets
		}
		x, y := f.Bool(), bv.Field(i).Bool()
		switch av.Type().Field(i).Name {
		case "Insecure", "UnauthenticatedSeal": // true is the weaker value
			f.SetBool(x || y)
		default:
			f.SetBool(x && y)
		}
	}
	return a
}

// Capabilities reports which protections the memory that holds the seed got, as
// [secmem.SecureBuffer.Capabilities] does for a buffer. That can be less than
// [secmem.Probe] reports: memfd_secret can be over its budget for one
// allocation and not for another. It says nothing about the buffers the key's
// methods return. It never waits for an operation in progress, and works on a
// sealed or destroyed key. A nil or zero-value receiver reports every
// per-allocation field false.
func (s *Ed25519Signer) Capabilities() secmem.Capabilities {
	if s == nil {
		return noKeyCapabilities()
	}
	return s.seedBuf.Capabilities()
}

// Capabilities reports which protections the memory that holds the scalar got;
// see [Ed25519Signer.Capabilities]. It does not cover the copies of the key each
// Sign makes on the heap, which the type's documentation lists.
func (s *ECDSASigner) Capabilities() secmem.Capabilities {
	if s == nil {
		return noKeyCapabilities()
	}
	return s.scalarBuf.Capabilities()
}

// Capabilities reports which protections the memory that holds the DER-encoded
// key got; see [Ed25519Signer.Capabilities]. It does not cover the copies of the
// key each Sign makes on the heap, which the type's documentation lists.
func (s *RSASigner) Capabilities() secmem.Capabilities {
	if s == nil {
		return noKeyCapabilities()
	}
	return s.derBuf.Capabilities()
}

// Capabilities reports which protections the memory that holds the scalar got;
// see [Ed25519Signer.Capabilities].
func (k *X25519Key) Capabilities() secmem.Capabilities {
	if k == nil {
		return noKeyCapabilities()
	}
	return k.scalarBuf.Capabilities()
}

// Capabilities reports which protections the memory that holds the seed got; see
// [Ed25519Signer.Capabilities].
func (k *MLKEM768Key) Capabilities() secmem.Capabilities {
	if k == nil {
		return noKeyCapabilities()
	}
	return k.seedBuf.Capabilities()
}

// Capabilities reports which protections the memory that holds the seed got; see
// [Ed25519Signer.Capabilities].
func (k *MLKEM1024Key) Capabilities() secmem.Capabilities {
	if k == nil {
		return noKeyCapabilities()
	}
	return k.seedBuf.Capabilities()
}
