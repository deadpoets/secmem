// wipelayout.go has the field lookups the reflective wipes (aeswipe.go,
// aesgcm.go, rsawipe.go) share.

package secmemcrypto

import (
	"reflect"
	"slices"
)

// unaccountedField returns the name of the first field of struct type st
// that is not in known, or "" when every field is. Embedded structs are
// looked through, so the names are the ones a selector would reach.
//
// It is what makes each reflective wipe in this package an account of the
// whole object rather than a list of the fields it happens to know: a wipe
// resolves the secrets by name, then requires everything else to be a field
// it knows to be public. A toolchain that renames a secret, or adds one,
// then fails the wipe — and the operation — instead of leaving that field
// behind with no error.
func unaccountedField(st reflect.Type, known ...string) string {
	for i := range st.NumField() {
		sf := st.Field(i)
		if sf.Anonymous && sf.Type.Kind() == reflect.Struct {
			if name := unaccountedField(sf.Type, known...); name != "" {
				return name
			}
			continue
		}
		if !slices.Contains(known, sf.Name) {
			return sf.Name
		}
	}
	return ""
}

// promotedFieldOffset returns sf's byte offset from the start of st. A
// promoted field's Offset is relative to the struct that declares it, so
// the index path is walked from the outermost struct.
func promotedFieldOffset(st reflect.Type, sf reflect.StructField) uintptr {
	var off uintptr
	cur := st
	for _, i := range sf.Index {
		f := cur.Field(i)
		off += f.Offset
		cur = f.Type
	}
	return off
}
