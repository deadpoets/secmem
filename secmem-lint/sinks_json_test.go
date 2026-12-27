package secmemlint

import (
	"encoding/json"
	"testing"
)

// rawField records the slice json.Unmarshal hands to an UnmarshalJSON method.
type rawField struct{ raw []byte }

func (f *rawField) UnmarshalJSON(raw []byte) error {
	f.raw = raw
	return nil
}

// TestJSONUnmarshalCopiesPlainFields checks the two facts behind the
// json.Unmarshal finding. A plain field is a copy that wiping the document does
// not reach. A field with an UnmarshalJSON sees the document's own bytes, so it
// can move them into secure memory without a copy on the heap.
func TestJSONUnmarshalCopiesPlainFields(t *testing.T) {
	doc := []byte(`{"token":"hunter2","password":"swordfish","key":"c3dvcmRmaXNo"}`)
	var got struct {
		Token    rawField `json:"token"`
		Password string   `json:"password"`
		Key      []byte   `json:"key"`
	}
	if err := json.Unmarshal(doc, &got); err != nil {
		t.Fatal(err)
	}
	if string(got.Token.raw) != `"hunter2"` {
		t.Fatalf("UnmarshalJSON got %q", got.Token.raw)
	}

	clear(doc)

	if got.Password != "swordfish" || string(got.Key) != "swordfish" {
		t.Errorf("after wiping the document the plain fields are %q and %q, want both intact: they are copies", got.Password, got.Key)
	}
	for _, c := range got.Token.raw {
		if c != 0 {
			t.Fatalf("after wiping the document UnmarshalJSON's slice is %q, want zeros: it should be the document's own memory", got.Token.raw)
		}
	}
}
