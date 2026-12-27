package mlkem

import "crypto/subtle"

// This file is not from the Go standard library, which neither reads nor
// writes the encoding it deals with outside its tests.

// The lengths of FIPS 203's decapsulation key encoding, which RFC 9935 calls
// the expandedKey: ByteEncode₁₂(s), the encapsulation key, its hash and z.
const (
	ExpandedSize768  = k*encodingSize12 + EncapsulationKeySize768 + 32 + 32
	ExpandedSize1024 = k1024*encodingSize12 + EncapsulationKeySize1024 + 32 + 32
)

// MatchesExpanded reports whether b is the FIPS 203 encoding of dk, every byte
// of it. It encodes one polynomial at a time and compares as it goes, in time
// that does not depend on the contents, and allocates nothing. Its stack holds
// one secret polynomial at a time, which the caller wipes.
func (dk *DecapsulationKey768) MatchesExpanded(b []byte) bool {
	var ek [EncapsulationKeySize768]byte
	return len(b) == ExpandedSize768 &&
		matchesExpanded(b, dk.s[:], dk.AppendEncapsulationKey(ek[:0]), &dk.h, &dk.z)
}

// MatchesExpanded is [DecapsulationKey768.MatchesExpanded] for ML-KEM-1024.
func (dk *DecapsulationKey1024) MatchesExpanded(b []byte) bool {
	var ek [EncapsulationKeySize1024]byte
	return len(b) == ExpandedSize1024 &&
		matchesExpanded(b, dk.s[:], dk.AppendEncapsulationKey(ek[:0]), &dk.h, &dk.z)
}

// matchesExpanded compares b, whose length the caller has checked, with the
// encoding of a key's parts.
func matchesExpanded(b []byte, s []nttElement, ek []byte, h, z *[32]byte) bool {
	same := 1
	for i := range s {
		var packed [encodingSize12]byte
		same &= subtle.ConstantTimeCompare(polyByteEncode(packed[:0], s[i]), b[:encodingSize12])
		b = b[encodingSize12:]
	}
	same &= subtle.ConstantTimeCompare(ek, b[:len(ek)])
	b = b[len(ek):]
	same &= subtle.ConstantTimeCompare(h[:], b[:32])
	same &= subtle.ConstantTimeCompare(z[:], b[32:])
	return same == 1
}
