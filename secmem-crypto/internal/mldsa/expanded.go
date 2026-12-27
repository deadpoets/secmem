package mldsa

import "crypto/subtle"

// This file is not from the Go standard library, which has no exported way to
// read or write the encoding it deals with.

// ExpandedSize is the length of FIPS 204's private key encoding (skEncode,
// Algorithm 24), which RFC 9881 calls the expandedKey, for the parameter set
// numbered set: ρ, K, tr, then s₁ and s₂ at 3 or 4 bits a coefficient and t₀
// at 13. It is 0 for an unknown set.
func ExpandedSize(set int) int {
	switch set {
	case MLDSA44:
		return expandedSize(params44)
	case MLDSA65:
		return expandedSize(params65)
	case MLDSA87:
		return expandedSize(params87)
	default:
		return 0
	}
}

func expandedSize(p parameters) int {
	return 32 + 32 + 64 + (p.k+p.l)*n/8*etaBits(p) + p.k*n/8*13
}

// etaBits is how many bits a coefficient of s₁ or s₂ takes: bitlen(2η).
func etaBits(p parameters) int {
	if p.η == 2 {
		return 3
	}
	return 4
}

// MatchesExpanded reports whether sk is the FIPS 204 encoding of priv, every
// byte of it. It encodes priv a polynomial at a time and compares as it goes,
// so the encoding is never in memory whole; the time taken depends on the
// parameter set only. It allocates nothing. Its stack holds one secret
// polynomial at a time, which the caller wipes.
func (priv *PrivateKey) MatchesExpanded(sk []byte) bool {
	p := priv.pub.p
	if p.k == 0 || len(sk) != expandedSize(p) {
		return false
	}
	same := subtle.ConstantTimeCompare(sk[:32], priv.pub.raw[:32])
	same &= subtle.ConstantTimeCompare(sk[32:64], priv.k[:])
	same &= subtle.ConstantTimeCompare(sk[64:128], priv.pub.tr[:])
	sk = sk[128:]

	bits := etaBits(p)
	eta := uint32(p.η) //nolint:gosec // G115: 2 or 4
	for i := range p.l {
		same &= comparePacked(sk[:n/8*bits], &priv.s1[i], eta, bits)
		sk = sk[n/8*bits:]
	}
	for i := range p.k {
		same &= comparePacked(sk[:n/8*bits], &priv.s2[i], eta, bits)
		sk = sk[n/8*bits:]
	}
	for i := range p.k {
		same &= comparePacked(sk[:n/8*13], &priv.t0[i], 1<<12, 13)
		sk = sk[n/8*13:]
	}
	return same == 1
}

// comparePacked compares enc with BitPack(w, a, b) (FIPS 204, Algorithm 17),
// where w is the polynomial e represents: each coefficient c as b - c, in bits
// bits, least significant first. It returns 1 if they are equal, 0 if not. A
// coefficient outside the range cannot occur in a key ExpandInto built; one
// would not fit its bits, and compares unequal.
func comparePacked(enc []byte, e *nttElement, b uint32, bits int) int {
	w := inverseNTT(*e)
	bm, _ := fieldToMontgomery(b)
	var acc uint64
	var diff uint32
	have, at := 0, 0
	for _, c := range w {
		v := fieldFromMontgomery(fieldSub(bm, c))
		diff |= v >> bits
		acc |= uint64(v) << have
		have += bits
		for have >= 8 {
			diff |= uint32(byte(acc) ^ enc[at])
			acc >>= 8
			have -= 8
			at++
		}
	}
	return subtle.ConstantTimeEq(int32(diff), 0) //nolint:gosec // G115: diff is under 2²³
}
