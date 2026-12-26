package mldsa

import stdsha3 "crypto/sha3"

// sha3 stands in for crypto/internal/fips140/sha3, which is not importable,
// under the name and with the constructors the copied functions use, so that
// their text stays upstream's.
var sha3 shims

type shims struct{}

func (shims) NewShake128() *stdsha3.SHAKE { return stdsha3.NewSHAKE128() }
func (shims) NewShake256() *stdsha3.SHAKE { return stdsha3.NewSHAKE256() }
