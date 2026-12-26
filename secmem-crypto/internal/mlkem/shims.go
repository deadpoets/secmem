package mlkem

import (
	stdsha3 "crypto/sha3"
	"encoding/binary"
)

// sha3 and byteorder stand in for crypto/internal/fips140/sha3 and
// crypto/internal/fips140deps/byteorder, which are not importable, under the
// names and with the functions the copied code uses, so that its text stays
// upstream's.
var (
	sha3      sha3Shim
	byteorder byteorderShim
)

type sha3Shim struct{}

func (sha3Shim) New256() *stdsha3.SHA3       { return stdsha3.New256() }
func (sha3Shim) New512() *stdsha3.SHA3       { return stdsha3.New512() }
func (sha3Shim) NewShake128() *stdsha3.SHAKE { return stdsha3.NewSHAKE128() }
func (sha3Shim) NewShake256() *stdsha3.SHAKE { return stdsha3.NewSHAKE256() }

type byteorderShim struct{}

func (byteorderShim) LEUint16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
