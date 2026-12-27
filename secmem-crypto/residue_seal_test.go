//go:build (linux || windows) && (amd64 || arm64) && !race

package secmemcrypto

import (
	"crypto"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"errors"
	"testing"

	"github.com/deadpoets/secmem"
)

// Seal encrypts the key where it lies and Unseal decrypts it, so both move key
// bytes through registers and a cipher. These scenarios repeat three others
// with the key sealed whenever it is not in use: at every scan it is, and none
// of its encodings may be anywhere outside locked memory.

// sealedBetween makes a scenario's operation and destroy from use, which
// needs k open. k is sealed from here on except while use runs.
func sealedBetween(k sealableKey, use func() error) (op, destroy func() error, err error) {
	op = func() error {
		if err := k.Unseal(); err != nil {
			return err
		}
		return errors.Join(use(), k.Seal())
	}
	return op, k.Destroy, k.Seal()
}

func init() {
	residueScenarios = append(residueScenarios,
		residueScenario{
			name: "Ed25519Signer/sealed-between-uses", class: residueContained,
			material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
				seed := residueRandom(t, 32)
				return seed, nil, ed25519Patterns(seed)
			},
			victim: func(buf *secmem.SecureBuffer, _ []byte) (func() error, func() error, error) {
				s, err := NewEd25519Signer(buf)
				if err != nil {
					return nil, nil, err
				}
				return sealedBetween(s, signOp(s, crypto.Hash(0), []byte(residueMessage)))
			},
		},
		residueScenario{
			name: "X25519Key/sealed-between-uses", class: residueContained,
			material: x25519Material,
			victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
				k, err := NewX25519Key(buf)
				if err != nil {
					return nil, nil, err
				}
				return sealedBetween(k, func() error { return marshalled(k.SharedSecret([32]byte(aux))) })
			},
		},
		residueScenario{
			name: "MLKEM768Key/sealed-between-uses", class: residueContained, heldStack: true,
			material: func(t *testing.T) ([]byte, []byte, []residuePattern) {
				seed, m := residueRandom(t, 64), residueRandom(t, 32)
				dk, err := mlkem.NewDecapsulationKey768(seed)
				if err != nil {
					t.Fatal(err)
				}
				shared, ct, err := mlkemtest.Encapsulate768(dk.EncapsulationKey(), m)
				if err != nil {
					t.Fatal(err)
				}
				return seed, ct, mlkemPatterns(t, 3, seed, m, ct, shared, dk.EncapsulationKey().Bytes(), dk)
			},
			victim: func(buf *secmem.SecureBuffer, aux []byte) (func() error, func() error, error) {
				k, err := NewMLKEM768Key(buf)
				if err != nil {
					return nil, nil, err
				}
				return sealedBetween(k, decapsulateOp(k, aux))
			},
		},
	)
}
