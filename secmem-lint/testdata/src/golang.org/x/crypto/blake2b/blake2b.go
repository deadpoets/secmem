// Package blake2b is a stand-in for golang.org/x/crypto/blake2b.
package blake2b

import "hash"

func New256(key []byte) (hash.Hash, error) { return nil, nil }
