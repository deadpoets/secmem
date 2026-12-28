//go:build goexperiment.jsonv2

package sinks

import (
	jsonv2 "encoding/json/v2"

	"github.com/deadpoets/secmem"
)

func decodeV2(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		jsonv2.Unmarshal(b, &sinkAny) // want `secmem-lint: borrowed secret bytes passed to encoding/json/v2.Unmarshal; it copies plain string`
	})
}
