// Package suppress covers the directives that suppress a finding,
// //secmem:allow reason and //nolint:secmem-lint, and the near misses that do
// not. A want in a block comment sits in front of a line comment that would
// otherwise swallow it.
package suppress

import "github.com/deadpoets/secmem"

var sink string

// allowOnLine: the directive at the end of the reported line.
func allowOnLine(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) //secmem:allow deliberate egress, mirrors ExposeString
		sink = string(b) //secmem:allow // a reason written the way //nolint takes one
		sink = string(b) //secmem:allow	a tab before the reason
	})
}

// allowAbove: the directive alone on the line directly above.
func allowAbove(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		//secmem:allow deliberate egress
		sink = string(b)

		// Room for more words above the directive.
		//secmem:allow deliberate egress
		sink = string(b) //nolint:gosec // another tool's directive keeps its line
	})
}

// allowReach: the directive covers one line. At the end of a line of code it
// covers that line and not the next; alone it covers the next and no further.
func allowReach(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		n := len(b)      //secmem:allow a directive that belongs to this line
		sink = string(b) // want `secmem-lint: string\(\) copies borrowed secret bytes into a heap string$`

		//secmem:allow a directive one line too far up

		sink = string(b) // want `secmem-lint: string\(\) copies borrowed secret bytes`

		//secmem:allow only the first line
		sink = string(b)
		sink = string(b) // want `secmem-lint: string\(\) copies borrowed secret bytes`
		_ = n
	})
}

// allowNeedsReason: without a reason nothing is suppressed, and the finding
// says why.
func allowNeedsReason(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) /* want `secmem-lint: string\(\) copies .* \(the //secmem:allow here does not count without a reason` */ //secmem:allow
		sink = string(b) /* want `the //secmem:allow here does not count without a reason` */                                     //secmem:allow //
		//secmem:allow
		sink = string(b) // want `the //secmem:allow here does not count without a reason`
		//secmem:allow
		sink = string(b) /* want `the //secmem:allow here does not count without a reason` */ //nolint
	})
}

// allowNearMisses: not the directive.
func allowNearMisses(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) /* want `secmem-lint: string\(\) copies borrowed secret bytes` */ //secmem:allowed by review
		sink = string(b) /* want `secmem-lint: string\(\) copies borrowed secret bytes` */ // secmem:allow prose, with a space
	})
}

// nolintNamed: a golangci-lint directive that names secmem-lint, or all.
func nolintNamed(buf *secmem.SecureBuffer) {
	var out [32]byte
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) //nolint:secmem-lint // deliberate egress, mirrors ExposeString
		copy(out[:], b)  //nolint:secmem-lint // intentional copy into a caller array
		sink = string(b) //nolint:all // every linter, with an explanation
		sink = string(b) //nolint:gosec,secmem-lint
		sink = string(b) //nolint:gosec,all // every linter, second in the list
	})
	_ = out
}

// nolintBare: a bare directive was written for some other tool. The finding
// stays and says that the directive does not count.
func nolintBare(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) /* want `secmem-lint: string\(\) copies .* \(the bare //nolint here does not count: write //secmem:allow and a reason\)$` */ //nolint
		sink = string(b) /* want `the bare //nolint here does not count` */                                                                           //nolint // with an explanation
		//secmem:allow a directive with a reason still counts beside it
		sink = string(b) //nolint // for another tool
	})
}

// Directives that do not name secmem-lint leave the finding in place.
func directiveNegatives(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(b []byte) {
		sink = string(b) //nolint:gosec // want `secmem-lint: string\(\) copies borrowed secret bytes[^(]*$`
		sink = string(b) //nolint:gosec,errcheck // want `secmem-lint: string\(\) copies borrowed secret bytes`
		sink = string(b) //nolint:secmem-lintx // want `secmem-lint: string\(\) copies borrowed secret bytes`
		sink = string(b) //nolintfoo // want `secmem-lint: string\(\) copies borrowed secret bytes`
	})
}
