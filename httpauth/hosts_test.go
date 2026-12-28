package httpauth_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/deadpoets/secmem/httpauth"
)

// seenBase is a base transport that records what reached it.
type seenBase struct {
	calls int
	auth  string
}

func (b *seenBase) RoundTrip(r *http.Request) (*http.Response, error) {
	b.calls++
	b.auth = r.Header.Get("Authorization")
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
}

// TestHosts_WhatEachEntryAdmits is the filter's whole rule as a table: a
// request gets the credential, passes through without it, or is refused.
func TestHosts_WhatEachEntryAdmits(t *testing.T) {
	t.Parallel()
	const (
		sent     = "sent"
		bare     = "forwarded without the credential"
		mismatch = "ErrHostMismatch"
		insecure = "ErrInsecureScheme"
	)
	tok := newToken(t, []byte("tok"))
	for _, tc := range []struct {
		entries  string // separated by spaces
		withHTTP bool   // WithInsecureHTTP
		url      string
		want     string
	}{
		// The default port, written or not, is the same origin.
		{"api.example", false, "https://api.example/", sent},
		{"api.example", false, "https://api.example:443/", sent},
		{"api.example:443", false, "https://api.example/", sent},
		{"https://api.example:443", false, "https://api.example/", sent},
		{"https://api.example", false, "https://api.example:/", sent},
		{"http://api.example", false, "http://api.example:80/", sent},
		{"http://api.example:80", false, "http://api.example/", sent},
		{"api.example", true, "http://api.example:80/", sent},

		// Any other port has to be listed.
		{"api.example", false, "https://api.example:8443/", mismatch},
		{"api.example:8443", false, "https://api.example/", mismatch},
		{"api.example:8443", false, "https://api.example:8443/", sent},
		{"api.example api.example:8443", false, "https://api.example:8443/", sent},
		{"api.example:80", false, "https://api.example/", mismatch},
		{"api.example:443", true, "http://api.example/", mismatch},
		{"api.example", true, "http://api.example:443/", mismatch},

		// Cleartext is refused as cleartext, whatever the port.
		{"api.example", false, "http://api.example/", insecure},
		{"api.example:443", false, "http://api.example/", insecure},
		{"https://api.example", true, "http://api.example/", insecure},
		{"https://api.example", false, "http://api.example:8080/", insecure},
		// Not when some entry admits it: then the port is what is wrong.
		{"https://api.example http://api.example:8080", false, "http://api.example/", mismatch},
		// And https to a host listed for http only is not cleartext.
		{"http://api.example:8080", false, "https://api.example:8080/", mismatch},

		// Spelling: case does not matter; anything else has to be as listed.
		{"API.Example", false, "https://api.eXAMPLE/", sent},
		{"api.example", false, "https://api.example./", mismatch},
		{"api.example.", false, "https://api.example/", mismatch},
		{"api.example.", false, "https://api.example./", sent},
		{"[::1]", false, "https://[::1]/", sent},
		{"[::1]", false, "https://[::1]:443/", sent},
		{"[::1]:8443", false, "https://[::1]:8443/", sent},
		{"[::1]", false, "https://[::1]:8443/", mismatch},
		{"[2001:DB8::1]", false, "https://[2001:db8::1]/", sent},
		{"[2001:db8::1]", false, "https://[2001:db8:0::1]/", mismatch},
		{"127.0.0.1", false, "https://[::ffff:127.0.0.1]/", mismatch},
		{"[fe80::1%eth0]", false, "https://[fe80::1%25eth0]/", sent},
		// A zone may be written as in a URL, and is then read as in a URL.
		{"[fe80::1%25eth0]", false, "https://[fe80::1%25eth0]/", sent},
		{"[fe80::1%25eth0]:8443", false, "https://[fe80::1%25eth0]:8443/", sent},
		{"[fe80::1%25eth0]", false, "https://[fe80::1%25eth0]:8443/", mismatch},
		{"[fe80::1%25Ethernet%202]", false, "https://[fe80::1%25Ethernet%202]/", sent},
		{"[fe80::1%251]", false, "https://[fe80::1%251]/", sent},
		{"[fe80::1%25]", false, "https://[fe80::1%2525]/", sent},
		{"[fe80::1%25251]", false, "https://[fe80::1%25251]/", sent},
		{"[fe80::1%251]", false, "https://[fe80::1%25251]/", bare},

		// Outside ASCII, case does matter. The two spellings of sigma are
		// two domains in DNS.
		{"βόλος.example", false, "https://βόλος.example/", sent},
		{"βόλος.example", false, "https://βόλοσ.example/", mismatch},
		{"βόλος.EXAMPLE", false, "https://βόλος.example/", sent},
		{"bücher.example", false, "https://BÜCHER.example/", mismatch},
		{"xn--bcher-kva.example", false, "https://XN--bcher-kva.example/", sent},
		{"xn--bcher-kva.example", false, "https://bücher.example/", bare},

		// No scheme in the URL: no opt-in covers it.
		{"api.example", false, "//api.example/", insecure},
		{"api.example", true, "//api.example/", insecure},
		{"https://api.example", true, "//api.example/", insecure},
		{"http://api.example", true, "//api.example/", insecure},
		{"api.example", true, "//other.example/", bare},

		// Other hosts are not this Transport's business.
		{"api.example", false, "https://other.example/", bare},
		{"api.example", false, "http://other.example/", bare},
		{"api.example", false, "https://www.api.example/", bare},
		{"api.example", false, "https://api.example.evil.example/", bare},
		{"api.example", false, "https://api.example@evil.example/", bare},
		{"[::1]", false, "https://[::2]/", bare},
		{"127.0.0.1", false, "https://127.0.0.2/", bare},
		{"[fe80::1%eth0]", false, "https://[fe80::1%25eth1]/", bare},
	} {
		opts := []httpauth.Option{httpauth.WithHosts(strings.Fields(tc.entries)...)}
		if tc.withHTTP {
			opts = append(opts, httpauth.WithInsecureHTTP())
		}
		base := &seenBase{}
		tr := mustNew(t)(httpauth.NewBearer(tok, append(opts, httpauth.WithBase(base))...))
		err := do(t, tr, tc.url)

		var got string
		switch {
		case errors.Is(err, httpauth.ErrHostMismatch):
			got = mismatch
			for _, e := range strings.Fields(tc.entries) {
				if !strings.Contains(err.Error(), `"`+e+`"`) {
					t.Errorf("%s with %q: the error does not name the entry %q: %v", tc.url, tc.entries, e, err)
				}
			}
		case errors.Is(err, httpauth.ErrInsecureScheme):
			got = insecure
		case err != nil:
			got = err.Error()
		case base.auth == "Bearer tok":
			got = sent
		case base.auth == "":
			got = bare
		}
		if err != nil && base.calls != 0 {
			t.Errorf("%s with %q: the refused request was sent", tc.url, tc.entries)
		}
		if got != tc.want {
			t.Errorf("%s with %q (WithInsecureHTTP %v): %s, want %s", tc.url, tc.entries, tc.withHTTP, got, tc.want)
		}
	}
}
