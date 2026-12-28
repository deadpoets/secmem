package secmem

import "testing"

func TestHardenLevel_String(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		level HardenLevel
		want  string
	}{
		{HardenNone, "none"},
		{HardenNoDump, "no-dump"},
		{HardenNoDump | HardenNoNewPriv, "no-dump|no-new-privs"},
		{HardenStrictHandles | HardenNoDynamicCode, "strict-handles|no-dynamic-code"},
		{1 << 8, "0x100"},
		{HardenNoDump | 1<<8, "no-dump|0x100"},
	} {
		if got := c.level.String(); got != c.want {
			t.Errorf("HardenLevel(%d).String() = %q, want %q", int(c.level), got, c.want)
		}
	}
}
