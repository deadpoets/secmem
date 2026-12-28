package secmem

import (
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// TestHardenProcess_TriesEveryStep: a policy that fails must not cost the caller
// the one after it. The setter is replaced, so this process is not hardened. Not
// parallel: it swaps a package variable.
func TestHardenProcess_TriesEveryStep(t *testing.T) {
	defer func(f func(uintptr, uint32) error) { setMitigationPolicy = f }(setMitigationPolicy)

	const strict, code = uintptr(processStrictHandleCheckPolicy), uintptr(processDynamicCodePolicy)
	for _, tc := range []struct {
		name  string
		fails map[uintptr]error
		level HardenLevel
	}{
		{"all succeed", nil, HardenStrictHandles | HardenNoDynamicCode},
		{"strict handles fail", map[uintptr]error{strict: windows.ERROR_ACCESS_DENIED}, HardenNoDynamicCode},
		{"code guard fails", map[uintptr]error{code: windows.ERROR_INVALID_PARAMETER}, HardenStrictHandles},
		{"both fail", map[uintptr]error{strict: windows.ERROR_ACCESS_DENIED, code: windows.ERROR_INVALID_PARAMETER}, HardenNone},
	} {
		var tried []uintptr
		setMitigationPolicy = func(policy uintptr, _ uint32) error {
			tried = append(tried, policy)
			return tc.fails[policy]
		}
		level, err := HardenProcess()
		if level != tc.level {
			t.Errorf("%s: level = %v, want %v", tc.name, level, tc.level)
		}
		if !slices.Equal(tried, []uintptr{strict, code}) {
			t.Errorf("%s: tried policies %v, want both", tc.name, tried)
		}
		if (err == nil) != (len(tc.fails) == 0) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		for _, want := range tc.fails {
			if !errors.Is(err, want) {
				t.Errorf("%s: err = %v, does not match %v", tc.name, err, want)
			}
		}
	}
}
