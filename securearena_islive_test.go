package secmem

import (
	"errors"
	"testing"
)

// TestArenaSlot_IsLiveFollowsTheArena: a slot nobody released must not
// report live after its arena was destroyed or wiped, since every use of it
// fails.
func TestArenaSlot_IsLiveFollowsTheArena(t *testing.T) {
	for name, tc := range map[string]struct {
		end  func(*SecureArena) error
		want error
	}{
		"destroyed": {(*SecureArena).Destroy, ErrDestroyed},
		"wiped":     {func(*SecureArena) error { return WipeAllSecrets() }, ErrWiped},
	} {
		t.Run(name, func(t *testing.T) {
			arena, err := NewArena(32, 2, WithInsecureFallback())
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("NewArena: %v", err)
			}
			defer func() { _ = arena.Destroy() }()
			slot, err := arena.Acquire()
			if err != nil {
				t.Fatalf("Acquire: %v", err)
			}
			if !slot.IsLive() {
				t.Fatal("IsLive() = false for a slot in use")
			}
			if err := tc.end(arena); err != nil {
				t.Fatalf("ending the arena: %v", err)
			}
			if slot.IsLive() {
				t.Error("IsLive() = true although the arena is gone")
			}
			// What IsLive has to agree with.
			if err := slot.WithBytes(func([]byte) {}); !errors.Is(err, tc.want) {
				t.Errorf("WithBytes = %v, want %v", err, tc.want)
			}
			// A handle that is not live is still the caller's to release.
			if err := slot.Release(); err != nil {
				t.Errorf("Release = %v, want nil", err)
			}
			if n := arena.LiveCount(); name == "wiped" && n != 0 {
				t.Errorf("LiveCount() = %d after Release, want 0", n)
			}
		})
	}
}
