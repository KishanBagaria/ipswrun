package emulator

import "testing"

// A service its plist hides until check-in is told apart from the job's others, whatever the
// case of the key.
func TestJobHides(t *testing.T) {
	job := &Job{plist: &launchdJob{MachServices: map[string]any{
		"com.example.hidden": map[string]any{"HideUntilCheckIn": true},
		"com.example.cased":  map[string]any{"hideuntilcheckin": true},
		"com.example.off":    map[string]any{"HideUntilCheckIn": false},
		"com.example.plain":  true,
	}}}
	for name, want := range map[string]bool{"com.example.hidden": true, "com.example.cased": true, "com.example.off": false, "com.example.plain": false, "com.example.other": false} {
		if got := job.hides(name); got != want {
			t.Errorf("hides(%q) = %v, want %v", name, got, want)
		}
	}
	if (*Job)(nil).hides("x") || (&Job{}).hides("x") {
		t.Error("a job with no plist hides a service")
	}
}
