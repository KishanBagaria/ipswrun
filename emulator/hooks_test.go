package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A hook's library is named to dyld only in the programs it is for, after what a program was
// given already, and once.
func TestHooked(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.cfg.Hooks = []Hook{{Program: "identityservicesd", Library: "/host/a.dylib"}, {Program: "identity*", Library: "/host/b.dylib"}}
		p.name = "identityservicesd"
		got := p.hooked([]string{"HOME=/Users/emu"})
		if want := []string{"HOME=/Users/emu", "DYLD_INSERT_LIBRARIES=/emu/hooks/a.dylib:/emu/hooks/b.dylib"}; !slices.Equal(got, want) {
			t.Errorf("hooked: %q, want %q", got, want)
		}
		if again := p.hooked(got); !slices.Equal(again, got) {
			t.Errorf("hooked twice: %q", again)
		}
		if got := p.hooked([]string{"DYLD_INSERT_LIBRARIES=/x.dylib"}); !slices.Equal(got, []string{"DYLD_INSERT_LIBRARIES=/x.dylib:/emu/hooks/a.dylib:/emu/hooks/b.dylib"}) {
			t.Errorf("hooked after another: %q", got)
		}
		p.name = "cat"
		if got := p.hooked([]string{"HOME=/Users/emu"}); !slices.Equal(got, []string{"HOME=/Users/emu"}) {
			t.Errorf("hooked a program of another name: %q", got)
		}
		if p.m.hookAt("/emu/hooks/b.dylib") == nil || p.m.hookAt("/emu/hooks/c.dylib") != nil {
			t.Error("hookAt")
		}
	})
}

func TestCheckHooks(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.dylib"), filepath.Join(dir, "x", "a.dylib")
	os.MkdirAll(filepath.Dir(b), 0o755)
	os.WriteFile(a, nil, 0o644)
	os.WriteFile(b, nil, 0o644)
	if err := CheckHooks([]Hook{{Program: "cat", Library: a}}); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]Hook{{{Program: "[", Library: a}}, {{Program: "cat", Library: dir}}, {{Program: "cat", Library: a}, {Program: "ls", Library: b}}} {
		if CheckHooks(bad) == nil {
			t.Errorf("%v was taken", bad)
		}
	}
}
