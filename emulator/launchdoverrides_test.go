package emulator

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLaunchOverrides(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	const name = "disabled.plist"
	const raw = `<plist version="1.0"><dict>
		<key>one</key><false/>
		<key>two</key><dict><key>Disabled</key><true/></dict>
		<key>three</key><integer>1</integer>
	</dict></plist>`
	if err := os.WriteFile(filepath.Join(base, name), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	mounts, err := openMounts([]Mount{{Guest: "/private/var/db/com.apple.xpc.launchd", Host: upper, Base: base}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeMounts(mounts)
	m := &Machine{mounts: mounts}
	got, err := m.readLaunchOverrides(name)
	if err != nil || !reflect.DeepEqual(got, map[string]bool{"one": false, "two": true}) {
		t.Fatalf("base settings = %v, %v", got, err)
	}
	mounts[0].setWhiteout(name)
	if got, err := m.readLaunchOverrides(name); err != nil || got != nil {
		t.Fatalf("masked settings = %v, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(upper, name), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.readLaunchOverrides(name); err == nil {
		t.Fatal("accepted corrupt override file")
	}
}

func TestLaunchOverrideRegistration(t *testing.T) {
	env := plistEnv{overrides: &launchOverrides{System: map[string]bool{"same": false}, User: map[string]bool{"same": true}}}
	raw := map[string]any{"Label": "same", "Disabled": true, "MachServices": map[string]any{"alias": true}}
	job, err := parseLaunchdJob(raw, false, env)
	if err != nil || job == nil || job.raw["Disabled"] != true {
		t.Fatalf("system override should enable job without rewriting its plist: %v, %v", job, err)
	}
	delete(raw, "Disabled")
	if job, err := parseLaunchdJob(raw, true, env); err != nil || job != nil {
		t.Fatalf("disabled user job = %v, %v", job, err)
	}
}

func TestLaunchOverrideTemplateError(t *testing.T) {
	mounts, err := openMounts([]Mount{{
		Guest: "/private/var", Host: t.TempDir(), Data: true,
		Template: func(string) (TemplateEntry, error) { return TemplateEntry{}, errors.New("missing template") },
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeMounts(mounts)
	m := &Machine{mounts: mounts, clock: newClock()}
	if _, err := m.readLaunchOverrides("disabled.plist"); err == nil || !strings.Contains(err.Error(), "missing template") {
		t.Fatalf("template error = %v", err)
	}
}

func TestBootMountTemplateError(t *testing.T) {
	mounts, err := openMounts([]Mount{{
		Guest: "/private", Host: t.TempDir(), Data: true,
		Template: func(string) (TemplateEntry, error) { return TemplateEntry{}, errors.New("missing boot template") },
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeMounts(mounts)
	m := &Machine{mounts: mounts, clock: newClock()}
	if err := m.bootMounts(); err == nil || !strings.Contains(err.Error(), "missing boot template") {
		t.Fatalf("boot error = %v", err)
	}
}
