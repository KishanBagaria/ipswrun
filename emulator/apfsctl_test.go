package emulator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A native test cannot give itself the role entitlement or change the
// host's disk thresholds. Exercise these paths entirely on guest volumes.
func TestAPFSVolumeControls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.system = func(path string) (SystemFile, error) {
			if path == "/" {
				return SystemFile{Dir: true, Inode: &Inode{Mode: 0755}}, nil
			}
			return SystemFile{}, nil
		}
		const (
			name = dataAddr
			buf  = dataAddr + 0x100
		)
		p.write(name, str("/"))
		call := func(cmd uint64, want int64) {
			t.Helper()
			if got := p.result(t, "fsctl", name, cmd, buf, 0); got != want {
				t.Errorf("fsctl %#x = %d, want %d", cmd, got, want)
			}
		}
		p.write(buf, le16(1, 0x40))
		call(fsctlDevByRole, -ePERM)
		p.entitlements = "<plist><dict><key>com.apple.apfs.get-dev-by-role</key><true/></dict></plist>"
		call(fsctlDevByRole, 0)
		if got := p.cstr(buf + 4); got != dataFiles.device {
			t.Errorf("data device %q, want %q", got, dataFiles.device)
		}
		const gib = 1 << 30 / volumeBlockSize
		for _, test := range []struct {
			get, set    uint64
			normal, bad uint32
		}{
			{fsctlGetVeryLowDisk, fsctlSetVeryLowDisk, 3 * gib, 10 * gib},
			{fsctlGetLowDisk, fsctlSetLowDisk, 10 * gib, 11 * gib},
			{fsctlGetNearLowDisk, fsctlSetNearLowDisk, 11 * gib, 23 * gib / 2},
			{fsctlGetDesiredDisk, fsctlSetDesiredDisk, 23 * gib / 2, 11 * gib},
		} {
			call(test.get, 0)
			if got := p.u32(buf); got != test.normal {
				t.Errorf("default %#x = %d, want %d", test.get, got, test.normal)
			}
			p.write(buf, le32(test.normal+1))
			call(test.set, 0)
			p.write(buf, le32(test.bad))
			call(test.set, -eINVAL)
			call(test.get, 0)
			if got := p.u32(buf); got != test.normal+1 {
				t.Errorf("threshold %#x = %d, want %d", test.get, got, test.normal+1)
			}
		}
	})
}

func TestAPFSControlsSnapshot(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	unicorn := testUnicornForBackend(t, BackendUnicorn)
	home, data := t.TempDir(), t.TempDir()
	onMain(func() {
		const name = "/var/mobile/test/db"
		fd := p.doOpen(name, 0x202, 0600)
		if fd < 0 {
			t.Errorf("create %d", fd)
			return
		}
		p.closeFD(uint64(fd))
		p.write(dataAddr, str(name))
		p.write(dataAddr+256, le32(1))
		if rc := p.result(t, "fsctl", dataAddr, fsctlFastPromote, dataAddr+256, 4); rc != 0 {
			t.Errorf("promote %d", rc)
			return
		}
		p.write(dataAddr+256, le32(4000000))
		if rc := p.result(t, "fsctl", dataAddr, fsctlSetDesiredDisk, dataAddr+256, 0); rc != 0 {
			t.Errorf("set threshold %d", rc)
			return
		}
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		restored, err := snap.Instantiate(SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: unicorn, Cache: &dyldcache.Cache{}, Home: home, Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}})
		if err != nil {
			t.Error(err)
			return
		}
		defer restored.Close()
		q := restored.Main()
		if rc := q.result(t, "fsctl", dataAddr, fsctlInternalFlags, dataAddr+256, 0); rc != 0 || q.u64(dataAddr+256)&inodeFastPromote == 0 {
			t.Errorf("restored flags: %d %#x", rc, q.u64(dataAddr+256))
		}
		if rc := q.result(t, "fsctl", dataAddr, fsctlGetDesiredDisk, dataAddr+256, 0); rc != 0 || q.u32(dataAddr+256) != 4000000 {
			t.Errorf("restored threshold: %d %d", rc, q.u32(dataAddr+256))
		}
		if rc := q.doUnlink(name, false); rc != 0 || len(restored.apfsFlags) != 0 {
			t.Errorf("unlink: %d, remaining flags %v", rc, restored.apfsFlags)
		}
	})
}

func TestAPFSOverlayTotals(t *testing.T) {
	base, upper := t.TempDir(), t.TempDir()
	for _, layer := range []string{base, upper} {
		if err := os.Mkdir(filepath.Join(layer, "dir"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(base, "dir", "old"), filepath.Join(upper, "dir", "new")} {
		if err := os.WriteFile(file, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(base, "dir", "old"), filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	const mount = "/Library/Stats"
	_, p := newOverlayTestMachine(t, []Mount{{Guest: mount, Host: upper, Base: base, Data: true}})
	onMain(func() {
		p.survey = true
		totals := func(name string, want int64, count uint64) {
			t.Helper()
			if got := p.doFsctl(name, fsctlGetDirSize, dataAddr, 0, nil); got != want {
				t.Errorf("totals(%s) returned %d, want %d", name, got, want)
			} else if got == 0 && p.u64(dataAddr) != count {
				t.Errorf("totals(%s) counted %d, want %d", name, p.u64(dataAddr), count)
			}
		}
		totals(mount, 0, 3)
		totals(mount+"/dir", -eNOSYS, 0)
		if _, err := os.Stat(filepath.Join(upper, "dir", "old")); !os.IsNotExist(err) {
			t.Errorf("stats copied up base file: %v", err)
		}
		if err := p.doUnlink(mount+"/dir/old", false); err != 0 {
			t.Errorf("unlink: %d", err)
		}
		totals(mount+"/dir", 0, 1)
		p.write(dataAddr, le64(0))
		if err := p.doFsctl(mount+"/dir", fsctlMaintainSize, dataAddr, 0, nil); err != 0 {
			t.Errorf("maintain: %d", err)
		}
		totals(mount+"/dir", -eNOSYS, 0)
	})
}

// Invalid lookup keys can be rejected without knowing which snapshot
// was mounted. Valid keys must not turn into invented misses.
func TestAPFSSnapshotMetadata(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.system = func(path string) (SystemFile, error) {
			if path == "/" {
				return SystemFile{Dir: true, Inode: &Inode{Mode: 0755}}, nil
			}
			return SystemFile{}, nil
		}
		const buf = dataAddr + 128
		p.write(dataAddr, str("/"))
		for selector := uint64(0); selector <= 3; selector++ {
			p.write(buf, make([]byte, 288))
			p.write(buf, le64(selector))
			p.write(buf+8, le64(1))
			p.write(buf+24, le64(1))
			p.write(buf+32, str("snapshot"))
			// A slash after the NUL is not part of the name.
			p.write(buf+64, str("/"))
			if _, _, stopped := p.trap(number(t, "fsctl"), dataAddr, fsctlSnapshotInfo, buf, 0); !strings.Contains(stopped, "APFS snapshot metadata") {
				t.Errorf("selector %d: unexpected stop %q", selector, stopped)
			}
		}
	})
}
