package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSearchfsDataVolume(t *testing.T) {
	p := newProcess(t)
	home, tmp, other := t.TempDir(), t.TempDir(), t.TempDir()
	for base, name := range map[string]string{home: "Needle", tmp: "another-needle", other: "other-needle"} {
		if err := os.WriteFile(filepath.Join(base, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	mounts, err := openMounts([]Mount{
		{Guest: GuestHome, Host: home, Data: true},
		{Guest: "/private/tmp", Host: tmp, Data: true},
		{Guest: "/Volumes/other", Host: other},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeMounts(mounts)
	onMain(func() {
		original := p.mounts
		p.mounts = mounts
		defer func() { p.mounts = original }()
		const (
			dir   = dataAddr
			block = dir + 0x100
			want  = block + 0x100
			param = want + 0x100
			out   = param + 0x100
			count = out + 0x100
			state = count + 0x100
		)
		p.write(dir, str(GuestHome))
		p.write(block, le64(want, out, 256, 1, 0, 0, param, 20, param, 20))
		p.write(block+80, le32(5, 1, 0, 0, 0, 0))
		p.write(want, le32(5, 1, 0, 0, 0, 0))
		p.write(param, append(le32(20, 8, 7), str("NEEDLE")...))
		seen := map[string]bool{}
		for i, flags := range []uint64{11, 10, 10} { // start, partial names, files
			rc := p.result(t, "searchfs", dir, block, count, 0, flags, state)
			n := p.u64(count)
			if i == 2 {
				if rc != 0 || n != 0 {
					t.Errorf("end: %d, count %d", rc, n)
				}
			} else {
				if rc != -eAGAIN || n != 1 {
					t.Errorf("step %d: %d, count %d", i, rc, n)
				}
				seen[p.cstr(out+12)] = true
			}
		}
		if !seen["Needle"] || !seen["another-needle"] {
			t.Errorf("data volume matches: %v", seen)
		}
	})
}
