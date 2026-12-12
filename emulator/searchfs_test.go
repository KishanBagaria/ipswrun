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

func TestSearchfsCountFaultRestart(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			dir   = dataAddr
			block = dir + 0x100
			want  = block + 0x100
			state = want + 0x100
			count = state + 0x400
		)
		p.write(dir, str("/"))
		p.write(block, le64(want))
		p.write(want, le32(5, 1, 0, 0, 0, 0))
		for _, indirect := range []bool{false, true} {
			p.write(state, le32(0, 9))
			p.write(count, le64(123))
			num := number(t, "searchfs")
			args := []uint64{dir, block, 0, 0, 1, state}
			if indirect {
				args = append([]uint64{uint64(num)}, args...)
				num = 0
			}
			for i, arg := range args {
				p.setX(i, arg)
			}
			// Dispatch one SVC at a time, supplying a writable destination
			// for the retry so an invalid count cannot loop indefinitely.
			p.uc.setReg(regPC, codeAddr+4)
			p.bsd(num)
			if pc := p.uc.reg(regPC); pc != codeAddr || p.u32(state+4) != 0 {
				t.Errorf("indirect=%t: restart pc %#x layer %d", indirect, pc, p.u32(state+4))
			}
			for i, arg := range args {
				if p.x(i) != arg {
					t.Errorf("indirect=%t: changed x%d to %#x", indirect, i, p.x(i))
				}
			}
			p.setX(len(args)-4, count)
			p.uc.setReg(regPC, codeAddr+4)
			p.bsd(num)
			if p.uc.reg(regPC) != codeAddr+4 || p.x(0) != 0 || p.uc.reg(regNZCV)&carryFlag != 0 || p.u64(count) != 0 {
				t.Errorf("indirect=%t: retry failed with x0=%#x count %d", indirect, p.x(0), p.u64(count))
			}
		}
	})
}
