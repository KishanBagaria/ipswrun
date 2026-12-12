package emulator

import (
	"strconv"
	"syscall"
	"testing"
)

func TestDescriptorNamed(t *testing.T) {
	for path, want := range map[string]int64{
		"/dev/stdin": 0, "/dev/stdout": 1, "/dev/stderr": 2, "/dev/fd/0": 0, "/dev/fd/63": 63, "/dev/fd//7": 7, "/dev/./fd/7": 7,
		"/dev/fd": -1, "/dev/fd/": -1, "/dev/fd/x": -1, "/dev/fd/-1": -1, "/dev/fd/3/x": -1, "/dev/fd/99999999999": -1, "/dev/null": -1, "dev/fd/3": -1,
	} {
		got := int64(-1)
		if n, ok := descriptorNamed(path); ok {
			got = int64(n)
		}
		if got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
}

func TestDevFDAtStatModeAndStatfs(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			devfdPath = dataAddr + 0x100
			f755Path  = dataAddr + 0x140
			otherPath = dataAddr + 0x180
			relFd     = dataAddr + 0x1c0
			relBad    = dataAddr + 0x1e0
			devPath   = dataAddr + 0x200
			stBuf     = dataAddr + 0x300
			sfsBuf    = dataAddr + 0x400
			rxBuf     = dataAddr + 0x1000
		)
		atCwd := ^uint64(1)
		p.write(devfdPath, str("/dev/fd"))
		p.write(f755Path, str(GuestHome+"/devfd_755"))
		p.write(otherPath, str(GuestHome+"/devfd_other"))
		p.write(relBad, str("9999"))

		// statfs64 on /dev/fd/0 reports devfs mounted on /dev; closed descriptor returns EBADF.
		p.write(devPath, str("/dev/fd/0"))
		if got := p.result(t, "statfs64", devPath, sfsBuf); got != 0 {
			t.Fatalf("statfs64(/dev/fd/0) = %d", got)
		}
		if fstype, mnton := p.cstr(sfsBuf+72), p.cstr(sfsBuf+88); fstype != "devfs" || mnton != "/dev" {
			t.Errorf("statfs64(/dev/fd/0) = (%q, %q), want (devfs, /dev)", fstype, mnton)
		}
		p.write(devPath, str("/dev/fd/9999"))
		if got := p.result(t, "statfs64", devPath, sfsBuf); got != -eBADF {
			t.Errorf("statfs64(/dev/fd/9999) = %d, want -EBADF", got)
		}

		// stat/lstat/fstatat on /dev/fd/N masks mode by open access mode while fstat keeps target mode.
		f755 := uint64(p.result(t, "open", f755Path, 0x202, 0o755))
		p.result(t, "fchmod", f755, 0o755)
		p.result(t, "close", f755)

		fdfd := uint64(p.result(t, "open", devfdPath, 0x100000, 0)) // O_RDONLY|O_DIRECTORY
		for _, tc := range []struct {
			flags    uint64
			wantMode uint16
		}{
			{0, 0o100444}, // O_RDONLY
			{1, 0o100200}, // O_WRONLY
			{2, 0o100644}, // O_RDWR
		} {
			fd := uint64(p.result(t, "open", f755Path, tc.flags, 0))
			p.write(relFd, str(strconv.FormatUint(fd, 10)))
			if got := p.result(t, "fstatat64", fdfd, relFd, stBuf, 0); got != 0 {
				t.Fatalf("fstatat64(/dev/fd/%d) = %d", fd, got)
			}
			if got := le.Uint16(p.read(stBuf+4, 2)); got != tc.wantMode {
				t.Errorf("stat(/dev/fd/N) flags=%d mode=%#o, want %#o", tc.flags, got, tc.wantMode)
			}
			if got := p.result(t, "fstat64", fd, stBuf); got != 0 {
				t.Fatalf("fstat64(%d) = %d", fd, got)
			}
			if got := le.Uint16(p.read(stBuf+4, 2)); got != 0o100755 {
				t.Errorf("fstat(%d) mode=%#o, want 0100755", fd, got)
			}
			p.result(t, "close", fd)
		}

		// *at calls on /dev/fd/N act on the descriptor or refuse with measured devfs errnos.
		rwfd := uint64(p.result(t, "open", f755Path, 2, 0))
		p.write(relFd, str(strconv.FormatUint(rwfd, 10)))
		for _, tc := range []struct {
			name string
			want int64
			args []uint64
		}{
			{"fchmodat", 0, []uint64{fdfd, relFd, 0o600, 0}},
			{"fchmodat", -eBADF, []uint64{fdfd, relBad, 0o600, 0}},
			{"fchflagsat", 0, []uint64{fdfd, relFd, 0, 0}},
			{"unlinkat", -ePERM, []uint64{fdfd, relFd, 0}},
			{"unlinkat", -eNOTDIR, []uint64{fdfd, relFd, 0x80}},
			{"readlinkat", -eINVAL, []uint64{fdfd, relFd, rxBuf, 64}},
			{"renameat", -eXDEV, []uint64{fdfd, relFd, atCwd, otherPath}},
			{"renameatx_np", -eXDEV, []uint64{fdfd, relFd, atCwd, otherPath, 0}},
			{"linkat", -ePERM, []uint64{fdfd, relFd, atCwd, otherPath, 0}},
			{"symlinkat", -ePERM, []uint64{otherPath, fdfd, relFd}},
			{"mkdirat", -eEXIST, []uint64{fdfd, relFd, 0o755}},
			{"mkfifoat", -eEXIST, []uint64{fdfd, relFd, 0o600}},
			{"mknodat", -eEXIST, []uint64{fdfd, relFd, syscall.S_IFIFO | 0o600, 0}},
		} {
			if got := p.result(t, tc.name, tc.args...); got != tc.want {
				t.Errorf("%s(/dev/fd/N) = %d, want %d", tc.name, got, tc.want)
			}
		}
		p.result(t, "close", rwfd)
		p.result(t, "close", fdfd)
	})
}

func TestDevfsMountCounts(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const buf = dataAddr + 0x1000
		before := p.devfsStatfs()
		fd, ok := p.openTerminal(ptmxDevice, 2)
		if !ok || fd < 0 {
			t.Errorf("open ptmx: %d", fd)
			return
		}
		mounted := p.devfsStatfs()
		nodes, blocks := le.Uint64(mounted[32:]), le.Uint64(mounted[8:])
		if nodes != le.Uint64(before[32:])+2 || blocks == 0 {
			t.Errorf("node count %d, blocks %d", nodes, blocks)
		}
		if n := p.result(t, "getfsstat64", buf, 2*statfsSize, 1); n != 2 ||
			p.u64(buf+statfsSize+32) != nodes || p.u64(buf+statfsSize+8) != blocks {
			t.Errorf("modern mount list disagrees with statfs, n=%d", n)
		}
		if n := p.result(t, "getfsstat", buf, 2*oldStatfsSize, 1); n != 2 ||
			p.u64(buf+oldStatfsSize+48) != nodes || p.u64(buf+oldStatfsSize+24) != blocks {
			t.Errorf("legacy mount list disagrees with statfs, n=%d", n)
		}
		if got := p.result(t, "close", uint64(fd)); got != 0 || p.nextTerminal() != 0 {
			t.Errorf("release ptmx: %d, next %d", got, p.nextTerminal())
		}
	})
}
