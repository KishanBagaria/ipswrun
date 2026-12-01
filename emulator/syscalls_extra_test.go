package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDevIoctls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		cases := []struct {
			path      string
			wantDtype uint32
		}{
			{"/dev/null", 2},
			{"/dev/zero", 2},
			{"/dev/random", 0},
			{"/dev/urandom", 0},
		}
		for _, tc := range cases {
			fd := p.doOpen(tc.path, 0, 0)
			if fd < 0 {
				t.Fatalf("open %s = %d", tc.path, fd)
			}
			// FIODTYPE
			p.write(dataAddr, le32(0xdeadbeef))
			if r := sysIoctl(p, []uint64{uint64(fd), ioctlDeviceKind, dataAddr}); r != 0 {
				t.Errorf("%s FIODTYPE = %d, want 0", tc.path, r)
			}
			if got := p.u32(dataAddr); got != tc.wantDtype {
				t.Errorf("%s FIODTYPE value = %d, want %d", tc.path, got, tc.wantDtype)
			}
			// FIODTYPE with NULL pointer -> EFAULT via trap
			if x0, carry, stopped := p.trap(number(t, "ioctl"), uint64(fd), ioctlDeviceKind, 0); stopped != "" || !carry || x0 != eFAULT {
				t.Errorf("%s FIODTYPE(NULL) = x0:%d carry:%v stopped:%q, want EFAULT", tc.path, x0, carry, stopped)
			}
			// TIOCGETA and TIOCGWINSZ -> ENODEV
			if r := sysIoctl(p, []uint64{uint64(fd), ioctlGetTerm, dataAddr}); r != -eNODEV {
				t.Errorf("%s TIOCGETA = %d, want -ENODEV (%d)", tc.path, r, -eNODEV)
			}
			if r := sysIoctl(p, []uint64{uint64(fd), ioctlGetSize, dataAddr}); r != -eNODEV {
				t.Errorf("%s TIOCGWINSZ = %d, want -ENODEV (%d)", tc.path, r, -eNODEV)
			}
			// FIONBIO toggles O_NONBLOCK read back via fcntl(F_GETFL)
			p.write(dataAddr, le32(1))
			if r := sysIoctl(p, []uint64{uint64(fd), ioctlNonblock, dataAddr}); r != 0 {
				t.Errorf("%s FIONBIO(1) = %d, want 0", tc.path, r)
			}
			if fl := sysFcntl(p, []uint64{uint64(fd), 3, 0}); fl&flagNonblock == 0 {
				t.Errorf("%s F_GETFL after FIONBIO(1) = %#x, want O_NONBLOCK set", tc.path, fl)
			}
			p.write(dataAddr, le32(0))
			if r := sysIoctl(p, []uint64{uint64(fd), ioctlNonblock, dataAddr}); r != 0 {
				t.Errorf("%s FIONBIO(0) = %d, want 0", tc.path, r)
			}
			if fl := sysFcntl(p, []uint64{uint64(fd), 3, 0}); fl&flagNonblock != 0 {
				t.Errorf("%s F_GETFL after FIONBIO(0) = %#x, want O_NONBLOCK clear", tc.path, fl)
			}
			p.closeFD(uint64(fd))
		}

		// stdioFD backed by /dev/null behaves identically to /dev/null.
		nh, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("host open /dev/null: %v", err)
		}
		defer syscall.Close(nh)
		stdFD := p.newFD(&fd{kind: stdioFD, host: nh})
		if r := sysIoctl(p, []uint64{stdFD, ioctlDeviceKind, dataAddr}); r != 0 || p.u32(dataAddr) != 2 {
			t.Errorf("stdio /dev/null FIODTYPE = (%d, %d), want (0, 2)", r, p.u32(dataAddr))
		}
		if r := sysIoctl(p, []uint64{stdFD, ioctlGetTerm, dataAddr}); r != -eNODEV {
			t.Errorf("stdio /dev/null TIOCGETA = %d, want -ENODEV", r)
		}
		delete(p.fds, stdFD)

		// Regular files still return ENOTTY.
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "reg"), []byte("hi"), 0o644); err != nil {
			t.Fatal(err)
		}
		rfd := p.doOpen(GuestHome+"/reg", 0, 0)
		if rfd < 0 {
			t.Fatalf("open reg = %d", rfd)
		}
		if r := sysIoctl(p, []uint64{uint64(rfd), ioctlDeviceKind, dataAddr}); r != -eNOTTY {
			t.Errorf("regular file FIODTYPE = %d, want -ENOTTY", r)
		}
		p.closeFD(uint64(rfd))
	})
}

func TestInt32SyscallArgNarrowing(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const garbage = uint64(0xdeadbeef) << 32

		// fcntl(fd, F_GETFL/F_SETFD/F_DUPFD/F_NOCACHE) with upper-32-bit garbage via trap.
		fd := p.doOpen("/dev/null", 0, 0)
		if fd < 0 {
			t.Fatalf("open /dev/null = %d", fd)
		}
		defer p.closeFD(uint64(fd))

		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd)|garbage, 3|garbage, 0|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_GETFL) with garbage = x0:%#x carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd)|garbage, 2|garbage, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_SETFD, 1) with garbage = x0:%#x carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd)|garbage, 1|garbage, 0); stopped != "" || carry || x0 != 1 {
			t.Errorf("fcntl(F_GETFD) with garbage = x0:%#x carry:%v stopped:%q, want 1", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd)|garbage, 0|garbage, 10|garbage); stopped != "" || carry || x0 != 10 {
			t.Errorf("fcntl(F_DUPFD, 10) with garbage = x0:%#x carry:%v stopped:%q, want 10", x0, carry, stopped)
		} else {
			p.closeFD(x0)
		}
		// F_NOCACHE with int32(arg) == 0 despite upper garbage must clear flagNoCache.
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd), 48|garbage, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_NOCACHE, 1) = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd), 48|garbage, 0|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_NOCACHE, 0|garbage) = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if fl := sysFcntl(p, []uint64{uint64(fd), 3, 0}); fl&flagNoCache != 0 {
			t.Errorf("F_GETFL after F_NOCACHE(0|garbage) = %#x, want flagNoCache cleared", fl)
		}

		// flock(fd, LOCK_SH / LOCK_UN) with upper-32-bit garbage via trap.
		if x0, carry, stopped := p.trap(number(t, "flock"), uint64(fd)|garbage, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("flock(LOCK_SH) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "flock"), uint64(fd)|garbage, 8|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("flock(LOCK_UN) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}

		// socketpair, getsockopt, setsockopt, shutdown with upper-32-bit garbage via trap.
		if x0, carry, stopped := p.trap(number(t, "socketpair"), domainLocal|garbage, socketStream|garbage, 0|garbage, dataAddr); stopped != "" || carry || x0 != 0 {
			t.Fatalf("socketpair with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		sp0, sp1 := uint64(p.u32(dataAddr)), uint64(p.u32(dataAddr+4))
		defer p.closeFD(sp0)
		defer p.closeFD(sp1)

		p.write(dataAddr+0x20, le32(1))
		if x0, carry, stopped := p.trap(number(t, "setsockopt"), sp0|garbage, levelSocket|garbage, optionNoSignal|garbage, dataAddr+0x20, 4|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("setsockopt(SO_NOSIGPIPE) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		p.write(dataAddr+0x30, le32(4))
		if x0, carry, stopped := p.trap(number(t, "getsockopt"), sp0|garbage, levelSocket|garbage, optionNoSignal|garbage, dataAddr+0x28, dataAddr+0x30); stopped != "" || carry || x0 != 0 || p.u32(dataAddr+0x28) != 1 {
			t.Errorf("getsockopt(SO_NOSIGPIPE) with garbage = x0:%#x carry:%v val:%d stopped:%q", x0, carry, p.u32(dataAddr+0x28), stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "shutdown"), sp0|garbage, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("shutdown(SHUT_WR) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}

		// lseek(fd, 0, SEEK_CUR) and pathconf/fpathconf with upper-32-bit garbage.
		if x0, carry, stopped := p.trap(number(t, "lseek"), uint64(fd)|garbage, 0, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("lseek(SEEK_CUR) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fpathconf"), uint64(fd)|garbage, 4|garbage); stopped != "" || carry || x0 != 255 {
			t.Errorf("fpathconf(_PC_NAME_MAX) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
	})
}
