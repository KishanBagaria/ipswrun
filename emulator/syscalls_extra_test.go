package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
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
			// FIOCLEX / FIONCLEX toggle FD_CLOEXEC
			if r := sysIoctl(p, []uint64{uint64(fd), 0x20006601, 0}); r != 0 || !p.cloexec[uint64(fd)] {
				t.Errorf("%s FIOCLEX = %d cloexec=%v, want 0 true", tc.path, r, p.cloexec[uint64(fd)])
			}
			if r := sysIoctl(p, []uint64{uint64(fd), 0x20006602, 0}); r != 0 || p.cloexec[uint64(fd)] {
				t.Errorf("%s FIONCLEX = %d cloexec=%v, want 0 false", tc.path, r, p.cloexec[uint64(fd)])
			}
			p.closeFD(uint64(fd))
		}

		// stdioFD backed by /dev/null behaves identically to /dev/null.
		nh, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("host open /dev/null: %v", err)
		}
		defer syscall.Close(nh)
		stdFD := p.newFD(&stdioFile{host: nh})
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
		// F_SINGLE_WRITER with int32(arg) == 0 despite upper garbage must clear flagSingle.
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "sw"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		swfd := p.doOpen(GuestHome+"/sw", 2, 0) // O_RDWR
		if swfd < 0 {
			t.Fatalf("open sw = %d", swfd)
		}
		defer p.closeFD(uint64(swfd))
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(swfd), 76|garbage, 1|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_SINGLE_WRITER, 1) = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(swfd), 76|garbage, 0|garbage); stopped != "" || carry || x0 != 0 {
			t.Errorf("fcntl(F_SINGLE_WRITER, 0|garbage) = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if fl := sysFcntl(p, []uint64{uint64(swfd), 3, 0}); fl&flagSingleWriter != 0 {
			t.Errorf("F_GETFL after F_SINGLE_WRITER(0|garbage) = %#x, want flagSingleWriter cleared", fl)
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

func TestMeasuredExtraSyscalls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// thread_selfusage (482): returns thread CPU time in 24 MHz Mach ticks (125/3 ns/tick).
		p.current.user = 5 * time.Millisecond
		p.current.system = 1 * time.Millisecond
		wantTicks := uint64(6*time.Millisecond) * 3 / 125
		if x0, carry, stopped := p.trap(482); stopped != "" || carry || x0 < wantTicks {
			t.Errorf("thread_selfusage = x0:%d carry:%v stopped:%q, want >= %d", x0, carry, stopped, wantTicks)
		}

		// audit_session_self (428): returns Mach send right on macOS, same name + incremented urefs on repeat.
		p1, carry1, stop1 := p.trap(428)
		p2, carry2, stop2 := p.trap(428)
		if stop1 != "" || carry1 || p1 == 0 || stop2 != "" || carry2 || p2 != p1 {
			t.Fatalf("audit_session_self = (%#x,%v,%q) then (%#x,%v,%q)", p1, carry1, stop1, p2, carry2, stop2)
		}
		r := p.names[uint32(p1)]
		if r == nil || r.sends != 2 || r.receive {
			t.Fatalf("audit_session_self right = %+v, want send-only with 2 urefs", r)
		}
		// Deallocating both send rights lets the session's port go.
		p.releaseSend(uint32(p1))
		p.releaseSend(uint32(p1))
		if len(p.m.auditPorts) != 0 {
			t.Errorf("the session's port is still there after dropping all send rights")
		}
		// On iOS (!CONFIG_AUDIT), audit_session_self returns ENOSYS.
		origPlatform := p.cache.Platform
		p.cache.Platform = dyldcache.IOS
		if x0, carry, stopped := p.trap(428); stopped != "" || !carry || x0 != eNOSYS {
			t.Errorf("iOS audit_session_self = x0:%d carry:%v stopped:%q, want ENOSYS", x0, carry, stopped)
		}
		p.cache.Platform = origPlatform

		// debug_syscall_reject (547) & debug_syscall_reject_config (548) -> ENOTSUP without touching ptrs.
		for _, num := range []int64{547, 548} {
			if x0, carry, stopped := p.trap(num, nowhere, 8, 0); stopped != "" || !carry || x0 != eNOTSUP {
				t.Errorf("syscall %d = x0:%d carry:%v stopped:%q, want ENOTSUP", num, x0, carry, stopped)
			}
		}

		// log_data (533), record_system_event (552), oslog_coproc_reg (67), oslog_coproc (68):
		// unentitled non-root -> EPERM even with bad pointer; root stops as unimplemented.
		for _, num := range []int64{533, 552, 67, 68} {
			if x0, carry, stopped := p.trap(num, nowhere, nowhere, nowhere, 16); stopped != "" || !carry || x0 != ePERM {
				t.Errorf("unentitled syscall %d = x0:%d carry:%v stopped:%q, want EPERM", num, x0, carry, stopped)
			}
		}
		p.uid = 0
		p.survey = true
		for _, num := range []int64{533, 552, 67, 68} {
			before := len(p.missing)
			if x0, carry, _ := p.trap(num, 0, 0, 0, 0); !carry || x0 != eNOSYS || len(p.missing) == before {
				t.Errorf("root syscall %d = x0:%d carry:%v missing delta:%d, want unimplemented", num, x0, carry, len(p.missing)-before)
			}
		}
		p.uid = p.m.user.uid
		p.survey = false

		// crossarch_trap (38): op 0 -> ENOTSUP, non-zero -> EINVAL.
		if x0, carry, stopped := p.trap(38, 0, 0, 0, 0); stopped != "" || !carry || x0 != eNOTSUP {
			t.Errorf("crossarch_trap(0) = x0:%d carry:%v stopped:%q, want ENOTSUP", x0, carry, stopped)
		}
		for _, op := range []uint64{1, 2, ^uint64(0)} {
			if x0, carry, stopped := p.trap(38, op, 0, 0, 0); stopped != "" || !carry || x0 != eINVAL {
				t.Errorf("crossarch_trap(%d) = x0:%d carry:%v stopped:%q, want EINVAL", op, x0, carry, stopped)
			}
		}

		// work_interval_ctl (499): measured macOS 27.2.1 behavior.
		for _, op := range []uint64{0, 1} {
			if x0, carry, stopped := p.trap(499, op, 0, 0, 0); stopped != "" || !carry || x0 != eNOTSUP {
				t.Errorf("work_interval_ctl(%d) = x0:%d carry:%v stopped:%q, want ENOTSUP", op, x0, carry, stopped)
			}
		}
		if x0, carry, stopped := p.trap(499, 4, 0, 0, 0); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("work_interval_ctl(CREATE2, NULL) = x0:%d carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(499, 4, 0, nowhere, 48); stopped != "" || !carry || x0 != eFAULT {
			t.Errorf("work_interval_ctl(CREATE2, bad ptr) = x0:%d carry:%v stopped:%q, want EFAULT", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(499, 4, 0, dataAddr, 48); stopped != "" || !carry || x0 != ePERM {
			t.Errorf("work_interval_ctl(CREATE2, unentitled) = x0:%d carry:%v stopped:%q, want EPERM", x0, carry, stopped)
		}
		// XML <false/> entitlement must still be treated as unentitled (EPERM).
		p.entitlements = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.private.log-data</key><false/></dict></plist>`
		if x0, carry, stopped := p.trap(533, 0, 0, 0, 0); stopped != "" || !carry || x0 != ePERM {
			t.Errorf("log_data with <false/> entitlement = x0:%d carry:%v stopped:%q, want EPERM", x0, carry, stopped)
		}
		p.entitlements = ""
		if x0, carry, stopped := p.trap(499, 5, 0, 0, 0); stopped != "" || carry || x0 != 0 {
			t.Errorf("work_interval_ctl(JOIN, 0) = x0:%d carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(499, 5, 0xdead, 0, 0); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("work_interval_ctl(JOIN, 0xdead) = x0:%d carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(499, 5, 0, dataAddr, 48); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("work_interval_ctl(JOIN, non-zero arg) = x0:%d carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(499, 7, 0, 0, 0); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("work_interval_ctl(7) = x0:%d carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
		}

		// coalition_info (459): measured macOS 27.2.1 behavior.
		if x0, carry, stopped := p.trap(459, 1, 0, dataAddr, dataAddr+8); stopped != "" || !carry || x0 != eFAULT {
			t.Errorf("coalition_info(NULL cid) = x0:%d carry:%v stopped:%q, want EFAULT", x0, carry, stopped)
		}
		p.write(dataAddr, le64(1))
		p.write(dataAddr+8, le64(0))
		if x0, carry, stopped := p.trap(459, 2, dataAddr, dataAddr+16, dataAddr+8); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("coalition_info(flavor=2) = x0:%d carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(459, 1, dataAddr, dataAddr+16, dataAddr+8); stopped != "" || carry || x0 != 0 {
			t.Errorf("coalition_info(flavor=1, cid=1, sz=0) = x0:%d carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		p.write(dataAddr, le64(999999))
		if x0, carry, stopped := p.trap(459, 1, dataAddr, dataAddr+16, dataAddr+8); stopped != "" || !carry || x0 != eSRCH {
			t.Errorf("coalition_info(unknown cid) = x0:%d carry:%v stopped:%q, want ESRCH", x0, carry, stopped)
		}

		// coalition_policy_set (556) and coalition_policy_get (557): as measured on macOS 27.2.1,
		// with the entitlement in a virtual machine.
		policy := func(what string, number int64, want int64, failed bool, args ...uint64) {
			t.Helper()
			args = append(args, 0, 0, 0)
			if x0, carry, stopped := p.trap(number, args[0], args[1], args[2], 0); stopped != "" || carry != failed || int64(x0) != want {
				t.Errorf("%s = x0:%d carry:%v stopped:%q, want %d failed %v", what, x0, carry, stopped, want, failed)
			}
		}
		policy("coalition_policy_get with no entitlement", 557, ePERM, true, 999999, 1)
		policy("coalition_policy_set with no entitlement", 556, ePERM, true, 3, 1, 0)
		mine := p.m.newCoalitions()
		before := p.coalitions
		p.coalitions = mine
		p.entitlements = "<plist><dict><key>com.apple.private.coalition-policy</key><true/></dict></plist>"
		policy("coalition_policy_get of none", 557, eSRCH, true, 0, 1)
		policy("coalition_policy_set of one there is not", 556, eSRCH, true, 999999, 9, 0)
		policy("coalition_policy_get of the kernel's of what is used", 557, eNOTSUP, true, 1, 9)
		policy("coalition_policy_set of its own of what is used", 556, eNOTSUP, true, mine[0], 1, 0)
		policy("coalition_policy_get of the kernel's", 557, 0, false, 3, 1)
		policy("coalition_policy_get of no flavour", 557, eINVAL, true, mine[1], 0)
		policy("coalition_policy_set of flavour 2", 556, eINVAL, true, mine[1], 2, 0)
		policy("coalition_policy_set to 2", 556, eINVAL, true, mine[1], 1, 2)
		policy("coalition_policy_get before any set", 557, 0, false, mine[1], 1)
		policy("coalition_policy_set to held", 556, 0, false, mine[1], 1, 1)
		policy("coalition_policy_get once held", 557, 1, false, mine[1], 1)
		policy("coalition_policy_get of the kernel's, another held", 557, 0, false, 3, 1)
		policy("coalition_policy_set to not held", 556, 0, false, mine[1], 1, 0)
		policy("coalition_policy_get once not held", 557, 0, false, mine[1], 1)
		p.entitlements, p.coalitions = "", before

		for _, tc := range []struct {
			domain, kind uint64
			want         uint64
		}{
			{0, socketStream, eAFNOSUPPORT},
			{3, socketStream, eAFNOSUPPORT},
			{99, socketDatagram, eAFNOSUPPORT},
			{17, socketStream, ePROTONOSUPPORT},
			{27, socketStream, ePROTONOSUPPORT},
			{27, socketRaw, ePERM},
			{29, socketRaw, ePERM},
			{40, socketStream, eNODEV},
			{40, socketDatagram, ePROTONOSUPPORT},
		} {
			if x0, carry, stopped := p.trap(number(t, "socket"), tc.domain, tc.kind, 0); stopped != "" || !carry || x0 != tc.want {
				t.Errorf("socket(%d, %d, 0) = x0:%d carry:%v stopped:%q, want %d", tc.domain, tc.kind, x0, carry, stopped, tc.want)
			}
		}
	})
}

func TestFSGapsMkfifoatRenameLinkFsync(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		homeFD := p.doOpen(GuestHome, 0, 0)
		defer p.closeFD(uint64(homeFD))
		const p1, p2 uint64 = dataAddr, dataAddr + 0x80

		// 1. mkfifoat (syscall 553)
		p.write(p1, str("f1"))
		if x0, carry, stopped := p.trap(553, uint64(homeFD), p1, 0o644); stopped != "" || carry || x0 != 0 {
			t.Errorf("mkfifoat ok = x0:%d carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(553, uint64(homeFD), p1, 0o644); stopped != "" || !carry || x0 != eEXIST {
			t.Errorf("mkfifoat exist = x0:%d carry:%v stopped:%q, want EEXIST", x0, carry, stopped)
		}
		p.write(p1, str("f2"))
		if x0, carry, stopped := p.trap(553, 9999, p1, 0o644); stopped != "" || !carry || x0 != eBADF {
			t.Errorf("mkfifoat badfd = x0:%d carry:%v stopped:%q, want EBADF", x0, carry, stopped)
		}
		p.write(p1, str(GuestHome+"/f_abs"))
		if x0, carry, stopped := p.trap(553, 9999, p1, 0o644); stopped != "" || carry || x0 != 0 {
			t.Errorf("mkfifoat abs+badfd = x0:%d carry:%v stopped:%q, want 0", x0, carry, stopped)
		}

		// 2. fsync on kqueue and POSIX shared memory -> EINVAL
		kqFD := sysKqueue(p, nil)
		defer p.closeFD(uint64(kqFD))
		if r := sysFsync(p, []uint64{uint64(kqFD)}); r != -eINVAL {
			t.Errorf("fsync(kqueue) = %d, want -EINVAL", r)
		}
		p.write(p1, str("/fsyncshm"))
		shmFD := sysShmOpen(p, []uint64{p1, 0x202, 0o600}) // O_CREAT|O_RDWR
		if shmFD < 0 {
			t.Errorf("shm_open = %d", shmFD)
			return
		}
		defer p.closeFD(uint64(shmFD))
		if r := sysFsync(p, []uint64{uint64(shmFD)}); r != -eINVAL {
			t.Errorf("fsync(shm) = %d, want -EINVAL", r)
		}

		// 3. link / linkat of symlinks (absolute, relative, dangling, loop, bad flag)
		if err := os.WriteFile(filepath.Join(home, "ltgt"), []byte("target"), 0o644); err != nil {
			t.Errorf("write ltgt: %v", err)
			return
		}
		_ = os.Symlink(GuestHome+"/ltgt", filepath.Join(home, "labs"))
		_ = os.Symlink("/no/such/file", filepath.Join(home, "ldang"))
		_ = os.Symlink("lloop", filepath.Join(home, "lloop"))

		if r := p.doLink(GuestHome+"/labs", GuestHome+"/l_follow", true); r != 0 {
			t.Errorf("link(abs-sym) = %d, want 0", r)
		} else if info, err := os.Lstat(filepath.Join(home, "l_follow")); err != nil || !info.Mode().IsRegular() {
			t.Errorf("link(abs-sym) dst = %v, %v, want regular file", info, err)
		}
		if r := p.doLink(GuestHome+"/labs", GuestHome+"/l_nofollow", false); r != 0 {
			t.Errorf("linkat(abs-sym, 0) = %d, want 0", r)
		} else if info, err := os.Lstat(filepath.Join(home, "l_nofollow")); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("linkat(abs-sym, 0) dst = %v, %v, want symlink", info, err)
		}
		if r := p.doLink(GuestHome+"/ldang", GuestHome+"/l_dang", true); r != -eNOENT {
			t.Errorf("link(dang-sym) = %d, want -ENOENT", r)
		}
		if r := p.doLink(GuestHome+"/lloop", GuestHome+"/l_loop", true); r != -eLOOP {
			t.Errorf("link(loop) = %d, want -ELOOP", r)
		}
		p.write(p1, str("ltgt"))
		p.write(p2, str("l_badflag"))
		if r := sysLinkat(p, []uint64{uint64(homeFD), p1, uint64(homeFD), p2, 0x100}); r != -eINVAL {
			t.Errorf("linkat(badflag) = %d, want -EINVAL", r)
		}

		// 4. renameatx_np RENAME_SECLUDE and RENAME_RESOLVE_BENEATH
		_ = os.Mkdir(filepath.Join(home, "rsub"), 0o755)
		_ = os.WriteFile(filepath.Join(home, "rsub", "a"), []byte("sec"), 0o644)
		_ = os.Link(filepath.Join(home, "rsub", "a"), filepath.Join(home, "rsub", "a_hard"))
		_ = os.Symlink("..", filepath.Join(home, "rsub", "up"))
		rsubFD := p.doOpen(GuestHome+"/rsub", 0, 0)
		defer p.closeFD(uint64(rsubFD))

		// RENAME_SECLUDE on nlink=2 gives new secluded inode (nlink=1) and preserves a_hard.
		p.write(p1, str("a"))
		p.write(p2, str("b"))
		if r := sysRenameatx(p, []uint64{uint64(rsubFD), p1, uint64(rsubFD), p2, 1}); r != 0 {
			t.Errorf("renameatx(SECLUDE, nlink=2) = %d, want 0", r)
		} else {
			var stB, stHard syscall.Stat_t
			if err1, err2 := syscall.Lstat(filepath.Join(home, "rsub", "b"), &stB), syscall.Lstat(filepath.Join(home, "rsub", "a_hard"), &stHard); err1 != nil || err2 != nil || stB.Ino == stHard.Ino || stB.Nlink != 1 {
				t.Errorf("SECLUDE result: err=(%v,%v) ino=(%d,%d) nlink=%d", err1, err2, stB.Ino, stHard.Ino, stB.Nlink)
			}
		}
		// RENAME_SECLUDE | RENAME_SWAP -> ENOTSUP; RENAME_SECLUDE on dir -> EISDIR.
		if r := sysRenameatx(p, []uint64{uint64(rsubFD), p2, uint64(rsubFD), p2, 1 | 2}); r != -eNOTSUP {
			t.Errorf("renameatx(SECLUDE|SWAP) = %d, want -ENOTSUP", r)
		}
		p.write(p1, str("rsub"))
		p.write(p2, str("rsub2"))
		if r := sysRenameatx(p, []uint64{uint64(homeFD), p1, uint64(homeFD), p2, 1}); r != -eISDIR {
			t.Errorf("renameatx(dir, SECLUDE) = %d, want -EISDIR", r)
		}
		// RENAME_RESOLVE_BENEATH blocks .., abs path, and intermediate escaping symlink, allows final symlink.
		p.write(p1, str("../ltgt"))
		p.write(p2, str("out"))
		if r := sysRenameatx(p, []uint64{uint64(rsubFD), p1, uint64(rsubFD), p2, 0x20}); r != -eNOTCAPABLE {
			t.Errorf("renameatx(RB ..) = %d, want -ENOTCAPABLE", r)
		}
		p.write(p1, str("up/ltgt"))
		if r := sysRenameatx(p, []uint64{uint64(rsubFD), p1, uint64(rsubFD), p2, 0x20}); r != -eNOTCAPABLE {
			t.Errorf("renameatx(RB intermediate esc sym) = %d, want -ENOTCAPABLE", r)
		}
		p.write(p1, str("up"))
		p.write(p2, str("up2"))
		if r := sysRenameatx(p, []uint64{uint64(rsubFD), p1, uint64(rsubFD), p2, 0x20}); r != 0 {
			t.Errorf("renameatx(RB final esc sym) = %d, want 0", r)
		}
		// RENAME_SECLUDE where from and to alias the same entry via a symlink must not delete the destination.
		_ = os.Symlink("rsub", filepath.Join(home, "rsub_link"))
		_ = os.WriteFile(filepath.Join(home, "rsub", "alias"), []byte("keepme"), 0o644)
		_ = os.Link(filepath.Join(home, "rsub", "alias"), filepath.Join(home, "rsub", "alias_hard"))
		p.write(p1, str("rsub_link/alias"))
		p.write(p2, str("rsub/alias"))
		if r := sysRenameatx(p, []uint64{uint64(homeFD), p1, uint64(homeFD), p2, 1}); r != 0 {
			t.Errorf("renameatx(SECLUDE symlink-aliased self) = %d, want 0", r)
		} else if got, err := os.ReadFile(filepath.Join(home, "rsub", "alias")); err != nil || string(got) != "keepme" {
			t.Errorf("SECLUDE symlink-aliased dest after rename = %q, %v; want keepme", got, err)
		}
	})
}

func TestKqueuePollProcPipeAndNestedKQ(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. EVFILT_PROC: NOTE_FORK alone, standalone NOTE_EXEC (exec & exit-without-exec), and combo.
		kqFD := sysKqueue(p, nil)
		defer p.closeFD(uint64(kqFD))
		kq := p.fds[uint64(kqFD)].(*userKqueue)

		child := &Process{m: p.m, pid: 5001, parent: p}
		p.m.procs = append(p.m.procs, child)

		// Standalone NOTE_EXEC
		if err := p.changeNote(kq, kevent{ident: 5001, filter: filterProc, flags: evAdd, fflags: noteExec}); err != 0 {
			t.Errorf("add standalone NOTE_EXEC = %d, want 0", err)
		}
		if evs := p.pollNotes(kq, 4); len(evs) != 0 {
			t.Errorf("standalone NOTE_EXEC before exec = %+v, want empty", evs)
		}
		p.m.execWatched(5001)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].fflags != noteExec {
			t.Errorf("standalone NOTE_EXEC after exec = %+v, want NOTE_EXEC", evs)
		}
		// Child exits: standalone NOTE_EXEC does NOT fire and stays registered on user kqueue (EV_DELETE returns 0),
		// while workqueue q.procs removes dead PID entries so they do not leak.
		wq := &kqueue{procs: map[watchKey]kevent{
			{ident: 5001, udata: 1}: {ident: 5001, filter: filterProc, fflags: noteExec},
		}}
		p.kqueues = map[uint64]*kqueue{99: wq}
		child.exited = true
		p.m.exitWatched(child)
		if len(wq.procs) != 0 || len(wq.ready) != 0 {
			t.Errorf("workqueue standalone NOTE_EXEC after exit: procs=%d ready=%d, want 0, 0", len(wq.procs), len(wq.ready))
		}
		delete(p.kqueues, 99)
		if evs := p.pollNotes(kq, 4); len(evs) != 0 {
			t.Errorf("standalone NOTE_EXEC after exit = %+v, want empty", evs)
		}
		if err := p.changeNote(kq, kevent{ident: 5001, filter: filterProc, flags: evDelete}); err != 0 {
			t.Errorf("standalone NOTE_EXEC EV_DELETE after exit = %d, want 0", err)
		}

		// NOTE_FORK + NOTE_EXEC + NOTE_EXIT + NOTE_EXITSTATUS
		child2 := &Process{m: p.m, pid: 5002, parent: p, exitCode: 7}
		p.m.procs = append(p.m.procs, child2)
		if err := p.changeNote(kq, kevent{ident: 5002, filter: filterProc, flags: evAdd, fflags: noteFork | noteExec | noteExit | noteExitStatus}); err != 0 {
			t.Errorf("add combo EVFILT_PROC = %d, want 0", err)
		}
		p.m.forkWatched(5002)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].fflags != noteFork {
			t.Errorf("combo after fork = %+v, want NOTE_FORK", evs)
		}
		p.m.execWatched(5002)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].fflags != noteExec {
			t.Errorf("combo after exec = %+v, want NOTE_EXEC", evs)
		}
		child2.exited = true
		p.m.exitWatched(child2)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].fflags != noteExit|noteExitStatus || evs[0].flags&evEOF == 0 || evs[0].data != int64(7<<8) {
			t.Errorf("combo after exit = %+v, want NOTE_EXIT|NOTE_EXITSTATUS with status 7<<8", evs)
		}

		// 2. EVFILT_READ / EVFILT_WRITE on opposite ends of a pipe.
		pr := sysPipe(p, nil)
		if pr < 0 {
			t.Errorf("pipe = %d", pr)
			return
		}
		pRead, pWrite := uint64(pr), p.x(1)
		if err := p.changeNote(kq, kevent{ident: pRead, filter: filterWrite, flags: evAdd}); err != 0 {
			t.Errorf("EVFILT_WRITE on pipe read end = %d, want 0", err)
		}
		if err := p.changeNote(kq, kevent{ident: pWrite, filter: filterRead, flags: evAdd}); err != 0 {
			t.Errorf("EVFILT_READ on pipe write end = %d, want 0", err)
		}
		// While both ends are open (even with buffered data), neither wrong-end watch fires.
		p.fds[pWrite].(*pipeFD).pipe.data = append(p.fds[pWrite].(*pipeFD).pipe.data, "abc"...)
		if evs := p.pollNotes(kq, 4); len(evs) != 0 {
			t.Errorf("wrong-end pipe watches while open = %+v, want empty", evs)
		}
		// Closing write end fires EV_EOF data=0 on EVFILT_WRITE of read end.
		p.closeFD(pWrite)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].ident != pRead || evs[0].filter != filterWrite || evs[0].flags&evEOF == 0 || evs[0].data != 0 {
			t.Errorf("EVFILT_WRITE on read end after write close = %+v, want EV_EOF data=0", evs)
		}
		p.closeFD(pRead)

		// Reverse: closing read end fires EV_EOF data=0 on EVFILT_READ of write end.
		pr2 := sysPipe(p, nil)
		pRead2, pWrite2 := uint64(pr2), p.x(1)
		if err := p.changeNote(kq, kevent{ident: pWrite2, filter: filterRead, flags: evAdd}); err != 0 {
			t.Errorf("EVFILT_READ on pipe write end = %d, want 0", err)
		}
		p.closeFD(pRead2)
		if evs := p.pollNotes(kq, 4); len(evs) != 1 || evs[0].ident != pWrite2 || evs[0].filter != filterRead || evs[0].flags&evEOF == 0 || evs[0].data != 0 {
			t.Errorf("EVFILT_READ on write end after read close = %+v, want EV_EOF data=0", evs)
		}
		p.closeFD(pWrite2)

		// 3. Nested kqueue (EVFILT_READ / EVFILT_WRITE on a kqueue fd) & cycle safety.
		innerFD := sysKqueue(p, nil)
		outerFD := sysKqueue(p, nil)
		defer p.closeFD(uint64(innerFD))
		defer p.closeFD(uint64(outerFD))
		innerKQ := p.fds[uint64(innerFD)].(*userKqueue)
		outerKQ := p.fds[uint64(outerFD)].(*userKqueue)

		if err := p.changeNote(outerKQ, kevent{ident: uint64(innerFD), filter: filterWrite, flags: evAdd}); err != -eINVAL {
			t.Errorf("EVFILT_WRITE on kqueue fd = %d, want -EINVAL", err)
		}
		if err := p.changeNote(outerKQ, kevent{ident: uint64(innerFD), filter: filterRead, flags: evAdd}); err != 0 {
			t.Errorf("EVFILT_READ on kqueue fd = %d, want 0", err)
		}
		if evs := p.pollNotes(outerKQ, 4); len(evs) != 0 {
			t.Errorf("outer kq while inner empty = %+v, want empty", evs)
		}
		// Trigger 2 events in inner kq -> outer reports data == 2.
		p.changeNote(innerKQ, kevent{ident: 1, filter: filterUser, flags: evAdd | evClear, fflags: noteTrigger})
		p.changeNote(innerKQ, kevent{ident: 2, filter: filterUser, flags: evAdd | evClear, fflags: noteTrigger})
		if evs := p.pollNotes(outerKQ, 4); len(evs) != 1 || evs[0].ident != uint64(innerFD) || evs[0].data != 2 {
			t.Errorf("outer kq with 2 pending in inner = %+v, want data=2", evs)
		}
		// Drain inner kq -> outer is empty again.
		p.pollNotes(innerKQ, 4)
		if evs := p.pollNotes(outerKQ, 4); len(evs) != 0 {
			t.Errorf("outer kq after inner drained = %+v, want empty", evs)
		}
		// Self-watch returns EINVAL as measured on macOS 27.2.1; a 2-kqueue cycle must not recurse infinitely.
		if err := p.changeNote(innerKQ, kevent{ident: uint64(innerFD), filter: filterRead, flags: evAdd}); err != -eINVAL {
			t.Errorf("self-watch EVFILT_READ on kqueue fd = %d, want -EINVAL", err)
		}
		if err := p.changeNote(innerKQ, kevent{ident: uint64(outerFD), filter: filterRead, flags: evAdd}); err != 0 {
			t.Errorf("2-kqueue cycle add = %d, want 0", err)
		}
		if count, _ := p.userKqueueReadyCount(innerKQ, p.m.clock.now()); count != 0 {
			t.Errorf("2-kqueue empty cycle ready count = %d, want 0", count)
		}
		p.changeNote(innerKQ, kevent{ident: uint64(outerFD), filter: filterRead, flags: evDelete})

		// 4. poll() on a kqueue fd (empty wait, POLLOUT -> POLLNVAL, woken by event trigger).
		const pfdAddr uint64 = dataAddr + 0x200
		// POLLOUT on kq -> POLLNVAL immediately.
		p.write(pfdAddr, append(le32(uint32(innerFD)), byte(pollOut), 0, 0, 0))
		if r := sysPoll(p, []uint64{pfdAddr, 1, 100}); r != 1 || le.Uint16(p.read(pfdAddr+6, 2)) != pollInvalid {
			t.Errorf("poll(kq, POLLOUT) = r:%d revents:%#x, want 1 POLLNVAL", r, le.Uint16(p.read(pfdAddr+6, 2)))
		}
		// POLLIN | POLLRDNORM on empty kq with timeout 100ms -> blocks cleanly (no unimplemented stop).
		p.write(pfdAddr, append(le32(uint32(innerFD)), byte(pollIn|pollRdNorm), 0, 0, 0))
		if r := sysPoll(p, []uint64{pfdAddr, 1, 100}); r != 0 || p.current.state != waiting || p.current.polling == nil || !p.current.polling.hasKQ {
			t.Errorf("poll(empty kq, 100ms) = r:%d state:%v polling:%+v", r, p.current.state, p.current.polling)
			return
		}
		// Trigger user event in innerKQ + serveKevents -> wakes polling thread with POLLIN|POLLRDNORM!
		p.changeNote(innerKQ, kevent{ident: 1, filter: filterUser, flags: 0, fflags: noteTrigger})
		p.serveKevents()
		if p.current.state != runnable || p.current.answer == nil || p.current.answer.x0 != 1 || le.Uint16(p.read(pfdAddr+6, 2)) != pollIn|pollRdNorm {
			t.Errorf("poll(kq) after trigger: state=%v answer=%+v revents=%#x", p.current.state, p.current.answer, le.Uint16(p.read(pfdAddr+6, 2)))
		}
	})
}
