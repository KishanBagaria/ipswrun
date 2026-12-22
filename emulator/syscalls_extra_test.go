package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		if x0, carry, stopped := p.trap(number(t, "fpathconf"), uint64(fd)|garbage, 9|garbage); stopped != "" || carry || x0 != 255 {
			t.Errorf("fpathconf(_PC_VDISABLE) with garbage = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(number(t, "fpathconf"), uint64(fd)|garbage, 4|garbage); stopped != "" || !carry || x0 != eINVAL {
			t.Errorf("fpathconf(_PC_NAME_MAX) of /dev/null = x0:%#x carry:%v stopped:%q, want EINVAL", x0, carry, stopped)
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
		mine := [2]uint64{p.m.newCoalition(), p.m.newCoalition()}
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
		// Child exits: standalone NOTE_EXEC does NOT fire and stays registered, on a user kqueue
		// and on the work queue's (EV_DELETE returns 0), as xnu keeps the knote until it is deleted.
		wq := &kqueue{id: 99, procs: map[watchKey]kevent{
			{ident: 5001, udata: 1}: {ident: 5001, filter: filterProc, fflags: noteExec},
		}}
		p.kqueues = map[uint64]*kqueue{99: wq}
		child.exited = true
		p.m.exitWatched(child)
		if len(wq.procs) != 1 || len(wq.ready) != 0 {
			t.Errorf("workqueue standalone NOTE_EXEC after exit: procs=%d ready=%d, want 1, 0", len(wq.procs), len(wq.ready))
		}
		p.change(wq, []kevent{{ident: 5001, filter: filterProc, flags: evDelete, udata: 1}})
		if len(wq.procs) != 0 || len(wq.errors) != 0 {
			t.Errorf("workqueue standalone NOTE_EXEC EV_DELETE after exit: procs=%d errors=%+v, want 0, none", len(wq.procs), wq.errors)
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

func TestPipe2Dup3AndVectorIO(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			oNonblock, oCloexec, oClofork = 0x4, 0x01000000, 0x08000000
			iovAddr, bufA, bufB           = dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x300
			pathAddr, rbuf1, rbuf2, riov  = dataAddr + 0x400, dataAddr + 0x500, dataAddr + 0x600, dataAddr + 0x700
			guardAddr                     = dataAddr + 0x800
		)
		// pipe2 and dup3
		r0 := uint64(p.result(t, "pipe2", 0, oCloexec|oNonblock|oClofork))
		r1 := p.x(1)
		if !p.cloexec[r0] || !p.cloexec[r1] || !p.clofork[r0] || !p.clofork[r1] {
			t.Errorf("pipe2 did not set cloexec/clofork on both ends")
		}
		if p.fds[r0].base().flags&flagNonblock == 0 || p.fds[r1].base().flags&flagNonblock == 0 {
			t.Errorf("pipe2 did not set O_NONBLOCK on both ends")
		}
		if got := p.result(t, "pipe2", 0, 0x100); got != -eINVAL {
			t.Errorf("pipe2 invalid flag = %d, want -EINVAL", got)
		}
		if got := p.result(t, "dup3", r0, r0, 0); got != -eINVAL {
			t.Errorf("dup3(same) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "dup3", r0, 50, oNonblock); got != -eINVAL {
			t.Errorf("dup3(O_NONBLOCK) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "dup3", r0, 50, oCloexec|oClofork); got != 50 || !p.cloexec[50] || !p.clofork[50] {
			t.Errorf("dup3(r0, 50, CLOEXEC|CLOFORK) = %d cloexec=%v clofork=%v", got, p.cloexec[50], p.clofork[50])
		}
		p.write(bufA, []byte("hello "))
		p.write(bufB, []byte("world"))
		p.write(iovAddr, slices.Concat(le64(bufA, 6), le64(bufB, 5)))
		if got := p.result(t, "preadv", r0, iovAddr, 1, 0); got != -eSPIPE {
			t.Errorf("preadv(pipe) = %d, want -ESPIPE", got)
		}
		if got := p.result(t, "pwritev", r1, iovAddr, 1, 0); got != -eSPIPE {
			t.Errorf("pwritev(pipe) = %d, want -ESPIPE", got)
		}
		p.result(t, "close", 50)
		p.result(t, "close", r0)
		p.result(t, "close", r1)

		// Regular file: pwritev, preadv, guarded_writev_np, guarded_ftruncate_np, and MAP_SHARED coherence.
		p.write(pathAddr, str(GuestHome+"/pv.bin"))
		fd := uint64(p.result(t, "open", pathAddr, 0x202, 0o644))
		if got := p.result(t, "pwritev", fd, iovAddr, 2, 4); got != 11 {
			t.Fatalf("pwritev = %d, want 11", got)
		}
		if got := p.result(t, "lseek", fd, 0, 1); got != 0 {
			t.Errorf("offset after pwritev = %d, want 0", got)
		}
		p.write(riov, slices.Concat(le64(rbuf1, 5), le64(rbuf2, 6)))
		if got := p.result(t, "preadv", fd, riov, 2, 4); got != 11 {
			t.Fatalf("preadv = %d, want 11", got)
		}
		if got := string(p.read(rbuf1, 5)) + string(p.read(rbuf2, 6)); got != "hello world" {
			t.Errorf("preadv data = %q, want %q", got, "hello world")
		}
		if got := p.result(t, "preadv", fd, riov, 2, ^uint64(0)); got != -eINVAL {
			t.Errorf("preadv(-1 off) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "preadv", fd, riov, 0, 0); got != -eINVAL {
			t.Errorf("preadv(iovcnt=0) = %d, want -EINVAL", got)
		}
		p.write(guardAddr, le64(0x1234))
		// Unguarded fd is refused with EINVAL by guarded_writev_np / guarded_ftruncate_np.
		if got := p.result(t, "guarded_writev_np", fd, guardAddr, iovAddr, 2); got != -eINVAL {
			t.Errorf("guarded_writev_np(unguarded) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "guarded_ftruncate_np", fd, guardAddr, 4); got != -eINVAL {
			t.Errorf("guarded_ftruncate_np(unguarded) = %d, want -EINVAL", got)
		}
		// Open with guarded_open_np and test right guard, wrong guard (EPERM), and NULL guard (EFAULT).
		gfd := uint64(p.result(t, "guarded_open_np", pathAddr, guardAddr, 3, 0x202|oCloexec, 0o644))
		p.write(guardAddr+8, le64(0x9999))
		if got := p.result(t, "guarded_writev_np", gfd, 0, iovAddr, 2); got != -eFAULT {
			t.Errorf("guarded_writev_np(NULL) = %d, want -EFAULT", got)
		}
		if got := p.result(t, "guarded_writev_np", gfd, guardAddr+8, iovAddr, 2); got != -ePERM {
			t.Errorf("guarded_writev_np(wrong guard) = %d, want -EPERM", got)
		}
		if got := p.result(t, "guarded_ftruncate_np", gfd, guardAddr+8, 4); got != -ePERM {
			t.Errorf("guarded_ftruncate_np(wrong guard) = %d, want -EPERM", got)
		}
		if got := p.result(t, "guarded_writev_np", gfd, guardAddr, iovAddr, 2); got != 11 {
			t.Errorf("guarded_writev_np = %d, want 11", got)
		}
		if got := p.result(t, "guarded_ftruncate_np", gfd, guardAddr, 4); got != 0 {
			t.Errorf("guarded_ftruncate_np = %d, want 0", got)
		}
		if info, errno := p.describeFD(p.fds[gfd]); errno != 0 || info.size != 4 {
			t.Errorf("size after guarded_ftruncate_np = (%d, errno=%d), want 4", info.size, errno)
		}
		p.result(t, "guarded_close_np", gfd, guardAddr)
		mapped := uint64(p.result(t, "mmap", 0, pageSize, 3, 1, fd, 0)) // PROT_READ|PROT_WRITE, MAP_SHARED
		p.write(bufA, []byte("XY"))
		p.write(bufB, []byte("ZW"))
		p.write(iovAddr, slices.Concat(le64(bufA, 2), le64(bufB, 2)))
		if got := p.result(t, "pwritev", fd, iovAddr, 2, 0); got != 4 {
			t.Fatalf("pwritev on MAP_SHARED = %d, want 4", got)
		}
		if got := string(p.read(mapped, 4)); got != "XYZW" {
			t.Errorf("MAP_SHARED after pwritev = %q, want XYZW", got)
		}
		p.write(mapped, []byte("1234"))
		p.write(riov, slices.Concat(le64(rbuf1, 2), le64(rbuf2, 2)))
		if got := p.result(t, "preadv", fd, riov, 2, 0); got != 4 {
			t.Fatalf("preadv on MAP_SHARED = %d, want 4", got)
		}
		if got := string(p.read(rbuf1, 2)) + string(p.read(rbuf2, 2)); got != "1234" {
			t.Errorf("preadv after MAP_SHARED write = %q, want 1234", got)
		}
		p.result(t, "munmap", mapped, pageSize)
		p.result(t, "close", fd)
	})
}

func TestMlockAndMemorystatus(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		if got := p.result(t, "mlock", dataAddr, pageSize); got != 0 {
			t.Errorf("mlock(valid) = %d, want 0", got)
		}
		if got := p.result(t, "munlock", dataAddr, pageSize); got != 0 {
			t.Errorf("munlock(valid) = %d, want 0", got)
		}
		if got := p.result(t, "mlock", ^uint64(0xfff), 0x20000); got != -eINVAL {
			t.Errorf("mlock(overflow) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "mlock", vaLimit, pageSize); got != -eNOMEM {
			t.Errorf("mlock(>vaLimit) = %d, want -ENOMEM", got)
		}
		if got := p.result(t, "mlock", dataAddr, guestMemory+pageSize); got != -ePERM {
			t.Errorf("mlock(>guestMemory, user) = %d, want -EPERM", got)
		}
		if got := p.result(t, "munlock", dataAddr, guestMemory+pageSize); got != -eNOMEM {
			t.Errorf("munlock(>guestMemory) = %d, want -ENOMEM", got)
		}
		if got := p.result(t, "mlockall", 1); got != -eNOSYS {
			t.Errorf("mlockall = %d, want -ENOSYS", got)
		}
		if got := p.result(t, "munlockall"); got != -eNOSYS {
			t.Errorf("munlockall = %d, want -ENOSYS", got)
		}
		if got := p.result(t, "memorystatus_available_memory"); got != 0 {
			t.Errorf("memorystatus_available_memory(macOS) = %d, want 0", got)
		}
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		for _, tc := range []struct {
			tracked, managed bool
			used, want       uint64
		}{
			{false, false, 0, 2047 << 20},
			{false, false, pageSize, 2047<<20 - pageSize},
			{false, false, 2048 << 20, 0},
			{true, false, 0, 0},
			{true, true, pageSize, 2047<<20 - pageSize},
		} {
			p.dirtying = 0
			if tc.tracked {
				p.dirtying = dirtyTracked
			}
			p.managed = tc.managed
			p.footprint.Total = pageLedger{Credit: tc.used}
			if got := sysMemorystatusAvailableMemory(p, nil); got != int64(tc.want) {
				t.Errorf("available memory %+v: got %d", tc, got)
			}
		}
		p.cache = nil
	})
}

func TestSymlinkFreadlinkLoopAndUnlinkat(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			pathAddr, symTarget, symPath, linkBuf = dataAddr, dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x300
			subDir, dotDot, loopPath, stBuf       = dataAddr + 0x400, dataAddr + 0x500, dataAddr + 0x600, dataAddr + 0x700
			longAddr, argAddr, outAddr            = dataAddr + 0x1000, dataAddr + 0x1800, dataAddr + 0x1820
		)
		atCwd := ^uint64(1)
		p.write(pathAddr, str(GuestHome+"/reg.txt"))
		rfd := uint64(p.result(t, "open", pathAddr, 0x202, 0o644))
		p.write(symTarget, str("abcdefghij"))
		p.write(symPath, str(GuestHome+"/sym"))
		p.result(t, "symlink", symTarget, symPath)

		// open(O_SYMLINK) + freadlink
		lfd := uint64(p.result(t, "open", symPath, 0x200000, 0))
		if info, errno := p.describeFD(p.fds[lfd]); errno != 0 || info.mode&syscall.S_IFMT != syscall.S_IFLNK {
			t.Errorf("fstat(O_SYMLINK) mode=%#o errno=%d, want S_IFLNK", info.mode, errno)
		}
		if got := p.result(t, "freadlink", lfd, linkBuf, 4); got != 4 || string(p.read(linkBuf, 4)) != "abcd" {
			t.Errorf("freadlink trunc 4 = %d %q", got, string(p.read(linkBuf, 4)))
		}
		if got := p.result(t, "freadlink", lfd, linkBuf, 64); got != 10 || string(p.read(linkBuf, 10)) != "abcdefghij" {
			t.Errorf("freadlink full = %d", got)
		}
		if got := p.result(t, "freadlink", lfd, 0, 0); got != 0 {
			t.Errorf("freadlink(NULL, 0) = %d, want 0", got)
		}
		if got := p.result(t, "freadlink", lfd, 0, 10); got != -eFAULT {
			t.Errorf("freadlink(NULL, 10) = %d, want -EFAULT", got)
		}
		if got := p.result(t, "freadlink", rfd, linkBuf, 16); got != -eINVAL {
			t.Errorf("freadlink(reg) = %d, want -EINVAL", got)
		}
		p.result(t, "close", lfd)
		p.result(t, "close", rfd)

		// unlinkat(..., AT_REMOVEDIR) on trailing "." / ".." returns EINVAL.
		p.write(subDir, str(GuestHome+"/sub"))
		p.result(t, "mkdir", subDir, 0o755)
		for _, suffix := range []string{"/sub/..", "/sub/."} {
			p.write(dotDot, str(GuestHome+suffix))
			if got := p.result(t, "unlinkat", atCwd, dotDot, 0x80); got != -eINVAL {
				t.Errorf("unlinkat(%s, AT_REMOVEDIR) = %d, want -EINVAL", suffix, got)
			}
		}

		// Self-referential full-path symlink returns ELOOP, and Darwin MAXSYMLINKS=32 allows 20-link chains while rejecting 33.
		p.write(loopPath, str(GuestHome+"/selfloop"))
		p.result(t, "symlink", loopPath, loopPath)
		if got := p.result(t, "stat64", loopPath, stBuf); got != -eLOOP {
			t.Errorf("stat64(selfloop) = %d, want -ELOOP", got)
		}
		if got := p.result(t, "open", loopPath, 0, 0); got != -eLOOP {
			t.Errorf("open(selfloop) = %d, want -ELOOP", got)
		}
		if got := p.result(t, "access", loopPath, 0); got != -eLOOP {
			t.Errorf("access(selfloop) = %d, want -ELOOP", got)
		}
		chainBase := GuestHome + "/chain"
		p.write(pathAddr, str(chainBase+"_0"))
		cfd := uint64(p.result(t, "open", pathAddr, 0x202, 0o644))
		p.result(t, "close", cfd)
		for i := 1; i <= 33; i++ {
			p.write(symTarget, str(chainBase+"_"+string(rune('0'+i/10))+string(rune('0'+i%10))))
			if i-1 < 10 {
				p.write(symTarget, str(chainBase+"_"+string(rune('0'+(i-1)))))
			} else {
				p.write(symTarget, str(chainBase+"_"+string(rune('0'+(i-1)/10))+string(rune('0'+(i-1)%10))))
			}
			if i < 10 {
				p.write(symPath, str(chainBase+"_"+string(rune('0'+i))))
			} else {
				p.write(symPath, str(chainBase+"_"+string(rune('0'+i/10))+string(rune('0'+i%10))))
			}
			p.result(t, "symlink", symTarget, symPath)
		}
		p.write(symPath, str(chainBase+"_20"))
		if got := p.result(t, "stat64", symPath, stBuf); got != 0 {
			t.Errorf("stat64(20-link chain) = %d, want 0", got)
		}
		p.write(symPath, str(chainBase+"_33"))
		if got := p.result(t, "stat64", symPath, stBuf); got != -eLOOP {
			t.Errorf("stat64(33-link chain) = %d, want -ELOOP", got)
		}

		// rootless_protected_volume overlong path/component returns ENAMETOOLONG.
		p.write(longAddr, str("/"+strings.Repeat("a", 1050)))
		p.write(argAddr, append(le64(longAddr), le64(outAddr)...))
		if r := p.protectedVolume([]uint64{0, 0, argAddr}, false); r != -eNAMETOOLONG {
			t.Errorf("protectedVolume(>1024) = %d, want -ENAMETOOLONG", r)
		}
		p.write(longAddr, str("/"+strings.Repeat("b", 260)))
		if r := p.protectedVolume([]uint64{0, 0, argAddr}, false); r != -eNAMETOOLONG {
			t.Errorf("protectedVolume(comp>255) = %d, want -ENAMETOOLONG", r)
		}
	})
}

func TestSysVMultiplexers(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const ipcPrivate, ipcCreat, ipcRmid = 0, 0o1000, 0
		shmid := uint64(p.result(t, "shmsys", 3, ipcPrivate, 4096, ipcCreat|0o600))
		addr := uint64(p.result(t, "shmsys", 0, shmid, 0, 0))
		if addr == 0 {
			t.Fatalf("shmsys(shmat) returned 0")
		}
		if got := p.result(t, "shmsys", 2, addr); got != 0 {
			t.Errorf("shmsys(shmdt) = %d, want 0", got)
		}
		// XNU shmsys: 1 is legacy oshmctl (always EINVAL), 4 is shmctl.
		if got := p.result(t, "shmsys", 1, shmid, ipcRmid, 0); got != -eINVAL {
			t.Errorf("shmsys(1=oshmctl) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "shmsys", 4, shmid, ipcRmid, 0); got != 0 {
			t.Errorf("shmsys(4=shmctl RMID) = %d, want 0", got)
		}
		if got := p.result(t, "shmsys", 99, 0, 0, 0); got != -eINVAL {
			t.Errorf("shmsys(99) = %d, want -EINVAL", got)
		}

		semid := uint64(p.result(t, "semsys", 1, ipcPrivate, 1, ipcCreat|0o600))
		if got := p.result(t, "semsys", 0, semid, 0, ipcRmid, 0); got != 0 {
			t.Errorf("semsys(semctl RMID) = %d, want 0", got)
		}
		if got := p.result(t, "semsys", 99, 0, 0, 0, 0); got != -eINVAL {
			t.Errorf("semsys(99) = %d, want -EINVAL", got)
		}

		msgid := uint64(p.result(t, "msgsys", 1, ipcPrivate, ipcCreat|0o600))
		if got := p.result(t, "msgsys", 0, msgid, ipcRmid, 0); got != 0 {
			t.Errorf("msgsys(msgctl RMID) = %d, want 0", got)
		}
		if got := p.result(t, "msgsys", 99, 0, 0, 0, 0, 0); got != -eINVAL {
			t.Errorf("msgsys(99) = %d, want -EINVAL", got)
		}
	})
}

func TestMknodFsgetpathExtAndFsctlat(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			p1, p2, fPath, relName = dataAddr, dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x280
			stBuf, outPath, sfsBuf = dataAddr + 0x300, dataAddr + 0x400, dataAddr + 0x600
			uuidBuf                = dataAddr + 0x1400
		)
		atCwd := ^uint64(1)
		p.write(p1, str(GuestHome+"/mk_f1"))
		p.write(p2, str(GuestHome+"/mk_f2"))
		if got := p.result(t, "mknod", p1, syscall.S_IFIFO|0o600, 0); got != 0 {
			t.Errorf("mknod(S_IFIFO) = %d, want 0", got)
		}
		if got := p.result(t, "mknod", p1, syscall.S_IFIFO|0o600, 0); got != -eEXIST {
			t.Errorf("mknod(existing) = %d, want -EEXIST", got)
		}
		if got := p.result(t, "mknod", p2, syscall.S_IFCHR|0o600, 0); got != -ePERM {
			t.Errorf("mknod(S_IFCHR non-root) = %d, want -EPERM", got)
		}
		if got := p.result(t, "mknodat", atCwd, p2, syscall.S_IFIFO|0o600, 0); got != 0 {
			t.Errorf("mknodat(S_IFIFO) = %d, want 0", got)
		}

		p.write(fPath, str(GuestHome+"/fsx.txt"))
		p.write(relName, str("fsx.txt"))
		fd := uint64(p.result(t, "open", fPath, 0x202, 0o644))
		p.result(t, "close", fd)
		p.result(t, "stat64", fPath, stBuf)
		p.result(t, "statfs64", fPath, sfsBuf)
		ino := p.u64(stBuf + 8)
		if n := p.result(t, "fsgetpath_ext", outPath, 256, sfsBuf+48, ino, 0); n <= 1 {
			t.Errorf("fsgetpath_ext(0) = %d", n)
		} else if got := p.cstr(outPath); got != GuestHome+"/fsx.txt" {
			t.Errorf("fsgetpath_ext(0) = %q, want %q", got, GuestHome+"/fsx.txt")
		}
		if got := p.result(t, "fsgetpath_ext", outPath, 256, sfsBuf+48, ino, 1); got != -eINVAL {
			t.Errorf("fsgetpath_ext(1) = %d, want -EINVAL", got)
		}
		for _, fl := range []uint64{0x80, 0x200, 0x280} {
			want := GuestHome + "/fsx.txt"
			if fl&0x80 != 0 {
				want = dataMount + want
			}
			n := p.result(t, "fsgetpath_ext", outPath, 256, sfsBuf+48, ino, fl)
			if got := p.cstr(outPath); got != want || n != int64(len(want)+1) {
				t.Errorf("fsgetpath_ext(%#x) = %d, %q, want %q including NUL", fl, n, got, want)
			}
		}
		if got := p.result(t, "fsctlat", atCwd, fPath, fsctlVolumeUUID, uuidBuf, 0); got != 0 {
			t.Errorf("fsctlat(voluuid) = %d, want 0", got)
		}
		if got := p.result(t, "fsctlat", 9999, relName, fsctlVolumeUUID, uuidBuf, 0); got != -eBADF {
			t.Errorf("fsctlat(badfd, rel) = %d, want -EBADF", got)
		}
	})
}

func TestExtendedCreateDeleteAndExchangedata(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			p1, p2, pMiss, pDir  = dataAddr, dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x300
			fsecAddr, badSec     = dataAddr + 0x400, dataAddr + 0x500
			extFile, extDir      = dataAddr + 0x600, dataAddr + 0x700
			extFifo              = dataAddr + 0x800
			stBuf, secOut, secSz = dataAddr + 0x900, dataAddr + 0xa00, dataAddr + 0xb00
			kNone                = uint64(kauthUIDNone)
		)
		p.write(p1, str(GuestHome+"/del_f1"))
		p.write(p2, str(GuestHome+"/del_f2"))
		p.write(pMiss, str(GuestHome+"/del_missing"))
		p.write(pDir, str(GuestHome+"/del_dir"))
		fd1 := uint64(p.result(t, "open", p1, 0x202, 0o644))
		fd2 := uint64(p.result(t, "open", p2, 0x202, 0o644))
		p.result(t, "mkdir", pDir, 0o755)

		if got := p.result(t, "delete", p1); got != -eBUSY {
			t.Errorf("delete(open) = %d, want -EBUSY", got)
		}
		if got := p.result(t, "delete", pDir); got != -ePERM {
			t.Errorf("delete(dir) = %d, want -EPERM", got)
		}
		if got := p.result(t, "exchangedata", 0, 0, 0); got != -eFAULT {
			t.Errorf("exchangedata(NULL) = %d, want -EFAULT", got)
		}
		if got := p.result(t, "exchangedata", p1, pMiss, 0); got != -eNOENT {
			t.Errorf("exchangedata(missing) = %d, want -ENOENT", got)
		}
		if got := p.result(t, "exchangedata", p1, p1, 0); got != -eINVAL {
			t.Errorf("exchangedata(same) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "exchangedata", pDir, p1, 0); got != -eINVAL {
			t.Errorf("exchangedata(dir) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "exchangedata", p1, p2, 0); got != -eNOTSUP {
			t.Errorf("exchangedata(f1,f2) = %d, want -ENOTSUP", got)
		}
		p.result(t, "close", fd1)
		p.result(t, "close", fd2)
		if got := p.result(t, "delete", p1); got != 0 {
			t.Errorf("delete(closed) = %d, want 0", got)
		}
		if got := p.result(t, "delete", p1); got != -eNOENT {
			t.Errorf("delete(missing) = %d, want -ENOENT", got)
		}

		// open_extended, mkfifo_extended, mkdir_extended
		fsec := make([]byte, filesecHeader+aceSize)
		le.PutUint32(fsec[0:], filesecMagic)
		le.PutUint32(fsec[36:], 1)
		copy(fsec[44:], groupPrefix)
		fsec[44+15] = 0x0c // everybody
		le.PutUint32(fsec[44+16:], acePermit)
		le.PutUint32(fsec[44+20:], rightReadData)
		p.write(fsecAddr, fsec)
		p.write(badSec, make([]byte, filesecHeader))
		p.write(extFile, str(GuestHome+"/ext_f"))
		p.write(extDir, str(GuestHome+"/ext_d"))
		p.write(extFifo, str(GuestHome+"/ext_p"))

		if got := p.result(t, "open_extended", extFile, 0x202, kNone, kNone, 0o640, badSec); got != -eINVAL {
			t.Errorf("open_extended(badmagic) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "open_extended", extFile, 0x202, kNone, kNone, 0o640, 1); got != -eFAULT {
			t.Errorf("open_extended(xsec=1) = %d, want -EFAULT", got)
		}
		if got := p.result(t, "open_extended", extFile, 0x202, 0, kNone, 0o640, 0); got != -ePERM {
			t.Errorf("open_extended(uid=0 nonroot) = %d, want -EPERM", got)
		}
		const noParent = dataAddr + 0xc00
		p.write(noParent, str(GuestHome+"/missing_parent/x"))
		if got := p.result(t, "open_extended", noParent, 0x202, 0, kNone, 0o640, 0); got != -eNOENT {
			t.Errorf("open_extended(missing parent, uid=0) = %d, want -ENOENT", got)
		}
		if got := p.result(t, "mkfifo_extended", noParent, 0, kNone, 0o640, 0); got != -eNOENT {
			t.Errorf("mkfifo_extended(missing parent, uid=0) = %d, want -ENOENT", got)
		}
		if got := p.result(t, "mkfifo_extended", p2, 0, kNone, 0o640, 0); got != -eEXIST {
			t.Errorf("mkfifo_extended(existing, uid=0) = %d, want -EEXIST", got)
		}
		efd := uint64(p.result(t, "open_extended", extFile, 0x202, kNone, kNone, 0o640, fsecAddr))
		p.write(secSz, le64(256))
		if got := p.result(t, "fstat64_extended", efd, stBuf, secOut, secSz); got != 0 || p.u32(secOut+36) != 1 {
			t.Errorf("fstat64_extended = %d count=%d, want 0, 1", got, p.u32(secOut+36))
		}
		p.result(t, "close", efd)
		if got := p.result(t, "mkfifo_extended", extFifo, 0, kNone, 0o640, 0); got != -ePERM {
			t.Errorf("mkfifo_extended(uid=0 nonroot) = %d, want -EPERM", got)
		}
		if got := p.result(t, "mkfifo_extended", extFifo, kNone, kNone, 0o640, fsecAddr); got != 0 {
			t.Errorf("mkfifo_extended(ACL) = %d, want 0", got)
		}
		if got := p.result(t, "mkdir_extended", extDir, 0, kNone, 0o750, fsecAddr); got != 0 {
			t.Errorf("mkdir_extended(ACL) = %d, want 0", got)
		}
	})
}

func TestSendfile(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			sfPath, sfData, spAddr, lenAddr = dataAddr, dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x220
			hdtrAddr, iovAddr, rxBuf        = dataAddr + 0x240, dataAddr + 0x280, dataAddr + 0x300
			hdrData, trlData                = dataAddr + 0x400, dataAddr + 0x420
		)
		p.write(sfPath, str(GuestHome+"/sf.bin"))
		sfd := uint64(p.result(t, "open", sfPath, 0x202, 0o644))
		p.write(sfData, []byte("0123456789abcdefghij"))
		p.result(t, "write", sfd, sfData, 20)
		p.result(t, "lseek", sfd, 0, 0)
		p.result(t, "socketpair", domainLocal, socketStream, 0, spAddr)
		s0, s1 := uint64(p.u32(spAddr)), uint64(p.u32(spAddr+4))

		// Full file (len=0)
		p.write(lenAddr, le64(0))
		if got := p.result(t, "sendfile", sfd, s0, 0, lenAddr, 0, 0); got != 0 || p.u64(lenAddr) != 20 {
			t.Fatalf("sendfile full = %d len=%d, want 0, 20", got, p.u64(lenAddr))
		}
		n := uint64(p.result(t, "read", s1, rxBuf, 64))
		if got := string(p.read(rxBuf, n)); got != "0123456789abcdefghij" {
			t.Errorf("sendfile full data = %q", got)
		}

		// Headers + file + trailers (len=7 -> 4 hdr + 3 file + 4 trl = 11)
		p.write(hdrData, []byte("HDR:"))
		p.write(trlData, []byte(":TRL"))
		p.write(iovAddr, le64(hdrData, 4, trlData, 4))
		p.write(hdtrAddr, le64(iovAddr, 1, iovAddr+16, 1))
		p.write(lenAddr, le64(7))
		if got := p.result(t, "sendfile", sfd, s0, 0, lenAddr, hdtrAddr, 0); got != 0 || p.u64(lenAddr) != 11 {
			t.Fatalf("sendfile hdtr = %d len=%d, want 0, 11", got, p.u64(lenAddr))
		}
		n = uint64(p.result(t, "read", s1, rxBuf, 64))
		if got := string(p.read(rxBuf, n)); got != "HDR:012:TRL" {
			t.Errorf("sendfile hdtr data = %q, want HDR:012:TRL", got)
		}

		// Error cases and XNU validation order (fd -> regular file -> socket -> offset/len/flags).
		if got := p.result(t, "sendfile", 9999, 9999, ^uint64(0), 0, 0, 1); got != -eBADF {
			t.Errorf("sendfile(bad fd, bad s, bad flags) = %d, want -EBADF", got)
		}
		if got := p.result(t, "sendfile", sfd, s0, 0, 0, 0, 0); got != -eINVAL {
			t.Errorf("sendfile(NULL len) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "sendfile", sfd, s0, 0, lenAddr, 0, 1); got != -eINVAL {
			t.Errorf("sendfile(flags=1) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "sendfile", sfd, sfd, ^uint64(0), 0, 0, 1); got != -eNOTSOCK {
			t.Errorf("sendfile(non-sock, bad off/len/flags) = %d, want -ENOTSOCK", got)
		}
		pr := uint64(p.result(t, "pipe"))
		pw := p.x(1)
		if got := p.result(t, "sendfile", pr, sfd, 0, lenAddr, 0, 0); got != -eNOTSUP {
			t.Errorf("sendfile(pipe, non-sock) = %d, want -ENOTSUP", got)
		}
		p.result(t, "close", pr)
		p.result(t, "close", pw)
		p.result(t, "close", s0)
		p.result(t, "close", s1)
		p.result(t, "close", sfd)
	})
}

func TestTimePrivexecAndPidSyscalls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for _, name := range []string{"swapon", "setsgroups", "getsgroups", "setwgroups", "getwgroups"} {
			if got := p.result(t, name, 0, 0); got != -eNOTSUP {
				t.Errorf("%s = %d, want -ENOTSUP", name, got)
			}
		}
		for _, name := range []string{"settimeofday", "adjtime"} {
			if got := p.result(t, name, 0, 0); got != -ePERM {
				t.Errorf("%s(NULL) = %d, want -EPERM", name, got)
			}
		}
		for _, tc := range [][2]int64{{0, 0}, {1, 0}, {0, 1}, {42, 0}, {0, 1}} {
			if got := p.result(t, "setprivexec", uint64(tc[0])); got != tc[1] {
				t.Errorf("setprivexec(%d) = %d, want %d", tc[0], got, tc[1])
			}
		}
		if got := p.result(t, "pid_suspend", 0); got != -ePERM {
			t.Errorf("pid_suspend(0) = %d, want -EPERM", got)
		}
		if got := p.result(t, "pid_suspend", 999999); got != -eSRCH {
			t.Errorf("pid_suspend(999999) = %d, want -ESRCH", got)
		}
		if got := p.result(t, "pid_suspend", uint64(p.pid)); got != -ePERM {
			t.Errorf("pid_suspend(self) = %d, want -EPERM", got)
		}
		if got := p.result(t, "pid_resume", 0); got != -ePERM {
			t.Errorf("pid_resume(0) = %d, want -EPERM", got)
		}
		if got := p.result(t, "pid_resume", uint64(p.pid)); got != -ePERM {
			t.Errorf("pid_resume(self) = %d, want -EPERM", got)
		}
		if got := p.result(t, "pid_shutdown_sockets", 0, 1); got != -ePERM {
			t.Errorf("pid_shutdown_sockets(0, 1) = %d, want -EPERM", got)
		}
		if got := p.result(t, "pid_shutdown_sockets", uint64(p.pid), 0); got != -eINVAL {
			t.Errorf("pid_shutdown_sockets(self, 0) = %d, want -EINVAL", got)
		}
		if got := p.result(t, "pid_shutdown_sockets", 999999, 1); got != -eSRCH {
			t.Errorf("pid_shutdown_sockets(999999, 1) = %d, want -ESRCH", got)
		}
		if got := p.result(t, "pid_shutdown_sockets", uint64(p.pid), 1); got != -ePERM {
			t.Errorf("pid_shutdown_sockets(self, 1) = %d, want -EPERM", got)
		}

		// Only PROCESS_RESUME_SUSPEND_ENTITLEMENT lets a user past the credential check.
		p.entitlements = "<plist><dict><key>com.apple.private.MemoryStatus</key><true/></dict></plist>"
		if got := p.result(t, "pid_suspend", uint64(p.pid)); got != -ePERM {
			t.Errorf("pid_suspend(self, MemoryStatus) = %d, want -EPERM", got)
		}
		p.entitlements = "<plist><dict><key>com.apple.private.process.suspend-resume.any</key><true/></dict></plist>"
		if _, _, stopped := p.trap(number(t, "pid_suspend"), uint64(p.pid)); stopped == "" {
			t.Errorf("pid_suspend(self, entitled) did not stop")
		}
		if got := p.result(t, "pid_suspend", 0); got != -ePERM {
			t.Errorf("pid_suspend(0, entitled) = %d, want -EPERM", got)
		}
		if _, _, stopped := p.trap(number(t, "pid_shutdown_sockets"), 0, 1); stopped == "" {
			t.Errorf("pid_shutdown_sockets(0, 1, entitled) did not stop")
		}
		p.entitlements = ""

		// settimeofday on iOS and entitled settimeofday/adjtime/ntp_adjtime stop as unimplemented.
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		if _, _, stopped := p.trap(number(t, "settimeofday"), 0, 0); stopped == "" {
			t.Errorf("settimeofday(iOS) did not stop")
		}
		p.cache = nil
		p.entitlements = "<plist><dict><key>com.apple.private.settime</key><true/></dict></plist>"
		if _, _, stopped := p.trap(number(t, "settimeofday"), 0, 0); stopped == "" {
			t.Errorf("settimeofday(entitled) did not stop")
		}
		if _, _, stopped := p.trap(number(t, "adjtime"), 0, 0); stopped == "" {
			t.Errorf("adjtime(entitled) did not stop")
		}
		p.entitlements = ""

		const ntpBuf, txBuf = dataAddr + 0x100, dataAddr + 0x200
		if got := p.result(t, "ntp_gettime", 0); got != -eFAULT {
			t.Errorf("ntp_gettime(NULL) = %d, want -EFAULT", got)
		}
		if got := p.result(t, "ntp_gettime", ntpBuf); got != 0 || p.u64(ntpBuf) == 0 || p.u64(ntpBuf+16) != 500000 {
			t.Errorf("ntp_gettime = %d sec=%d maxerr=%d", got, p.u64(ntpBuf), p.u64(ntpBuf+16))
		}
		p.write(txBuf, make([]byte, 136))
		if got := p.result(t, "ntp_adjtime", txBuf); got != 0 {
			t.Errorf("ntp_adjtime(modes=0) = %d, want 0", got)
		}
		p.write(txBuf, le32(1))
		if got := p.result(t, "ntp_adjtime", txBuf); got != -ePERM {
			t.Errorf("ntp_adjtime(modes=1) = %d, want -EPERM", got)
		}
	})
}
