package emulator

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestMachWaitUntil(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Past deadlines return KERN_SUCCESS (0) immediately without sleeping.
		if x0, _, stopped := p.trap(-90, 1); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(1) = %#x %q, want 0", x0, stopped)
		}
		now := p.m.clock.ticks()
		if x0, _, stopped := p.trap(-90, now); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(now) = %#x %q, want 0", x0, stopped)
		}

		// Deadline 0 waits indefinitely until interrupted by a signal -> KERN_ABORTED (14).
		p.current.state = runnable
		if x0, _, stopped := p.trap(-90, 0); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(0) trap = %#x %q", x0, stopped)
		}
		if p.current.state != waiting || p.current.kind != waitMachSleep || !p.current.deadline.IsZero() {
			t.Fatalf("mach_wait_until(0) state=%v kind=%v deadline=%v", p.current.state, p.current.kind, p.current.deadline)
		}
		if !p.interrupt4(p.current, 30) { // SIGUSR1
			t.Fatalf("interrupt4 did not wake waitMachSleep")
		}
		if p.current.answer == nil || p.current.answer.x0 != kernAborted || p.current.answer.carry {
			t.Fatalf("interrupted mach_wait_until(0) answer = %+v, want {x0:%d carry:false}", p.current.answer, kernAborted)
		}

		// Future deadline sets a non-zero deadline and wakes with KERN_SUCCESS (0) on expiry.
		p.current.answer = nil
		future := p.m.clock.ticks() + 240000 // ~10ms at 24 MHz
		if x0, _, stopped := p.trap(-90, future); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(future) = %#x %q", x0, stopped)
		}
		if p.current.state != waiting || p.current.kind != waitMachSleep || p.current.deadline.IsZero() {
			t.Fatalf("mach_wait_until(future) state=%v kind=%v deadline=%v", p.current.state, p.current.kind, p.current.deadline)
		}
		if d := p.current.deadline.Sub(p.m.clock.now()); d <= 0 || d > time.Second {
			t.Fatalf("unexpected deadline delta %v", d)
		}
		p.current.wake()
		p.current.answer = nil
	})
}

func TestMachPortSetAndGetContext(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out = dataAddr + 0x40
		self := uint64(machTaskSelf(p, nil))
		p.trap(-16, self, rightReceive, out)
		portName := p.u32(out)

		getCtx := func(name uint32) (uint32, uint64) {
			req := append(make([]byte, 32), le32(name)...)
			rep := migPortGetContext(p, req).body
			code := le.Uint32(rep[8:])
			if code != 0 {
				return code, 0
			}
			return 0, le.Uint64(rep[12:])
		}
		setCtx := func(name uint32, ctx uint64) uint32 {
			req := append(make([]byte, 32), le32(name)...)
			req = append(req, le64(ctx)...)
			return le.Uint32(migPortSetContext(p, req).body[8:])
		}

		if code, ctx := getCtx(portName); code != 0 || ctx != 0 {
			t.Fatalf("initial get_context = (%d, %#x), want (0, 0)", code, ctx)
		}
		if code := setCtx(portName, 0x123456789abcdef0); code != 0 {
			t.Fatalf("set_context = %d, want 0", code)
		}
		if code, ctx := getCtx(portName); code != 0 || ctx != 0x123456789abcdef0 {
			t.Fatalf("get_context after set = (%d, %#x)", code, ctx)
		}
		// Error codes matching macOS 27.2.1 measurements.
		if code := setCtx(0, 1); code != kernInvalidRight {
			t.Errorf("set_context(0) = %d, want %d", code, kernInvalidRight)
		}
		if code := setCtx(portDead, 1); code != kernInvalidRight {
			t.Errorf("set_context(MACH_PORT_DEAD) = %d, want %d", code, kernInvalidRight)
		}
		if code := setCtx(0xdead, 1); code != kernInvalidName {
			t.Errorf("set_context(0xdead) = %d, want %d", code, kernInvalidName)
		}
		if code := setCtx(uint32(machHostSelf(p, nil)), 1); code != kernInvalidRight {
			t.Errorf("set_context(host_self) = %d, want %d", code, kernInvalidRight)
		}
		// Port set is KERN_INVALID_RIGHT.
		p.trap(-16, self, rightPortSet, out)
		pset := p.u32(out)
		if code := setCtx(pset, 1); code != kernInvalidRight {
			t.Errorf("set_context(port_set) = %d, want %d", code, kernInvalidRight)
		}
		if code, _ := getCtx(pset); code != kernInvalidRight {
			t.Errorf("get_context(port_set) = %d, want %d", code, kernInvalidRight)
		}
		// Non-strict guarded port allows updating context.
		p.trap(-41, self, uint64(portName), 0x42, 0)
		if code := setCtx(portName, 0x99); code != 0 {
			t.Errorf("set_context(non-strict guarded) = %d, want 0", code)
		}
		if code, ctx := getCtx(portName); code != 0 || ctx != 0x99 {
			t.Errorf("get_context(non-strict guarded) = (%d, %#x), want (0, 0x99)", code, ctx)
		}
	})
}

func TestHostProcessorSetsAndIOResources2888(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, msg, in_ = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000
		p.trap(-16, uint64(machTaskSelf(p, nil)), rightReceive, out)
		answers := p.u32(out)

		ask := func(to, id uint32, body []byte) []byte {
			request := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}

		host := uint32(machHostSelf(p, nil))
		// Non-root gets KERN_INVALID_ARGUMENT for host_processor_sets (419).
		p.uid = 501
		if rep := ask(host, 419, nil); le.Uint32(rep[8:]) != kernInvalidArg {
			t.Fatalf("non-root host_processor_sets = %d, want %d", le.Uint32(rep[8:]), kernInvalidArg)
		}
		// Root gets 1 default processor set matching processor_set_default (213).
		p.uid = 0
		defPset := le.Uint32(ask(host, 213, nil)[4:])
		rep := ask(host, 419, nil)
		// Complex reply: descriptor_count(4) + ool_ports_desc(16: addr8 + pad/copy/disp/type4 + count4) + NDR(8) + count(4)
		if descCnt := le.Uint32(rep[0:]); descCnt != 1 {
			t.Fatalf("host_processor_sets descriptor_count = %d, want 1", descCnt)
		}
		oolAddr := le.Uint64(rep[4:])
		count := le.Uint32(rep[28:])
		if count != 1 {
			t.Fatalf("host_processor_sets count = %d, want 1", count)
		}
		gotPset := p.u32(oolAddr)
		if gotPset != defPset {
			t.Errorf("host_processor_sets[0] = %#x, want default %#x", gotPset, defPset)
		}

		// IOResources 2888 (io_registry_entry_get_properties_bin_buf) returns IOKit, IOBSD, and published resources.
		p.m.resources = map[string]any{"CustomRes": true}
		main := le.Uint32(ask(host, 205, nil)[4:])
		match := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
		match = append(append(match, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|11)...)
		match = xpcPadded(append(match, "IOResources"...))
		searchBody := append(append(bytes.Clone(ndr), le32(uint32(len(match)))...), match...)
		resPort := le.Uint32(ask(main, 2880, searchBody)[4:])
		if resPort == 0 {
			t.Fatalf("IOResources service port is 0")
		}
		const bufAddr = dataAddr + 0x6000
		req2888 := append(bytes.Clone(ndr), le64(bufAddr, 4096)...)
		rep2888 := ask(resPort, 2888, req2888)
		if code := le.Uint32(rep2888[8:]); code != 0 {
			t.Fatalf("IOResources 2888 ret=%#x", code)
		}
		outSize := le.Uint32(rep2888[12:])
		val, _, ok := ioUnserialize(p.read(bufAddr, uint64(outSize)))
		if !ok {
			t.Fatalf("IOResources 2888 invalid serialized dict")
		}
		dict := val.(map[string]any)
		for _, k := range []string{"IOKit", "IOBSD", "CustomRes"} {
			if dict[k] != true {
				t.Errorf("IOResources 2888[%q] = %v, want true", k, dict[k])
			}
		}
	})
}

func TestNewBSDSyscallsAndDivergences(t *testing.T) {
	p := newProcess(t)
	home := p.m.user.home
	onMain(func() {
		// 1. getumask (215)
		oldMask, _, _ := p.trap(60, 0o077) // umask
		got, _, stopped := p.trap(215)    // getumask
		if stopped != "" || got != 0o077 {
			t.Fatalf("getumask = %#o %q, want 077", got, stopped)
		}
		got2, _, _ := p.trap(60, oldMask) // verify getumask didn't alter umask
		if got2 != 0o077 {
			t.Fatalf("umask after getumask = %#o, want 077", got2)
		}

		// 2. pipe2 (148) and dup3 (149)
		const oNonblock, oCloexec, oClofork = 0x4, 0x01000000, 0x08000000
		r0, carry, stopped := p.trap(148, 0, oCloexec|oNonblock|oClofork)
		if carry || stopped != "" {
			t.Fatalf("pipe2 failed: r0=%d carry=%v %q", r0, carry, stopped)
		}
		r1 := p.uc.reg(regX0 + 1)
		if !p.cloexec[r0] || !p.cloexec[r1] || !p.clofork[r0] || !p.clofork[r1] {
			t.Errorf("pipe2 did not set cloexec/clofork on both ends")
		}
		if p.fds[r0].base().flags&flagNonblock == 0 || p.fds[r1].base().flags&flagNonblock == 0 {
			t.Errorf("pipe2 did not set O_NONBLOCK on both ends")
		}
		if errc, c, _ := p.trap(148, 0, 0x100); !c || errc != eINVAL {
			t.Errorf("pipe2 invalid flag = (%d,%v), want EINVAL", errc, c)
		}
		// dup3
		if errc, c, _ := p.trap(149, r0, r0, 0); !c || errc != eINVAL {
			t.Errorf("dup3(same) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(149, r0, 50, oNonblock); !c || errc != eINVAL {
			t.Errorf("dup3(O_NONBLOCK) = (%d,%v), want EINVAL", errc, c)
		}
		if d3, c, _ := p.trap(149, r0, 50, oCloexec|oClofork); c || d3 != 50 || !p.cloexec[50] || !p.clofork[50] {
			t.Errorf("dup3(r0, 50, CLOEXEC|CLOFORK) = (%d,%v) cloexec=%v clofork=%v", d3, c, p.cloexec[50], p.clofork[50])
		}
		// fdatasync on pipe -> EINVAL
		if errc, c, _ := p.trap(187, r0); !c || errc != eINVAL {
			t.Errorf("fdatasync(pipe) = (%d,%v), want EINVAL", errc, c)
		}
		// preadv / pwritev on pipe -> ESPIPE
		const iovAddr, bufA, bufB = dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x300
		p.write(bufA, []byte("hello "))
		p.write(bufB, []byte("world"))
		p.write(iovAddr, slices.Concat(le64(bufA, 6), le64(bufB, 5)))
		if errc, c, _ := p.trap(540, r0, iovAddr, 1, 0); !c || errc != eSPIPE {
			t.Errorf("preadv(pipe) = (%d,%v), want ESPIPE", errc, c)
		}
		if errc, c, _ := p.trap(541, r1, iovAddr, 1, 0); !c || errc != eSPIPE {
			t.Errorf("pwritev(pipe) = (%d,%v), want ESPIPE", errc, c)
		}
		p.trap(6, 50)
		p.trap(6, r0)
		p.trap(6, r1)

		// 3. Regular file: pwritev, preadv, fdatasync, guarded_writev_np, guarded_ftruncate_np
		const pathAddr = dataAddr + 0x400
		p.write(pathAddr, str(home+"/pv.bin"))
		fd, c, _ := p.trap(5, pathAddr, 0x202, 0o644) // O_CREAT|O_RDWR
		if c {
			t.Fatalf("open pv.bin failed: %d", fd)
		}
		if wn, c, _ := p.trap(541, fd, iovAddr, 2, 4); c || wn != 11 {
			t.Fatalf("pwritev = (%d,%v), want 11", wn, c)
		}
		if cur, c, _ := p.trap(199, fd, 0, 1); c || cur != 0 { // lseek SEEK_CUR
			t.Errorf("offset after pwritev = (%d,%v), want 0", cur, c)
		}
		const rbuf1, rbuf2, riov = dataAddr + 0x500, dataAddr + 0x600, dataAddr + 0x700
		p.write(riov, slices.Concat(le64(rbuf1, 5), le64(rbuf2, 6)))
		if rn, c, _ := p.trap(540, fd, riov, 2, 4); c || rn != 11 {
			t.Fatalf("preadv = (%d,%v), want 11", rn, c)
		}
		if got := string(p.read(rbuf1, 5)) + string(p.read(rbuf2, 6)); got != "hello world" {
			t.Errorf("preadv data = %q, want %q", got, "hello world")
		}
		if errc, c, _ := p.trap(540, fd, riov, 2, ^uint64(0)); !c || errc != eINVAL {
			t.Errorf("preadv(-1 off) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(540, fd, riov, 0, 0); !c || errc != eINVAL {
			t.Errorf("preadv(iovcnt=0) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(187, fd); c || errc != 0 {
			t.Errorf("fdatasync(reg) = (%d,%v), want 0", errc, c)
		}
		// guarded_writev_np (487) and guarded_ftruncate_np (352)
		const guardAddr = dataAddr + 0x800
		p.write(guardAddr, le64(0x1234))
		if wn, c, _ := p.trap(487, fd, guardAddr, iovAddr, 2); c || wn != 11 {
			t.Errorf("guarded_writev_np = (%d,%v), want 11", wn, c)
		}
		if tr, c, _ := p.trap(352, fd, guardAddr, 4); c || tr != 0 {
			t.Errorf("guarded_ftruncate_np = (%d,%v), want 0", tr, c)
		}
		if info, errno := p.describeFD(p.fds[fd]); errno != 0 || info.size != 4 {
			t.Errorf("size after guarded_ftruncate_np = (%d, errno=%d), want 4", info.size, errno)
		}
		// MAP_SHARED coherence with preadv/pwritev
		const mapProt, mapShared = 3, 1 // PROT_READ|PROT_WRITE, MAP_SHARED
		mapped, mc, _ := p.trap(197, 0, pageSize, mapProt, mapShared, fd, 0)
		if mc {
			t.Fatalf("mmap MAP_SHARED failed: %d", mapped)
		}
		p.write(bufA, []byte("XY"))
		p.write(bufB, []byte("ZW"))
		p.write(iovAddr, slices.Concat(le64(bufA, 2), le64(bufB, 2)))
		if wn, c, _ := p.trap(541, fd, iovAddr, 2, 0); c || wn != 4 {
			t.Fatalf("pwritev on MAP_SHARED = (%d,%v), want 4", wn, c)
		}
		if got := string(p.read(mapped, 4)); got != "XYZW" {
			t.Errorf("MAP_SHARED after pwritev = %q, want XYZW", got)
		}
		p.write(mapped, []byte("1234"))
		p.write(riov, slices.Concat(le64(rbuf1, 2), le64(rbuf2, 2)))
		if rn, c, _ := p.trap(540, fd, riov, 2, 0); c || rn != 4 {
			t.Fatalf("preadv on MAP_SHARED = (%d,%v), want 4", rn, c)
		}
		if got := string(p.read(rbuf1, 2)) + string(p.read(rbuf2, 2)); got != "1234" {
			t.Errorf("preadv after MAP_SHARED write = %q, want 1234", got)
		}
		p.trap(73, mapped, pageSize) // munmap
		p.trap(6, fd)

		// 4. O_SYMLINK + freadlink (551) + fchflagsat (214)
		const symPath, symTarget, linkBuf = dataAddr + 0x900, dataAddr + 0xa00, dataAddr + 0xb00
		p.write(symTarget, str("abcdefghij"))
		p.write(symPath, str(home+"/sym"))
		if r, c, _ := p.trap(57, symTarget, symPath); c || r != 0 {
			t.Fatalf("symlink = (%d,%v)", r, c)
		}
		lfd, c, _ := p.trap(5, symPath, 0x200000, 0) // O_SYMLINK
		if c {
			t.Fatalf("open(O_SYMLINK) failed: %d", lfd)
		}
		info, errno := p.describeFD(p.fds[lfd])
		if errno != 0 || info.mode&syscall.S_IFMT != syscall.S_IFLNK {
			t.Errorf("fstat(O_SYMLINK) mode=%#o errno=%d, want S_IFLNK", info.mode, errno)
		}
		if rn, c, _ := p.trap(551, lfd, linkBuf, 4); c || rn != 4 || string(p.read(linkBuf, 4)) != "abcd" {
			t.Errorf("freadlink trunc 4 = (%d,%v) %q", rn, c, string(p.read(linkBuf, 4)))
		}
		if rn, c, _ := p.trap(551, lfd, linkBuf, 64); c || rn != 10 || string(p.read(linkBuf, 10)) != "abcdefghij" {
			t.Errorf("freadlink full = (%d,%v)", rn, c)
		}
		if rn, c, _ := p.trap(551, lfd, 0, 0); c || rn != 0 {
			t.Errorf("freadlink(NULL, 0) = (%d,%v), want 0", rn, c)
		}
		if errc, c, _ := p.trap(551, lfd, 0, 10); !c || errc != eFAULT {
			t.Errorf("freadlink(NULL, 10) = (%d,%v), want EFAULT", errc, c)
		}
		p.trap(6, lfd)
		// freadlink on regular file -> EINVAL
		rfd, _, _ := p.trap(5, pathAddr, 0, 0)
		if errc, c, _ := p.trap(551, rfd, linkBuf, 16); !c || errc != eINVAL {
			t.Errorf("freadlink(reg) = (%d,%v), want EINVAL", errc, c)
		}
		p.trap(6, rfd)

		// fchflagsat (214): UF_HIDDEN on file, UF_NODUMP on symlink with AT_SYMLINK_NOFOLLOW, bad atflags -> EINVAL
		atCwd := ^uint64(1) // AT_FDCWD (-2)
		if r, c, _ := p.trap(214, atCwd, pathAddr, 0x8000, 0); c || r != 0 {
			t.Errorf("fchflagsat(UF_HIDDEN) = (%d,%v), want 0", r, c)
		}
		if r, c, _ := p.trap(214, atCwd, symPath, 0x1, 0x20); c || r != 0 {
			t.Errorf("fchflagsat(sym, NOFOLLOW) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(214, atCwd, pathAddr, 0, 0x1); !c || errc != eINVAL {
			t.Errorf("fchflagsat(bad atflag) = (%d,%v), want EINVAL", errc, c)
		}

		// 5. unlinkat on dir ending in .. / . with AT_REMOVEDIR -> EINVAL
		const subDir, dotDot = dataAddr + 0xc00, dataAddr + 0xd00
		p.write(subDir, str(home+"/sub"))
		p.trap(136, subDir, 0o755) // mkdir
		p.write(dotDot, str(home+"/sub/.."))
		if errc, c, _ := p.trap(472, atCwd, dotDot, 0x80); !c || errc != eINVAL {
			t.Errorf("unlinkat(sub/.., AT_REMOVEDIR) = (%d,%v), want EINVAL", errc, c)
		}
		p.write(dotDot, str(home+"/sub/."))
		if errc, c, _ := p.trap(472, atCwd, dotDot, 0x80); !c || errc != eINVAL {
			t.Errorf("unlinkat(sub/., AT_REMOVEDIR) = (%d,%v), want EINVAL", errc, c)
		}

		// 6. mlock (203) / munlock (204)
		if r, c, _ := p.trap(203, dataAddr, pageSize); c || r != 0 {
			t.Errorf("mlock(valid) = (%d,%v), want 0", r, c)
		}
		if r, c, _ := p.trap(204, dataAddr, pageSize); c || r != 0 {
			t.Errorf("munlock(valid) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(203, ^uint64(0xfff), 0x20000); !c || errc != eINVAL {
			t.Errorf("mlock(overflow) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(203, vaLimit, pageSize); !c || errc != eNOMEM {
			t.Errorf("mlock(>vaLimit) = (%d,%v), want ENOMEM", errc, c)
		}
		p.uid = 501
		if errc, c, _ := p.trap(203, dataAddr, guestMemory+pageSize); !c || errc != ePERM {
			t.Errorf("mlock(>guestMemory, user) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(204, dataAddr, guestMemory+pageSize); !c || errc != eNOMEM {
			t.Errorf("munlock(>guestMemory) = (%d,%v), want ENOMEM", errc, c)
		}

		// 7. getauid (353) / setauid (354)
		const auidAddr = dataAddr + 0xe00
		p.uid = 501
		if r, c, _ := p.trap(353, auidAddr); c || r != 0 || p.u32(auidAddr) != p.m.user.uid {
			t.Errorf("getauid = (%d,%v) val=%d, want %d", r, c, p.u32(auidAddr), p.m.user.uid)
		}
		if errc, c, _ := p.trap(353, 0); !c || errc != eFAULT {
			t.Errorf("getauid(NULL) = (%d,%v), want EFAULT", errc, c)
		}
		p.write(auidAddr, le32(42))
		if errc, c, _ := p.trap(354, auidAddr); !c || errc != ePERM {
			t.Errorf("setauid(user) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(354, 0); !c || errc != eFAULT {
			t.Errorf("setauid(NULL) = (%d,%v), want EFAULT", errc, c)
		}
		p.uid = 0
		if r, c, _ := p.trap(354, auidAddr); c || r != 0 {
			t.Errorf("setauid(root) = (%d,%v), want 0", r, c)
		}
		p.write(auidAddr, le32(0))
		if r, c, _ := p.trap(353, auidAddr); c || r != 0 || p.u32(auidAddr) != 42 {
			t.Errorf("getauid after root setauid = (%d,%v) val=%d, want 42", r, c, p.u32(auidAddr))
		}
		// Embedded platforms return ENOSYS for audit calls.
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		if errc, c, _ := p.trap(353, auidAddr); !c || errc != eNOSYS {
			t.Errorf("getauid(iOS) = (%d,%v), want ENOSYS", errc, c)
		}
		if errc, c, _ := p.trap(354, auidAddr); !c || errc != eNOSYS {
			t.Errorf("setauid(iOS) = (%d,%v), want ENOSYS", errc, c)
		}
		p.cache = nil

		// 8. rootless_protected_volume overlong path -> ENAMETOOLONG
		const longAddr, argAddr, outAddr = dataAddr + 0x1000, dataAddr + 0x1800, dataAddr + 0x1820
		p.write(longAddr, str("/"+strings.Repeat("a", 1050)))
		p.write(argAddr, append(le64(longAddr), le64(outAddr)...))
		if r := p.protectedVolume([]uint64{0, 0, argAddr}, false); r != -eNAMETOOLONG {
			t.Errorf("protectedVolume(>1024) = %d, want %d", r, -eNAMETOOLONG)
		}
		p.write(longAddr, str("/"+strings.Repeat("b", 260)))
		if r := p.protectedVolume([]uint64{0, 0, argAddr}, false); r != -eNAMETOOLONG {
			t.Errorf("protectedVolume(comp>255) = %d, want %d", r, -eNAMETOOLONG)
		}
	})
}

func TestWave2SyscallsSysctlsAndDivergences(t *testing.T) {
	p := newProcess(t)
	home := p.m.user.home
	onMain(func() {
		atCwd := ^uint64(1)

		// 1. shmsys (253), semsys (251), msgsys (252)
		const ipcPrivate, ipcCreat, ipcRmid = 0, 0o1000, 0
		shmid, c, stopped := p.trap(253, 3, ipcPrivate, 4096, ipcCreat|0o600) // shmget
		if c || stopped != "" {
			t.Fatalf("shmsys(shmget) = (%d,%v,%q)", shmid, c, stopped)
		}
		addr, c, _ := p.trap(253, 0, shmid, 0, 0) // shmat
		if c || addr == 0 {
			t.Fatalf("shmsys(shmat) = (%#x,%v)", addr, c)
		}
		if r, c, _ := p.trap(253, 2, addr); c || r != 0 { // shmdt
			t.Errorf("shmsys(shmdt) = (%d,%v)", r, c)
		}
		if r, c, _ := p.trap(253, 1, shmid, ipcRmid, 0); c || r != 0 { // shmctl
			t.Errorf("shmsys(shmctl RMID) = (%d,%v)", r, c)
		}
		if errc, c, _ := p.trap(253, 99, 0, 0, 0); !c || errc != eINVAL {
			t.Errorf("shmsys(99) = (%d,%v), want EINVAL", errc, c)
		}

		semid, c, _ := p.trap(251, 1, ipcPrivate, 1, ipcCreat|0o600) // semget
		if c {
			t.Fatalf("semsys(semget) = (%d,%v)", semid, c)
		}
		if r, c, _ := p.trap(251, 0, semid, 0, ipcRmid, 0); c || r != 0 { // semctl
			t.Errorf("semsys(semctl RMID) = (%d,%v)", r, c)
		}
		if errc, c, _ := p.trap(251, 99, 0, 0, 0, 0); !c || errc != eINVAL {
			t.Errorf("semsys(99) = (%d,%v), want EINVAL", errc, c)
		}

		msgid, c, _ := p.trap(252, 1, ipcPrivate, ipcCreat|0o600) // msgget
		if c {
			t.Fatalf("msgsys(msgget) = (%d,%v)", msgid, c)
		}
		if r, c, _ := p.trap(252, 0, msgid, ipcRmid, 0); c || r != 0 { // msgctl
			t.Errorf("msgsys(msgctl RMID) = (%d,%v)", r, c)
		}
		if errc, c, _ := p.trap(252, 99, 0, 0, 0, 0, 0); !c || errc != eINVAL {
			t.Errorf("msgsys(99) = (%d,%v), want EINVAL", errc, c)
		}

		// 2. mlockall (324) / munlockall (325) -> ENOSYS; memorystatus_available_memory (534) -> 0 on macOS
		if errc, c, _ := p.trap(324, 1); !c || errc != eNOSYS {
			t.Errorf("mlockall = (%d,%v), want ENOSYS", errc, c)
		}
		if errc, c, _ := p.trap(325); !c || errc != eNOSYS {
			t.Errorf("munlockall = (%d,%v), want ENOSYS", errc, c)
		}
		if r, c, _ := p.trap(534); c || r != 0 {
			t.Errorf("memorystatus_available_memory(macOS) = (%d,%v), want 0", r, c)
		}

		// 3. mknod (14) & mknodat (554)
		const mkPath = dataAddr + 0x100
		p.write(mkPath, str(home+"/fifo_mknod"))
		if r, c, _ := p.trap(14, mkPath, syscall.S_IFIFO|0o644, 0); c || r != 0 {
			t.Errorf("mknod(FIFO) = (%d,%v), want 0", r, c)
		}
		p.write(mkPath, str(home+"/fifo_mknodat"))
		if r, c, _ := p.trap(554, atCwd, mkPath, syscall.S_IFIFO|0o644, 0); c || r != 0 {
			t.Errorf("mknodat(FIFO) = (%d,%v), want 0", r, c)
		}
		p.uid = 501
		p.write(mkPath, str(home+"/chr_denied"))
		if errc, c, _ := p.trap(554, atCwd, mkPath, syscall.S_IFCHR|0o644, 0); !c || errc != ePERM {
			t.Errorf("mknodat(CHR, user) = (%d,%v), want EPERM", errc, c)
		}

		// 4. fsgetpath_ext (217) & fsctlat (249)
		const fPath, stBuf, sfsBuf, outPath, uuidBuf = dataAddr + 0x200, dataAddr + 0x300, dataAddr + 0x500, dataAddr + 0x1000, dataAddr + 0x1500
		p.write(fPath, str(home+"/fsx.txt"))
		fd, c, _ := p.trap(5, fPath, 0x202, 0o644)
		if c {
			t.Fatalf("open fsx.txt failed: %d", fd)
		}
		p.trap(6, fd)
		p.trap(338, fPath, stBuf)   // stat64 (populates m.seen)
		p.trap(345, fPath, sfsBuf)  // statfs64
		ino := p.u64(stBuf + 8)
		const fsidAddr uint64 = sfsBuf + 48
		if n, c, _ := p.trap(217, outPath, 256, fsidAddr, ino, 0); c || n <= 1 {
			t.Errorf("fsgetpath_ext(0) = (%d,%v)", n, c)
		} else if got := p.cstr(outPath); got != home+"/fsx.txt" {
			t.Errorf("fsgetpath_ext(0) path = %q, want %q", got, home+"/fsx.txt")
		}
		if errc, c, _ := p.trap(217, outPath, 256, fsidAddr, ino, 1); !c || errc != eINVAL {
			t.Errorf("fsgetpath_ext(1) = (%d,%v), want EINVAL", errc, c)
		}
		if r, c, _ := p.trap(249, atCwd, fPath, fsctlVolumeUUID, uuidBuf, 0); c || r != 0 {
			t.Errorf("fsctlat(voluuid) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(249, 9999, fPath, fsctlVolumeUUID, uuidBuf, 0); !c || errc != eBADF {
			// Note: absolute path skips dirfd lookup; test with relative name:
			const relName = dataAddr + 0x280
			p.write(relName, str("fsx.txt"))
			if errc, c, _ := p.trap(249, 9999, relName, fsctlVolumeUUID, uuidBuf, 0); !c || errc != eBADF {
				t.Errorf("fsctlat(badfd, rel) = (%d,%v), want EBADF", errc, c)
			}
		}

		// 5. statfs64 on /dev/fd/0 -> devfs, /dev/fd/9999 -> EBADF
		const devPath = dataAddr + 0x1600
		p.write(devPath, str("/dev/fd/0"))
		if r, c, _ := p.trap(345, devPath, sfsBuf); c || r != 0 {
			t.Fatalf("statfs64(/dev/fd/0) = (%d,%v)", r, c)
		}
		if fstype := p.cstr(sfsBuf + 72); fstype != "devfs" {
			t.Errorf("statfs64(/dev/fd/0) f_fstypename = %q, want devfs", fstype)
		}
		if mnton := p.cstr(sfsBuf + 88); mnton != "/dev" {
			t.Errorf("statfs64(/dev/fd/0) f_mntonname = %q, want /dev", mnton)
		}
		p.write(devPath, str("/dev/fd/9999"))
		if errc, c, _ := p.trap(345, devPath, sfsBuf); !c || errc != eBADF {
			t.Errorf("statfs64(/dev/fd/9999) = (%d,%v), want EBADF", errc, c)
		}

		// 6. Self-referential full-path symlink returns ELOOP instead of EACCES
		const loopPath = dataAddr + 0x1700
		p.write(loopPath, str(home+"/selfloop"))
		if r, c, _ := p.trap(57, loopPath, loopPath); c || r != 0 {
			t.Fatalf("symlink self = (%d,%v)", r, c)
		}
		if errc, c, _ := p.trap(338, loopPath, stBuf); !c || errc != eLOOP {
			t.Errorf("stat64(selfloop) = (%d,%v), want ELOOP (%d)", errc, c, eLOOP)
		}
		if errc, c, _ := p.trap(5, loopPath, 0, 0); !c || errc != eLOOP {
			t.Errorf("open(selfloop) = (%d,%v), want ELOOP (%d)", errc, c, eLOOP)
		}
		if errc, c, _ := p.trap(33, loopPath, 0); !c || errc != eLOOP {
			t.Errorf("access(selfloop) = (%d,%v), want ELOOP (%d)", errc, c, eLOOP)
		}

		// 7. sigwait consumes SIGCONT and stop signals (SIGTSTP/SIGTTIN/SIGTTOU)
		const maskAddr, gotSigAddr = dataAddr + 0x1800, dataAddr + 0x1810
		for _, sig := range []uint64{18, 19, 21, 22} { // SIGTSTP, SIGCONT, SIGTTIN, SIGTTOU
			p.write(maskAddr, le32(1<<(sig-1)))
			p.write(gotSigAddr, le32(0))
			p.current.state = runnable
			if r, c, _ := p.trap(330, maskAddr, gotSigAddr); c || r != 0 {
				t.Fatalf("sigwait(%d) setup = (%d,%v)", sig, r, c)
			}
			p.sendSignal(pendingSignal{sig: sig})
			if p.current.state != runnable || p.u32(gotSigAddr) != uint32(sig) {
				t.Errorf("sigwait(%d) state=%v got=%d", sig, p.current.state, p.u32(gotSigAddr))
			}
			p.current.answer = nil
		}

		// 8. sysctls: kern.monotonicclock_usecs & vfs.generic.maxtypenum
		if v, ok := p.sysctlValue("kern.monotonicclock_usecs"); !ok {
			t.Errorf("kern.monotonicclock_usecs missing")
		} else if b, isBytes := v.([]byte); !isBytes || len(b) != 16 {
			t.Errorf("kern.monotonicclock_usecs = %T len=%d, want 16-byte slice", v, len(b))
		}
		if v, ok := p.sysctlValue("vfs.generic.maxtypenum"); !ok {
			t.Errorf("vfs.generic.maxtypenum missing")
		} else if b, isBytes := v.([]byte); !isBytes || len(b) != 4 || le.Uint32(b) != 30 {
			t.Errorf("vfs.generic.maxtypenum = %v, want le32(30)", v)
		}
	})
}

func TestWave3SyscallsAndDivergences(t *testing.T) {
	p := newProcess(t)
	home := p.m.user.home
	onMain(func() {
		str := func(s string) []byte { return append([]byte(s), 0) }

		// 1. Constant ENOTSUP syscalls: swapon(85), set/get{s,w}groups(287..290)
		for _, num := range []int64{85, 287, 288, 289, 290} {
			if errc, c, _ := p.trap(num, 0, 0); !c || errc != eNOTSUP {
				t.Errorf("syscall %d = (%d,%v), want ENOTSUP", num, errc, c)
			}
		}

		// 2. settimeofday(122) & adjtime(140) -> EPERM for non-root even on NULL
		for _, num := range []int64{122, 140} {
			if errc, c, _ := p.trap(num, 0, 0); !c || errc != ePERM {
				t.Errorf("syscall %d(NULL) = (%d,%v), want EPERM", num, errc, c)
			}
		}

		// 3. setprivexec(152) toggles 0 -> 1 -> 0 -> 42 -> 0
		for _, tc := range [][2]uint64{{0, 0}, {1, 0}, {0, 1}, {42, 0}, {0, 1}} {
			if r, c, _ := p.trap(152, tc[0]); c || r != tc[1] {
				t.Errorf("setprivexec(%d) = (%d,%v), want %d", tc[0], r, c, tc[1])
			}
		}

		// 4. pid_suspend(433), pid_resume(434), pid_shutdown_sockets(436)
		if errc, c, _ := p.trap(433, 999999); !c || errc != eSRCH {
			t.Errorf("pid_suspend(999999) = (%d,%v), want ESRCH", errc, c)
		}
		if errc, c, _ := p.trap(433, uint64(p.pid)); !c || errc != ePERM {
			t.Errorf("pid_suspend(self) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(434, uint64(p.pid)); !c || errc != ePERM {
			t.Errorf("pid_resume(self) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(436, uint64(p.pid), 0); !c || errc != eINVAL {
			t.Errorf("pid_shutdown_sockets(self,0) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(436, 999999, 1); !c || errc != eSRCH {
			t.Errorf("pid_shutdown_sockets(999999,1) = (%d,%v), want ESRCH", errc, c)
		}
		if errc, c, _ := p.trap(436, uint64(p.pid), 1); !c || errc != ePERM {
			t.Errorf("pid_shutdown_sockets(self,1) = (%d,%v), want EPERM", errc, c)
		}

		// 5. ntp_gettime(528) & ntp_adjtime(527)
		const ntpBuf, txBuf = dataAddr + 0x100, dataAddr + 0x200
		if errc, c, _ := p.trap(528, 0); !c || errc != eFAULT {
			t.Errorf("ntp_gettime(NULL) = (%d,%v), want EFAULT", errc, c)
		}
		if r, c, _ := p.trap(528, ntpBuf); c || r != 0 {
			t.Errorf("ntp_gettime = (%d,%v), want 0", r, c)
		} else if p.u64(ntpBuf) == 0 || p.u64(ntpBuf+16) != 500000 {
			t.Errorf("ntp_gettime fields sec=%d maxerr=%d", p.u64(ntpBuf), p.u64(ntpBuf+16))
		}
		p.write(txBuf, make([]byte, 136))
		if r, c, _ := p.trap(527, txBuf); c || r != 0 {
			t.Errorf("ntp_adjtime(modes=0) = (%d,%v), want 0", r, c)
		}
		p.write(txBuf, le32(1)) // MOD_OFFSET
		if errc, c, _ := p.trap(527, txBuf); !c || errc != ePERM {
			t.Errorf("ntp_adjtime(modes=1) = (%d,%v), want EPERM", errc, c)
		}

		// 6. delete(226) & exchangedata(223)
		const p1, p2, pMiss, pDir = dataAddr + 0x400, dataAddr + 0x500, dataAddr + 0x600, dataAddr + 0x700
		p.write(p1, str(home+"/w3_f1"))
		p.write(p2, str(home+"/w3_f2"))
		p.write(pMiss, str(home+"/w3_missing"))
		p.write(pDir, str(home+"/w3_dir"))
		fd1, c, _ := p.trap(5, p1, 0x202, 0o644) // O_CREAT|O_RDWR
		if c {
			t.Fatalf("open w3_f1 failed: %d", fd1)
		}
		fd2, c, _ := p.trap(5, p2, 0x202, 0o644)
		if c {
			t.Fatalf("open w3_f2 failed: %d", fd2)
		}
		p.trap(136, pDir, 0o755) // mkdir

		if errc, c, _ := p.trap(226, p1); !c || errc != eBUSY {
			t.Errorf("delete(open) = (%d,%v), want EBUSY", errc, c)
		}
		if errc, c, _ := p.trap(226, pDir); !c || errc != ePERM {
			t.Errorf("delete(dir) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(223, 0, 0, 0); !c || errc != eFAULT {
			t.Errorf("exchangedata(NULL) = (%d,%v), want EFAULT", errc, c)
		}
		if errc, c, _ := p.trap(223, p1, pMiss, 0); !c || errc != eNOENT {
			t.Errorf("exchangedata(missing) = (%d,%v), want ENOENT", errc, c)
		}
		if errc, c, _ := p.trap(223, p1, p1, 0); !c || errc != eINVAL {
			t.Errorf("exchangedata(same) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(223, pDir, p1, 0); !c || errc != eINVAL {
			t.Errorf("exchangedata(dir) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(223, p1, p2, 0); !c || errc != eNOTSUP {
			t.Errorf("exchangedata(f1,f2) = (%d,%v), want ENOTSUP", errc, c)
		}
		p.trap(6, fd1)
		p.trap(6, fd2)
		if r, c, _ := p.trap(226, p1); c || r != 0 {
			t.Errorf("delete(closed) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(226, p1); !c || errc != eNOENT {
			t.Errorf("delete(missing) = (%d,%v), want ENOENT", errc, c)
		}

		// 7. open_extended(277), umask_extended(278), mkfifo_extended(291), mkdir_extended(292)
		const fsecAddr, badSec, extFile, extDir, extFifo = dataAddr + 0x800, dataAddr + 0x900, dataAddr + 0xA00, dataAddr + 0xB00, dataAddr + 0xC00
		fsec := make([]byte, filesecHeader+aceSize)
		le.PutUint32(fsec[0:], filesecMagic)
		le.PutUint32(fsec[36:], 1)
		copy(fsec[44:], groupPrefix)
		fsec[44+15] = 0x0c // everybody
		le.PutUint32(fsec[44+16:], acePermit)
		le.PutUint32(fsec[44+20:], rightReadData)
		p.write(fsecAddr, fsec)
		p.write(badSec, make([]byte, filesecHeader)) // magic 0 -> EINVAL
		p.write(extFile, str(home+"/w3_ext_f"))
		p.write(extDir, str(home+"/w3_ext_d"))
		p.write(extFifo, str(home+"/w3_ext_p"))

		const kNone = uint64(kauthUIDNone)
		if errc, c, _ := p.trap(277, extFile, 0x202, kNone, kNone, 0o640, badSec); !c || errc != eINVAL {
			t.Errorf("open_extended(badmagic) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(277, extFile, 0x202, kNone, kNone, 0o640, 1); !c || errc != eFAULT {
			t.Errorf("open_extended(xsec=1) = (%d,%v), want EFAULT", errc, c)
		}
		if errc, c, _ := p.trap(277, extFile, 0x202, 0, kNone, 0o640, 0); !c || errc != ePERM {
			t.Errorf("open_extended(uid=0 nonroot) = (%d,%v), want EPERM", errc, c)
		}
		efd, c, _ := p.trap(277, extFile, 0x202, kNone, kNone, 0o640, fsecAddr)
		if c {
			t.Fatalf("open_extended(ACL) failed: %d", efd)
		}
		const stBuf, secOut, secSz = dataAddr + 0xD00, dataAddr + 0xE00, dataAddr + 0xF00
		p.write(secSz, le64(256))
		if r, c, _ := p.trap(343, efd, stBuf, secOut, secSz); c || r != 0 {
			t.Fatalf("fstat64_extended = (%d,%v)", r, c)
		}
		if got := p.u32(secOut + 36); got != 1 {
			t.Errorf("open_extended ACL count = %d, want 1", got)
		}
		p.trap(6, efd)

		if errc, c, _ := p.trap(291, extFifo, 0, kNone, 0o640, 0); !c || errc != ePERM {
			t.Errorf("mkfifo_extended(uid=0 nonroot) = (%d,%v), want EPERM", errc, c)
		}
		if r, c, _ := p.trap(291, extFifo, kNone, kNone, 0o640, fsecAddr); c || r != 0 {
			t.Errorf("mkfifo_extended(ACL) = (%d,%v), want 0", r, c)
		}
		if r, c, _ := p.trap(292, extDir, 0, kNone, 0o750, fsecAddr); c || r != 0 {
			t.Errorf("mkdir_extended(ACL) = (%d,%v), want 0", r, c)
		}
		if old, c, _ := p.trap(278, 0o077, 0x1000); c || old != 0o022 {
			t.Errorf("umask_extended(077, 0x1000) = (%d,%v), want 022", old, c)
		}
		if old, c, _ := p.trap(278, 0o022, 0); c || old != 0o077 {
			t.Errorf("umask_extended(022, 0) = (%d,%v), want 077", old, c)
		}

		// 8. sendfile(337) over AF_UNIX SOCK_STREAM
		const sfPath, sfData, spAddr, lenAddr, hdtrAddr, iovAddr, rxBuf = dataAddr + 0x1000, dataAddr + 0x1100, dataAddr + 0x1200, dataAddr + 0x1220, dataAddr + 0x1240, dataAddr + 0x1280, dataAddr + 0x1300
		p.write(sfPath, str(home+"/w3_sf"))
		sfd, c, _ := p.trap(5, sfPath, 0x202, 0o644)
		if c {
			t.Fatalf("open w3_sf: %d", sfd)
		}
		p.write(sfData, []byte("0123456789abcdefghij"))
		p.trap(4, sfd, sfData, 20)
		p.trap(199, sfd, 0, 0) // lseek 0
		if r, c, _ := p.trap(135, 1, 1, 0, spAddr); c || r != 0 {
			t.Fatalf("socketpair: (%d,%v)", r, c)
		}
		s0, s1 := uint64(p.u32(spAddr)), uint64(p.u32(spAddr+4))

		// Full file
		p.write(lenAddr, le64(0))
		if r, c, _ := p.trap(337, sfd, s0, 0, lenAddr, 0, 0); c || r != 0 {
			t.Fatalf("sendfile full = (%d,%v)", r, c)
		}
		if sent := p.u64(lenAddr); sent != 20 {
			t.Errorf("sendfile full len = %d, want 20", sent)
		}
		n, _, _ := p.trap(3, s1, rxBuf, 64)
		if got := string(p.read(rxBuf, n)); got != "0123456789abcdefghij" {
			t.Errorf("sendfile full data = %q", got)
		}
		// hdtr with len=7 (4 hdr + 3 file + 4 trl = 11)
		const hdrData, trlData = dataAddr + 0x1400, dataAddr + 0x1420
		p.write(hdrData, []byte("HDR:"))
		p.write(trlData, []byte(":TRL"))
		p.write(iovAddr, le64(hdrData, 4, trlData, 4))
		p.write(hdtrAddr, le64(iovAddr, 1, iovAddr+16, 1))
		p.write(lenAddr, le64(7))
		if r, c, _ := p.trap(337, sfd, s0, 0, lenAddr, hdtrAddr, 0); c || r != 0 {
			t.Fatalf("sendfile hdtr = (%d,%v)", r, c)
		}
		if sent := p.u64(lenAddr); sent != 11 {
			t.Errorf("sendfile hdtr len = %d, want 11", sent)
		}
		n, _, _ = p.trap(3, s1, rxBuf, 64)
		if got := string(p.read(rxBuf, n)); got != "HDR:012:TRL" {
			t.Errorf("sendfile hdtr data = %q, want HDR:012:TRL", got)
		}
		// Error cases
		if errc, c, _ := p.trap(337, sfd, s0, 0, 0, 0, 0); !c || errc != eINVAL {
			t.Errorf("sendfile(NULL len) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(337, sfd, s0, 0, lenAddr, 0, 1); !c || errc != eINVAL {
			t.Errorf("sendfile(flags=1) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(337, sfd, sfd, 0, lenAddr, 0, 0); !c || errc != eNOTSOCK {
			t.Errorf("sendfile(non-sock) = (%d,%v), want ENOTSOCK", errc, c)
		}
		if pr, c, _ := p.trap(42); !c {
			pw := p.uc.reg(regX0 + 1)
			if errc, c, _ := p.trap(337, pr, s0, 0, lenAddr, 0, 0); !c || errc != eNOTSUP {
				t.Errorf("sendfile(pipe) = (%d,%v), want ENOTSUP", errc, c)
			}
			p.trap(6, pr)
			p.trap(6, pw)
		}
		p.trap(6, s0)
		p.trap(6, s1)
		p.trap(6, sfd)

		// 9. /dev/fd/* *at syscalls & stat mode masking
		const devfdPath, f755Path, relFd, relBad, otherPath = dataAddr + 0x1500, dataAddr + 0x1540, dataAddr + 0x1580, dataAddr + 0x15A0, dataAddr + 0x15C0
		p.write(devfdPath, str("/dev/fd"))
		p.write(f755Path, str(home+"/w3_755"))
		p.write(otherPath, str(home+"/w3_other"))
		p.write(relBad, str("9999"))
		f755, c, _ := p.trap(5, f755Path, 0x202, 0o755)
		if c {
			t.Fatalf("open w3_755: %d", f755)
		}
		p.trap(124, f755, 0o755) // fchmod 0755
		p.trap(6, f755)

		fdfd, c, _ := p.trap(5, devfdPath, 0x100000, 0) // O_RDONLY|O_DIRECTORY
		if c {
			t.Fatalf("open /dev/fd: %d", fdfd)
		}
		for _, tc := range []struct {
			flags    uint64
			wantMode uint16
		}{
			{0, 0o100444}, // O_RDONLY
			{1, 0o100200}, // O_WRONLY
			{2, 0o100644}, // O_RDWR
		} {
			fd, c, _ := p.trap(5, f755Path, tc.flags, 0)
			if c {
				t.Fatalf("open(%d): %d", tc.flags, fd)
			}
			p.write(relFd, str(strconv.FormatUint(fd, 10)))
			if r, c, _ := p.trap(470, fdfd, relFd, stBuf, 0); c || r != 0 {
				t.Fatalf("fstatat64(/dev/fd/%d) = (%d,%v)", fd, r, c)
			}
			if got := le.Uint16(p.read(stBuf+4, 2)); got != tc.wantMode {
				t.Errorf("stat(/dev/fd/N) flags=%d mode=%#o, want %#o", tc.flags, got, tc.wantMode)
			}
			// fstat still reports 0100755
			if r, c, _ := p.trap(339, fd, stBuf); c || r != 0 {
				t.Fatalf("fstat64(%d) = (%d,%v)", fd, r, c)
			}
			if got := le.Uint16(p.read(stBuf+4, 2)); got != 0o100755 {
				t.Errorf("fstat(%d) mode=%#o, want 0100755", fd, got)
			}
			p.trap(6, fd)
		}
		// *at operations on /dev/fd/N
		rwfd, _, _ := p.trap(5, f755Path, 2, 0)
		p.write(relFd, str(strconv.FormatUint(rwfd, 10)))
		atCwd := ^uint64(1)
		if r, c, _ := p.trap(467, fdfd, relFd, 0o600, 0); c || r != 0 {
			t.Errorf("fchmodat(/dev/fd/N) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(467, fdfd, relBad, 0o600, 0); !c || errc != eBADF {
			t.Errorf("fchmodat(/dev/fd/9999) = (%d,%v), want EBADF", errc, c)
		}
		if r, c, _ := p.trap(214, fdfd, relFd, 0, 0); c || r != 0 {
			t.Errorf("fchflagsat(/dev/fd/N) = (%d,%v), want 0", r, c)
		}
		if errc, c, _ := p.trap(472, fdfd, relFd, 0); !c || errc != ePERM {
			t.Errorf("unlinkat(/dev/fd/N, 0) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(472, fdfd, relFd, 0x80); !c || errc != eNOTDIR {
			t.Errorf("unlinkat(/dev/fd/N, REMOVEDIR) = (%d,%v), want ENOTDIR", errc, c)
		}
		if errc, c, _ := p.trap(473, fdfd, relFd, rxBuf, 64); !c || errc != eINVAL {
			t.Errorf("readlinkat(/dev/fd/N) = (%d,%v), want EINVAL", errc, c)
		}
		if errc, c, _ := p.trap(465, fdfd, relFd, atCwd, otherPath); !c || errc != eXDEV {
			t.Errorf("renameat(/dev/fd/N, other) = (%d,%v), want EXDEV", errc, c)
		}
		if errc, c, _ := p.trap(488, fdfd, relFd, atCwd, otherPath, 0); !c || errc != eXDEV {
			t.Errorf("renameatx_np(/dev/fd/N, other) = (%d,%v), want EXDEV", errc, c)
		}
		if errc, c, _ := p.trap(471, fdfd, relFd, atCwd, otherPath, 0); !c || errc != ePERM {
			t.Errorf("linkat(/dev/fd/N, other) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(474, otherPath, fdfd, relFd); !c || errc != ePERM {
			t.Errorf("symlinkat(x, /dev/fd/N) = (%d,%v), want EPERM", errc, c)
		}
		if errc, c, _ := p.trap(475, fdfd, relFd, 0o755); !c || errc != eEXIST {
			t.Errorf("mkdirat(/dev/fd/N) = (%d,%v), want EEXIST", errc, c)
		}
		if errc, c, _ := p.trap(553, fdfd, relFd, 0o600); !c || errc != eEXIST {
			t.Errorf("mkfifoat(/dev/fd/N) = (%d,%v), want EEXIST", errc, c)
		}
		if errc, c, _ := p.trap(554, fdfd, relFd, syscall.S_IFIFO|0o600, 0); !c || errc != eEXIST {
			t.Errorf("mknodat(/dev/fd/N) = (%d,%v), want EEXIST", errc, c)
		}
		p.trap(6, rwfd)
		p.trap(6, fdfd)

		// 10. issetugid tracks setuid-family credential changes (and stays 0 on no-op)
		if r, c, _ := p.trap(327); c || r != 0 {
			t.Fatalf("initial issetugid = (%d,%v), want 0", r, c)
		}
		uid := p.uid
		p.trap(23, uint64(uid)) // setuid(self) -> no-op
		if r, c, _ := p.trap(327); c || r != 0 {
			t.Errorf("issetugid after no-op setuid = (%d,%v), want 0", r, c)
		}
		// Become root and drop to uid 501 -> sets P_SUGID
		p.setIDs(0, 0, otherIDs{0, 0, 0, 0})
		p.trap(183, 501) // seteuid(501)
		if r, c, _ := p.trap(327); c || r != 1 {
			t.Errorf("issetugid after seteuid(501) = (%d,%v), want 1", r, c)
		}
	})
}
