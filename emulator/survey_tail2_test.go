package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLocalSocketReuseAddr(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		getReuse := func(fd int64) (int64, uint32, uint32) {
			p.write(dataAddr, le32(0x12345678))
			p.write(dataAddr+8, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, dataAddr, dataAddr + 8})
			return r, p.u32(dataAddr), p.u32(dataAddr + 8)
		}
		setReuse := func(fd int64, val uint32, optlen uint64) int64 {
			p.write(dataAddr+0x20, le32(val))
			p.write(dataAddr+0x24, le32(1))
			return sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, dataAddr + 0x20, optlen})
		}

		for _, sockType := range []uint64{socketStream, socketDatagram} {
			fd := sysSocket(p, []uint64{domainLocal, sockType, 0})
			if fd < 0 {
				t.Fatalf("socket(AF_UNIX, %d) = %d", sockType, fd)
			}
			// Initial value is 0.
			if r, v, l := getReuse(fd); r != 0 || v != 0 || l != 4 {
				t.Errorf("type %d initial getsockopt = (%d, %#x, %d), want (0, 0, 4)", sockType, r, v, l)
			}
			// Set to 1 -> getsockopt returns SO_REUSEADDR (0x4).
			if r := setReuse(fd, 1, 4); r != 0 {
				t.Errorf("type %d setsockopt(1, 4) = %d, want 0", sockType, r)
			}
			if r, v, l := getReuse(fd); r != 0 || v != optionReuse || l != 4 {
				t.Errorf("type %d getsockopt after 1 = (%d, %#x, %d), want (0, 0x4, 4)", sockType, r, v, l)
			}
			// optlen=8 with low32=0, high32=1 clears SO_REUSEADDR (only first 4 bytes read).
			if r := setReuse(fd, 0, 8); r != 0 {
				t.Errorf("type %d setsockopt({0,1}, 8) = %d, want 0", sockType, r)
			}
			if r, v, _ := getReuse(fd); r != 0 || v != 0 {
				t.Errorf("type %d getsockopt after {0,1} len 8 = (%d, %#x), want (0, 0)", sockType, r, v)
			}
			// optlen < 4 -> EINVAL.
			for _, badLen := range []uint64{0, 1, 2, 3} {
				if r := setReuse(fd, 1, badLen); r != -eINVAL {
					t.Errorf("type %d setsockopt(len=%d) = %d, want -EINVAL", sockType, badLen, r)
				}
			}
			// NULL optval: nonzero len -> EFAULT, zero len -> EINVAL.
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 4}); r != -eFAULT {
				t.Errorf("type %d setsockopt(NULL, 4) = %d, want -EFAULT", sockType, r)
			}
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 2}); r != -eFAULT {
				t.Errorf("type %d setsockopt(NULL, 2) = %d, want -EFAULT", sockType, r)
			}
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 0}); r != -eINVAL {
				t.Errorf("type %d setsockopt(NULL, 0) = %d, want -EINVAL", sockType, r)
			}
			// Unmapped non-NULL optval: len=2 -> EINVAL (optlen checked before copyin), len=4 -> EFAULT.
			if x0, carry, stopped := p.trap(number(t, "setsockopt"), uint64(fd), levelSocket, optionReuse, 0xdeadbeef, 2); stopped != "" || !carry || x0 != eINVAL {
				t.Errorf("type %d setsockopt(badptr, 2) = x0:%d carry:%v stopped:%q, want EINVAL", sockType, x0, carry, stopped)
			}
			if x0, carry, stopped := p.trap(number(t, "setsockopt"), uint64(fd), levelSocket, optionReuse, 0xdeadbeef, 4); stopped != "" || !carry || x0 != eFAULT {
				t.Errorf("type %d setsockopt(badptr, 4) = x0:%d carry:%v stopped:%q, want EFAULT", sockType, x0, carry, stopped)
			}
		}

		// Accepted AF_UNIX stream socket inherits SO_REUSEADDR from listener, and
		// binding a second socket to the same path still returns EADDRINUSE.
		srv := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		if r := setReuse(srv, 1, 4); r != 0 {
			t.Fatalf("srv setsockopt(SO_REUSEADDR) = %d", r)
		}
		sa := make([]byte, 106)
		sa[0] = 106
		sa[1] = domainLocal
		sockPath := p.m.user.home + "/reuse.sock"
		copy(sa[2:], sockPath)
		p.write(dataAddr+0x100, sa)
		if r := sysBind(p, []uint64{uint64(srv), dataAddr + 0x100, 106}); r != 0 {
			t.Fatalf("srv bind = %d", r)
		}
		// Second bind with SO_REUSEADDR set still fails with EADDRINUSE.
		dup := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		_ = setReuse(dup, 1, 4)
		if r := sysBind(p, []uint64{uint64(dup), dataAddr + 0x100, 106}); r != -eADDRINUSE {
			t.Errorf("second bind with SO_REUSEADDR = %d, want -EADDRINUSE (%d)", r, -eADDRINUSE)
		}
		if r := sysListen(p, []uint64{uint64(srv), 4}); r != 0 {
			t.Fatalf("srv listen = %d", r)
		}
		cli := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		if r := sysConnect(p, []uint64{uint64(cli), dataAddr + 0x100, 106}); r != 0 {
			t.Fatalf("cli connect = %d", r)
		}
		acc := sysAccept(p, []uint64{uint64(srv), 0, 0})
		if acc < 0 {
			t.Fatalf("srv accept = %d", acc)
		}
		if r, v, _ := getReuse(acc); r != 0 || v != optionReuse {
			t.Errorf("accepted socket SO_REUSEADDR = (%d, %#x), want (0, 0x4)", r, v)
		}
		// Connected socketpair after SHUT_RDWR returns EINVAL.
		if r := sysSocketpair(p, []uint64{domainLocal, socketStream, 0, dataAddr + 0x200}); r != 0 {
			t.Fatalf("socketpair = %d", r)
		}
		sp0, sp1 := int64(p.u32(dataAddr+0x200)), int64(p.u32(dataAddr+0x204))
		if r := setReuse(sp0, 1, 4); r != 0 {
			t.Errorf("sp0 setsockopt = %d, want 0", r)
		}
		if _, v0, _ := getReuse(sp0); v0 != optionReuse {
			t.Errorf("sp0 getsockopt = %#x, want 0x4", v0)
		}
		if _, v1, _ := getReuse(sp1); v1 != 0 {
			t.Errorf("sp1 getsockopt = %#x, want 0", v1)
		}
		if r := sysShutdown(p, []uint64{uint64(sp0), 2}); r != 0 {
			t.Fatalf("shutdown(SHUT_RDWR) = %d", r)
		}
		if r := setReuse(sp0, 1, 4); r != -eINVAL {
			t.Errorf("sp0 setsockopt after SHUT_RDWR = %d, want -EINVAL", r)
		}
	})
}

func TestMsyncFlags(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			msAsync      = 0x0001
			msInvalidate = 0x0002
			msKillPages  = 0x0004
			msDeactivate = 0x0008
			msSync       = 0x0010
		)
		// Create a 1-page file in guest home and map it MAP_SHARED RW.
		hostPath := filepath.Join(p.mounts[0].root.Name(), "msync.bin")
		initBuf := make([]byte, pageSize)
		initBuf[0] = 0x11
		if err := os.WriteFile(hostPath, initBuf, 0o600); err != nil {
			t.Fatalf("writeFile: %v", err)
		}
		// Backdate mtime so we can detect whether msync moves it.
		past := time.Now().Add(-10 * time.Second).Truncate(time.Second)
		if err := os.Chtimes(hostPath, past, past); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
		fd := p.doOpen(p.m.user.home+"/msync.bin", 2 /* O_RDWR */, 0)
		if fd < 0 {
			t.Fatalf("open = %d", fd)
		}
		addr := sysMmap(p, []uint64{0, pageSize, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, uint64(fd), 0})
		if addr < 0 {
			t.Fatalf("mmap MAP_SHARED = %d", addr)
		}
		mAddr := uint64(addr)

		// Dirty through the shared mapping and verify MS_KILLPAGES & MS_DEACTIVATE succeed
		// without advancing mtime or discarding the written byte (measured on macOS 27.2.1).
		p.write(mAddr, []byte{0x55})
		for _, fl := range []uint64{
			msKillPages,
			msDeactivate,
			msKillPages | msDeactivate,
			msKillPages | msAsync,
			msKillPages | msSync,
			msKillPages | msInvalidate,
			msDeactivate | msSync,
		} {
			if r := sysMsync(p, []uint64{mAddr, pageSize, fl}); r != 0 {
				t.Errorf("msync(MAP_SHARED, %#x) = %d, want 0", fl, r)
			}
		}
		if got := p.read(mAddr, 1)[0]; got != 0x55 {
			t.Errorf("mem[0] after MS_KILLPAGES/MS_DEACTIVATE = %#x, want 0x55", got)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(hostPath, &st); err != nil {
			t.Fatalf("stat: %v", err)
		}
		if st.Mtimespec.Sec != past.Unix() {
			t.Errorf("MS_KILLPAGES/MS_DEACTIVATE moved mtime: got %d, want %d", st.Mtimespec.Sec, past.Unix())
		}

		// MS_SYNC flushes and advances mtime.
		if r := sysMsync(p, []uint64{mAddr, pageSize, msSync}); r != 0 {
			t.Errorf("msync(MS_SYNC) = %d, want 0", r)
		}
		if err := syscall.Stat(hostPath, &st); err != nil {
			t.Fatalf("stat after MS_SYNC: %v", err)
		}
		if st.Mtimespec.Sec == past.Unix() {
			t.Errorf("MS_SYNC did not advance mtime")
		}
		gotFile, err := os.ReadFile(hostPath)
		if err != nil || gotFile[0] != 0x55 {
			t.Errorf("file[0] after MS_SYNC = %#x (err %v), want 0x55", gotFile[0], err)
		}

		// All other valid flag combinations (including ignored high bits and upper-32-bit garbage).
		for _, fl := range []uint64{0, msAsync, msInvalidate, msAsync | msInvalidate, msSync | msInvalidate, 0x20, 0x80000000, (uint64(0xdeadbeef) << 32) | msKillPages} {
			if r := sysMsync(p, []uint64{mAddr, pageSize, fl}); r != 0 {
				t.Errorf("msync(flags=%#x) = %d, want 0", fl, r)
			}
		}

		// MS_ASYNC | MS_SYNC -> EINVAL (including with MS_KILLPAGES or unmapped addr).
		for _, fl := range []uint64{msAsync | msSync, msKillPages | msAsync | msSync, 0xffffffff} {
			if r := sysMsync(p, []uint64{mAddr, pageSize, fl}); r != -eINVAL {
				t.Errorf("msync(flags=%#x) = %d, want -EINVAL", fl, r)
			}
		}
		if r := sysMsync(p, []uint64{0, pageSize, msAsync | msSync}); r != -eINVAL {
			t.Errorf("msync(unmapped, MS_ASYNC|MS_SYNC) = %d, want -EINVAL", r)
		}

		// Misaligned, zero length, and addr+len overflow -> EINVAL.
		if r := sysMsync(p, []uint64{mAddr + 1, pageSize, msKillPages}); r != -eINVAL {
			t.Errorf("msync(misaligned) = %d, want -EINVAL", r)
		}
		if r := sysMsync(p, []uint64{mAddr, 0, msKillPages}); r != -eINVAL {
			t.Errorf("msync(len=0) = %d, want -EINVAL", r)
		}
		if r := sysMsync(p, []uint64{mAddr, ^uint64(0), msKillPages}); r != -eINVAL {
			t.Errorf("msync(overflow) = %d, want -EINVAL", r)
		}

		// Unmapped address and hole in range -> ENOMEM.
		if r := sysMsync(p, []uint64{0, pageSize, msKillPages}); r != -eNOMEM {
			t.Errorf("msync(NULL) = %d, want -ENOMEM", r)
		}
		anon := sysMmap(p, []uint64{0, 3 * pageSize, 3, 0x1002 /* MAP_PRIVATE|MAP_ANON */, ^uint64(0), 0})
		if anon < 0 {
			t.Fatalf("mmap anon = %d", anon)
		}
		if r := sysMsync(p, []uint64{uint64(anon), 3 * pageSize, msKillPages}); r != 0 {
			t.Errorf("msync(anon, MS_KILLPAGES) = %d, want 0", r)
		}
		if r := sysMunmap(p, []uint64{uint64(anon) + pageSize, pageSize}); r != 0 {
			t.Fatalf("munmap hole = %d", r)
		}
		if r := sysMsync(p, []uint64{uint64(anon), 3 * pageSize, msKillPages}); r != -eNOMEM {
			t.Errorf("msync(hole, MS_KILLPAGES) = %d, want -ENOMEM", r)
		}
		if r := sysMsync(p, []uint64{uint64(anon), 3 * pageSize, msDeactivate}); r != -eNOMEM {
			t.Errorf("msync(hole, MS_DEACTIVATE) = %d, want -ENOMEM", r)
		}

		// PROT_NONE mapping succeeds with MS_KILLPAGES and MS_DEACTIVATE.
		noneAddr := sysMmap(p, []uint64{0, pageSize, 0 /* PROT_NONE */, 0x1002, ^uint64(0), 0})
		if noneAddr < 0 {
			t.Fatalf("mmap PROT_NONE = %d", noneAddr)
		}
		if r := sysMsync(p, []uint64{uint64(noneAddr), pageSize, msKillPages}); r != 0 {
			t.Errorf("msync(PROT_NONE, MS_KILLPAGES) = %d, want 0", r)
		}
		// msync_nocancel trap with upper-32-bit garbage in flags.
		if x0, carry, stopped := p.trap(number(t, "msync_nocancel"), mAddr, 1, (uint64(0x11111111)<<32)|msKillPages); stopped != "" || carry || x0 != 0 {
			t.Errorf("msync_nocancel(garbage|MS_KILLPAGES) = x0:%#x carry:%v stopped:%q", x0, carry, stopped)
		}
	})
}

func TestSettid(t *testing.T) {
	p := newProcess(t)
	const kauthUIDNone = uint64(^uint32(0) - 100)
	onMain(func() {
		// Non-root (euid 501) always receives EPERM regardless of uid/gid (including KAUTH_UID_NONE,
		// -2 nobody, -1, own uid/gid, root 0, and upper-32-bit garbage).
		for _, tc := range [][2]uint64{
			{kauthUIDNone, kauthUIDNone},
			{0xfffffffe, 0xfffffffe},
			{0xffffffff, 0xffffffff},
			{uint64(p.uid), uint64(p.gid)},
			{0, 0},
			{(uint64(0xdeadbeef) << 32) | kauthUIDNone, 20},
		} {
			if x0, carry, stopped := p.trap(285, tc[0], tc[1]); stopped != "" || !carry || x0 != ePERM {
				t.Errorf("non-root settid(%#x, %#x) = x0:%d carry:%v stopped:%q, want EPERM", tc[0], tc[1], x0, carry, stopped)
			}
		}

		// Root reverting with KAUTH_UID_NONE when UT_SETUID is not set returns EPERM (even with
		// upper-32-bit garbage in x0).
		p.uid = 0
		if x0, carry, stopped := p.trap(285, kauthUIDNone, kauthUIDNone); stopped != "" || !carry || x0 != ePERM {
			t.Errorf("root settid(KAUTH_UID_NONE) = x0:%d carry:%v stopped:%q, want EPERM", x0, carry, stopped)
		}
		if x0, carry, stopped := p.trap(285, (uint64(0x12345678)<<32)|kauthUIDNone, 20); stopped != "" || !carry || x0 != ePERM {
			t.Errorf("root settid(garbage|KAUTH_UID_NONE) = x0:%d carry:%v stopped:%q, want EPERM", x0, carry, stopped)
		}

		// Root attempting to assume a per-thread override identity stops as unimplemented.
		if _, _, stopped := p.trap(285, 501, 20); stopped == "" {
			t.Errorf("root settid(501, 20) did not stop as unimplemented")
		}
		if _, _, stopped := p.trap(285, 0xfffffffe, 0xfffffffe); stopped == "" {
			t.Errorf("root settid(nobody) did not stop as unimplemented")
		}
	})
}

func TestLaunchdServiceEnabled(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		send := func(req *xpcDictionary) (*xpcDictionary, bool) {
			replyPort := p.newReceive()
			body, _ := xpcEncode(req)
			hdr := make([]byte, 24)
			le.PutUint32(hdr[0:], 0x1513)
			le.PutUint32(hdr[4:], uint32(24+len(body)))
			le.PutUint32(hdr[8:], bootstrapPort)
			le.PutUint32(hdr[12:], replyPort.name)
			le.PutUint32(hdr[20:], 0x40000000|routineServiceEnabled)
			raw := append(hdr, body...)
			msg := message{bits: 0x1513, local: replyPort.name, id: 0x40000000 | routineServiceEnabled}
			if !p.m.launchd(p, msg, raw) {
				return nil, false
			}
			repRaw := replyPort.queue[0].data
			_, payload, ok := xpcBody(le.Uint32(repRaw), repRaw)
			if !ok {
				t.Fatalf("invalid reply body")
			}
			dec, err := xpcDecode(payload, nil)
			if err != nil {
				t.Fatalf("xpcDecode: %v", err)
			}
			return dec, true
		}

		// Unknown service in System domain (type 1, handle 0) -> {loaded: false, enabled: true}.
		req := (&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("name", "com.apple.smbd")
		rep, ok := send(req)
		if !ok || rep.uint("error") != 0 || rep.bool("loaded") || !rep.bool("enabled") {
			t.Fatalf("811 unloaded system service: ok=%v rep=%v", ok, rep)
		}

		// Optional default-enabled bool is honored when no disabled override exists.
		reqDef := (&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("name", "com.apple.smbd").set("default-enabled", false)
		rep, ok = send(reqDef)
		if !ok || rep.uint("error") != 0 || rep.bool("loaded") || rep.bool("enabled") {
			t.Fatalf("811 default-enabled=false: ok=%v rep=%v", ok, rep)
		}

		// Empty name string is valid and unloaded.
		rep, ok = send((&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("name", ""))
		if !ok || rep.uint("error") != 0 || rep.bool("loaded") || !rep.bool("enabled") {
			t.Fatalf("811 empty name: ok=%v rep=%v", ok, rep)
		}

		// Missing name -> EINVAL (22).
		rep, ok = send((&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)))
		if !ok || rep.uint("error") != eINVAL {
			t.Fatalf("811 missing name: ok=%v rep=%v, want error 22", ok, rep)
		}

		// Invalid domain type -> 125; non-root user domain handle 0 -> EPERM (1).
		rep, ok = send((&xpcDictionary{}).set("type", uint64(99)).set("handle", uint64(0)).set("name", "com.apple.smbd"))
		if !ok || rep.uint("error") != 125 {
			t.Fatalf("811 bad domain type: ok=%v rep=%v, want error 125", ok, rep)
		}
		rep, ok = send((&xpcDictionary{}).set("type", uint64(2)).set("handle", uint64(0)).set("name", "com.apple.smbd"))
		if !ok || rep.uint("error") != ePERM {
			t.Fatalf("811 non-root user domain handle 0: ok=%v rep=%v, want error 1", ok, rep)
		}

		// User domain (type 2) with caller's uid, and target domain (type 7, handle 0) succeed.
		rep, ok = send((&xpcDictionary{}).set("type", uint64(2)).set("handle", uint64(p.uid)).set("name", "com.apple.test.agent"))
		if !ok || rep.uint("error") != 0 || rep.bool("loaded") || !rep.bool("enabled") {
			t.Fatalf("811 user domain unloaded: ok=%v rep=%v", ok, rep)
		}
		rep, ok = send((&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("name", "com.apple.test.agent"))
		if !ok || rep.uint("error") != 0 || rep.bool("loaded") || !rep.bool("enabled") {
			t.Fatalf("811 target domain unloaded: ok=%v rep=%v", ok, rep)
		}

		// A loaded daemon job reports loaded=true in System (type 1) and target (type 7),
		// but loaded=false in User domain (type 2).
		daemon := &Process{plist: &Job{Label: "com.apple.logd", Agent: false}}
		p.m.procs = append(p.m.procs, daemon)
		defer func() { p.m.procs = p.m.procs[:len(p.m.procs)-1] }()
		rep, ok = send((&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("name", "com.apple.logd"))
		if !ok || !rep.bool("loaded") || !rep.bool("enabled") {
			t.Fatalf("811 loaded daemon in System: ok=%v rep=%v", ok, rep)
		}
		rep, ok = send((&xpcDictionary{}).set("type", uint64(2)).set("handle", uint64(p.uid)).set("name", "com.apple.logd"))
		if !ok || rep.bool("loaded") {
			t.Fatalf("811 daemon queried in User domain should be unloaded: ok=%v rep=%v", ok, rep)
		}

		// Unmeasured domain/handle combo (e.g. type 7 with nonzero handle) remains unhandled.
		if _, ok := send((&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(1234)).set("name", "com.apple.smbd")); ok {
			t.Errorf("811 unmeasured domain/handle should return unhandled")
		}
	})
}
