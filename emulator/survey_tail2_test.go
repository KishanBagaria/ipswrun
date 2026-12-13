package emulator

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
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
		if mtimeSeconds(&st) != past.Unix() {
			t.Errorf("MS_KILLPAGES/MS_DEACTIVATE moved mtime: got %d, want %d", mtimeSeconds(&st), past.Unix())
		}

		// MS_SYNC flushes and advances mtime.
		if r := sysMsync(p, []uint64{mAddr, pageSize, msSync}); r != 0 {
			t.Errorf("msync(MS_SYNC) = %d, want 0", r)
		}
		if err := syscall.Stat(hostPath, &st); err != nil {
			t.Fatalf("stat after MS_SYNC: %v", err)
		}
		if mtimeSeconds(&st) == past.Unix() {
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

		// Root takes another's place for the thread, is it for the calls it then makes, is refused
		// a second over it and what was not measured of such a thread, and goes back.
		if x0, carry, stopped := p.trap(285, 501, 20); stopped != "" || carry || x0 != 0 {
			t.Errorf("root settid(501, 20) = x0:%d carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		if x0, _, _ := p.trap(25); x0 != 501 || p.uid != 0 {
			t.Errorf("geteuid of a thread that took 501's place = %d, the process's own %d; want 501 and 0", x0, p.uid)
		}
		if x0, carry, _ := p.trap(285, 502, 20); !carry || x0 != ePERM {
			t.Errorf("settid over a place taken = x0:%d carry:%v, want EPERM", x0, carry)
		}
		if _, _, stopped := p.trap(23, 501); stopped == "" {
			t.Errorf("setuid by a thread that took another's place did not stop")
		}
		if x0, carry, stopped := p.trap(285, kauthUIDNone, 20); stopped != "" || carry || x0 != 0 {
			t.Errorf("root settid back = x0:%d carry:%v stopped:%q, want 0", x0, carry, stopped)
		}
		if x0, _, _ := p.trap(25); x0 != 0 {
			t.Errorf("geteuid after going back = %d, want 0", x0)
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

		// A daemon is loaded in System (type 1), outside the User domain (type 2).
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

		p.m.cfg.JobByLabel = func(label string) (*Job, bool, error) {
			if label == "idle" {
				return &Job{Label: label}, false, nil
			}
			return nil, false, nil
		}
		rep, ok = send((&xpcDictionary{}).set("type", uint64(1)).set("name", "idle"))
		if !ok || !rep.bool("loaded") {
			t.Fatalf("811 idle daemon: ok=%v rep=%v", ok, rep)
		}
		p.uid = 0
		if _, ok := send((&xpcDictionary{}).set("type", uint64(8)).set("handle", uint64(0)).set("name", "gui")); ok {
			t.Fatal("811 queried the logged-in user's GUI namespace for uid 0")
		}
		p.uid = p.m.user.uid

		// Unmeasured domain/handle combo (e.g. type 7 with nonzero handle) remains unhandled.
		if _, ok := send((&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(1234)).set("name", "com.apple.smbd")); ok {
			t.Errorf("811 unmeasured domain/handle should return unhandled")
		}
	})
}

func TestSandbox15And16(t *testing.T) {
	packU32 := func(b []byte, tag uint16, v uint32) []byte {
		var rec [8]byte
		le.PutUint16(rec[0:2], 1)
		le.PutUint16(rec[2:4], tag)
		le.PutUint32(rec[4:8], v)
		return append(b, rec[:]...)
	}
	packStr := func(b []byte, tag uint16, s string) []byte {
		n := uint32(len(s) + 1)
		rec := make([]byte, 8+align(uint64(n), 8))
		le.PutUint16(rec[0:2], 2)
		le.PutUint16(rec[2:4], tag)
		le.PutUint32(rec[4:8], n)
		copy(rec[8:], s)
		return append(b, rec...)
	}
	packEnd := func(b []byte) []byte { return append(b, make([]byte, 8)...) }

	// macOS behavior (measured natively on macOS 27.2.1).
	t.Run("macOS", func(t *testing.T) {
		p := newProcess(t)
		onMain(func() {
			pol := uint64(dataAddr)
			p.write(pol, append([]byte("Sandbox"), 0))
			if r := sysMacSyscall(p, []uint64{pol, 15, 0}); r != -eNOTSUP {
				t.Errorf("macOS Sandbox 15(NULL) = %d, want -ENOTSUP", r)
			}
			if r := sysMacSyscall(p, []uint64{pol, 16, 0}); r != -eFAULT {
				t.Errorf("macOS Sandbox 16(NULL) = %d, want -EFAULT", r)
			}
			args := uint64(dataAddr + 0x40)
			for _, sub := range []uint64{0, 2, 3, 4} {
				p.write(args, make([]byte, 40))
				p.write(args, le64(sub))
				if r := sysMacSyscall(p, []uint64{pol, 16, args}); r != -eNOTSUP {
					t.Errorf("macOS Sandbox 16(sub=%d) = %d, want -ENOTSUP", sub, r)
				}
			}
			// Subsystem 1: unentitled non-root -> EPERM; root -> stops unimplemented.
			p.write(args, make([]byte, 40))
			p.write(args, le64(1))
			if r := sysMacSyscall(p, []uint64{pol, 16, args}); r != -ePERM {
				t.Errorf("macOS Sandbox 16(sub=1, user) = %d, want -EPERM", r)
			}
			p.uid = 0
			if _, _, stopped := p.trap(number(t, "__mac_syscall"), pol, 16, args); stopped == "" {
				t.Errorf("macOS Sandbox 16(sub=1, root) did not stop as unimplemented")
			}
		})
	})

	// Embedded (iOS) behavior (derived from iOS 27.2.1 com.apple.security.sandbox).
	t.Run("iOS", func(t *testing.T) {
		p := newProcess(t)
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		onMain(func() {
			pol := uint64(dataAddr)
			p.write(pol, append([]byte("Sandbox"), 0))
			args := uint64(dataAddr + 0x40)
			outLenAddr := uint64(dataAddr + 0x100)
			outBufAddr := uint64(dataAddr + 0x200)
			inBufAddr := uint64(dataAddr + 0x1000)

			call16 := func(sub, target, buf, cap, outLen uint64) int64 {
				w := make([]byte, 40)
				le.PutUint64(w[0:], sub)
				le.PutUint64(w[8:], target)
				le.PutUint64(w[16:], buf)
				le.PutUint64(w[24:], cap)
				le.PutUint64(w[32:], outLen)
				p.write(args, w)
				return sysMacSyscall(p, []uint64{pol, 16, args})
			}
			call15 := func(payload []byte) int64 {
				p.write(inBufAddr, payload)
				w := make([]byte, 16)
				le.PutUint64(w[0:], inBufAddr)
				le.PutUint64(w[8:], uint64(len(payload)))
				p.write(args, w)
				return sysMacSyscall(p, []uint64{pol, 15, args})
			}

			// Unentitled caller gets EPERM on Sandbox 15 and Sandbox 16 sub 2 (but target>>32!=0 is EINVAL first).
			if r := sysMacSyscall(p, []uint64{pol, 15, 0}); r != -ePERM {
				t.Errorf("iOS unentitled Sandbox 15 = %d, want -EPERM", r)
			}
			if r := call16(2, 1<<32, outBufAddr, 0x1000, outLenAddr); r != -eINVAL {
				t.Errorf("iOS Sandbox 16 target>>32!=0 = %d, want -EINVAL", r)
			}
			if r := call16(2, 501, outBufAddr, 0x1000, outLenAddr); r != -ePERM {
				t.Errorf("iOS unentitled Sandbox 16 sub 2 = %d, want -EPERM", r)
			}

			// Grant com.apple.private.security.container-manager entitlement.
			p.entitlements = "<plist><dict><key>com.apple.private.security.container-manager</key><true/></dict></plist>"

			// Boot-initialized uid 501 is present; unknown uid 999 -> ESRCH.
			if r := call16(2, 999, outBufAddr, 0x1000, outLenAddr); r != -eSRCH {
				t.Errorf("iOS Sandbox 16 unknown uid = %d, want -ESRCH", r)
			}
			if r := call16(2, 501, outBufAddr, 0x1000, outLenAddr); r != 0 {
				t.Fatalf("iOS Sandbox 16 uid 501 = %d, want 0", r)
			}
			n0 := p.u64(outLenAddr)
			if n0 == 0 || n0%8 != 0 {
				t.Fatalf("iOS Sandbox 16 initial outLen = %d", n0)
			}
			// Size query with bufPtr == 0 or bufCap == 0 returns 0 and writes *outLen; too-small nonzero cap returns ENAMETOOLONG.
			if r := call16(2, 501, 0, 0, outLenAddr); r != 0 || p.u64(outLenAddr) != n0 {
				t.Errorf("iOS Sandbox 16 size query (NULL,0) = %d len=%d, want 0/%d", r, p.u64(outLenAddr), n0)
			}
			if r := call16(2, 501, outBufAddr, 0, outLenAddr); r != 0 || p.u64(outLenAddr) != n0 {
				t.Errorf("iOS Sandbox 16 size query (buf,0) = %d len=%d, want 0/%d", r, p.u64(outLenAddr), n0)
			}
			if r := call16(2, 501, outBufAddr, n0-8, outLenAddr); r != -eNAMETOOLONG || p.u64(outLenAddr) != n0 {
				t.Errorf("iOS Sandbox 16 short cap = %d len=%d, want -ENAMETOOLONG/%d", r, p.u64(outLenAddr), n0)
			}

			// Sandbox 15 validation errors.
			if r := sysMacSyscall(p, []uint64{pol, 15, 0}); r != -eFAULT {
				t.Errorf("iOS Sandbox 15(NULL) = %d, want -EFAULT", r)
			}
			if r := call15(make([]byte, 4)); r != -eINVAL {
				t.Errorf("iOS Sandbox 15(len=4) = %d, want -EINVAL", r)
			}
			if r := call15([]byte{1, 0, 0, 0, 1, 0, 0, 0}); r != -eINVAL { // missing zero sentinel
				t.Errorf("iOS Sandbox 15(no sentinel) = %d, want -EINVAL", r)
			}

			// Sandbox 15: add group container (tag 4/5) and persona data container (tag 18 + 7/8) to uid 501.
			var buf []byte
			buf = packU32(buf, 0, 501)
			buf = packStr(buf, 4, "com.apple.containermanagerd.4")
			buf = packStr(buf, 5, "/var/empty")
			buf = packU32(buf, 18, 1001)
			buf = packStr(buf, 7, "com.example.app")
			buf = packStr(buf, 8, "/private/var/mobile/Containers/Data/App")
			buf = packEnd(buf)
			if r := call15(buf); r != 0 {
				t.Fatalf("iOS Sandbox 15 add items to uid 501 = %d, want 0", r)
			}
			if r := call16(2, 501, outBufAddr, 0x1000, outLenAddr); r != 0 {
				t.Fatalf("iOS Sandbox 16 after Sandbox 15 = %d", r)
			}
			n1 := p.u64(outLenAddr)
			if n1 <= n0 {
				t.Errorf("outLen did not grow after Sandbox 15: before=%d after=%d", n0, n1)
			}
			got := string(p.read(outBufAddr, n1))
			for _, want := range []string{"/private/var/mobile", "com.apple.containermanagerd.4", "/var/empty", "com.example.app"} {
				if !strings.Contains(got, want) {
					t.Errorf("Sandbox 16 packed output missing %q", want)
				}
			}

			// Create uid 502, query all (0xffffffff), then delete uid 502 and verify ESRCH.
			var create []byte
			create = packU32(create, 0, 502)
			create = packStr(create, 2, "/private/var/u502")
			create = packStr(create, 16, "/private/var/u502/tmp")
			create = packU32(create, 17, 0)
			create = packEnd(create)
			if r := call15(create); r != 0 {
				t.Fatalf("iOS Sandbox 15 create uid 502 = %d, want 0", r)
			}
			if r := call16(2, 0xffffffff, outBufAddr, 0x1000, outLenAddr); r != 0 {
				t.Fatalf("iOS Sandbox 16 all users = %d, want 0", r)
			}
			if !strings.Contains(string(p.read(outBufAddr, p.u64(outLenAddr))), "/private/var/u502") {
				t.Errorf("Sandbox 16 all users missing uid 502")
			}
			var del []byte
			del = packU32(del, 0, 502)
			del = packU32(del, 3, 0)
			del = packEnd(del)
			if r := call15(del); r != 0 {
				t.Fatalf("iOS Sandbox 15 delete uid 502 = %d, want 0", r)
			}
			if r := call16(2, 502, outBufAddr, 0x1000, outLenAddr); r != -eSRCH {
				t.Errorf("iOS Sandbox 16 after delete uid 502 = %d, want -ESRCH", r)
			}

			// System container tag 10/11 and system group tag 13/14: rejected for uid 501, accepted
			// for uid 0 and packed back by Sandbox 16 on uid 0.
			var sysBad []byte
			sysBad = packU32(sysBad, 0, 501)
			sysBad = packStr(sysBad, 10, "sys.key")
			sysBad = packStr(sysBad, 11, "/var/root/sys")
			sysBad = packEnd(sysBad)
			if r := call15(sysBad); r != -eINVAL {
				t.Errorf("iOS Sandbox 15 tag 10 on uid 501 = %d, want -EINVAL", r)
			}
			var sysOk []byte
			sysOk = packU32(sysOk, 0, 0)
			sysOk = packStr(sysOk, 10, "sys.key")
			sysOk = packStr(sysOk, 11, "/var/root/sys")
			sysOk = packStr(sysOk, 13, "sys.grp")
			sysOk = packStr(sysOk, 14, "/var/root/grp")
			sysOk = packEnd(sysOk)
			if r := call15(sysOk); r != 0 {
				t.Errorf("iOS Sandbox 15 tag 10/13 on uid 0 = %d, want 0", r)
			}
			if r := call16(2, 0, outBufAddr, 0x1000, outLenAddr); r != 0 {
				t.Fatalf("iOS Sandbox 16 uid 0 = %d, want 0", r)
			}
			got0 := string(p.read(outBufAddr, p.u64(outLenAddr)))
			for _, want := range []string{"/private/var/root", "sys.key", "/var/root/sys", "sys.grp", "/var/root/grp"} {
				if !strings.Contains(got0, want) {
					t.Errorf("Sandbox 16 uid 0 output missing %q", want)
				}
			}

			// Delete + recreate in one buffer must not reuse stale pendingHome/pendingTemp.
			var staleCreate []byte
			staleCreate = packU32(staleCreate, 0, 503)
			staleCreate = packStr(staleCreate, 2, "/private/var/u503")
			staleCreate = packStr(staleCreate, 16, "/private/var/u503/tmp")
			staleCreate = packU32(staleCreate, 17, 0)
			staleCreate = packU32(staleCreate, 3, 0)
			staleCreate = packU32(staleCreate, 17, 0) // missing home/temp after reset -> EINVAL
			staleCreate = packEnd(staleCreate)
			if r := call15(staleCreate); r != -eINVAL {
				t.Errorf("iOS Sandbox 15 stale pending recreate = %d, want -EINVAL", r)
			}

			// Subsystem 4 stops as unimplemented on iOS; unknown subsystem -> ENOTSUP.
			w4 := make([]byte, 40)
			le.PutUint64(w4[0:], 4)
			le.PutUint64(w4[8:], uint64(p.pid))
			le.PutUint64(w4[16:], outBufAddr)
			le.PutUint64(w4[24:], 0x1000)
			le.PutUint64(w4[32:], outLenAddr)
			p.write(args, w4)
			if _, _, stopped := p.trap(number(t, "__mac_syscall"), pol, 16, args); stopped == "" {
				t.Errorf("iOS Sandbox 16 sub 4 did not stop as unimplemented")
			}
			if r := call16(99, 0, outBufAddr, 0x1000, outLenAddr); r != -eNOTSUP {
				t.Errorf("iOS Sandbox 16 sub 99 = %d, want -ENOTSUP", r)
			}
		})
	})
}

// A file is opened by its volume and number by a program of the platform's, and refused one
// that is not; what cannot be found is said as measured (see sysOpenbyidNp).
func TestOpenByID(t *testing.T) {
	p := newProcess(t)
	if err := os.WriteFile(filepath.Join(p.m.cfg.Home, "byid"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "byid-test"})
		if !ok {
			t.Fatal("alloc failed")
		}
		pathAt, statAt, volumeAt, numberAt := base, base+0x400, base+0x800, base+0x810
		p.write(pathAt, str(p.m.user.home+"/byid"))
		if x0, carry, _ := p.trap(number(t, "stat64"), pathAt, statAt); carry {
			t.Fatalf("stat: errno %d", x0)
		}
		st := p.read(statAt, 144)
		p.write(volumeAt, le64(uint64(le.Uint32(st[0:])))) // st_dev, as the volume's id
		p.write(numberAt, st[8:16])                        // st_ino
		const openByID = 479
		if x0, carry, _ := p.trap(openByID, volumeAt, numberAt, 0); !carry || x0 != ePERM {
			t.Fatalf("openbyid_np by a program that is not the platform's = x0:%d carry:%v, want EPERM", x0, carry)
		}
		p.platform = true
		fd, carry, stopped := p.trap(openByID, volumeAt, numberAt, 0)
		if carry || stopped != "" {
			t.Fatalf("openbyid_np = errno %d stopped %q", fd, stopped)
		}
		if f := p.fds[fd]; f == nil || f.base().path != p.m.user.home+"/byid" {
			t.Fatalf("openbyid_np opened %+v, want the file", f)
		}
		p.write(numberAt, le64(dyldInode))
		fd, carry, stopped = p.trap(openByID, volumeAt, numberAt, 0)
		if carry || stopped != "" || p.fds[fd] == nil || p.fds[fd].base().path != guestDyld {
			t.Fatalf("openbyid_np before stat of dyld: fd %d carry %v stopped %q", fd, carry, stopped)
		}
		p.write(numberAt, le64(0x7fffffff12345))
		if x0, carry, _ := p.trap(openByID, volumeAt, numberAt, 0); !carry || x0 != eNOENT {
			t.Fatalf("openbyid_np of a number there is no file of = x0:%d carry:%v, want ENOENT", x0, carry)
		}
		p.write(volumeAt, le64(0x7777))
		if x0, carry, _ := p.trap(openByID, volumeAt, numberAt, 0); !carry || x0 != eNOTSUP {
			t.Fatalf("openbyid_np of a volume there is none of = x0:%d carry:%v, want ENOTSUP", x0, carry)
		}
		if x0, carry, _ := p.trap(openByID, 0, numberAt, 0); !carry || x0 != eFAULT {
			t.Fatalf("openbyid_np with no volume = x0:%d carry:%v, want EFAULT", x0, carry)
		}
	})
}
