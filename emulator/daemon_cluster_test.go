package emulator

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxCheck0x13AndExtension0x10(t *testing.T) {
	p := newProcess(t)
	file := filepath.Join(p.m.cfg.Home, "sample.txt")
	if err := os.WriteFile(file, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	guestPath := p.m.user.home + "/sample.txt"

	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "test-sb"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		outAddr := base
		opAddr := base + 0x100
		badOpAddr := base + 0x140
		argAddr := base + 0x180
		reqAddr := base + 0x200
		p.write(opAddr, str("mach-lookup"))
		p.write(badOpAddr, str("no-such-operation"))
		p.write(argAddr, str("com.apple.test"))

		callCheck := func(op, arg, flags uint64) (int64, uint64) {
			p.write(outAddr, le64(99))
			w := make([]byte, 48)
			le.PutUint64(w[0:], outAddr)
			le.PutUint64(w[8:], uint64(p.pid))
			le.PutUint64(w[16:], op)
			le.PutUint64(w[24:], 0x13)
			le.PutUint64(w[32:], arg)
			le.PutUint64(w[40:], flags)
			p.write(reqAddr, w)
			r := p.sandboxCheck([]uint64{0, 2, reqAddr})
			return r, p.u64(outAddr)
		}

		if r, out := callCheck(opAddr, argAddr, 0); r != 0 || out != 0 {
			t.Errorf("sandboxCheck 0x13 flags=0 = (%d, %d), want (0, 0)", r, out)
			return
		}
		if r, out := callCheck(opAddr, argAddr, 1); r != 0 || out != 0 {
			t.Errorf("sandboxCheck 0x13 flags=1 = (%d, %d), want (0, 0)", r, out)
			return
		}
		if r, out := callCheck(0, 0, 0); r != 0 || out != 0 {
			t.Errorf("sandboxCheck 0x13 op=0 = (%d, %d), want (0, 0)", r, out)
			return
		}
		if r, _ := callCheck(opAddr, 0, 0); r != -eINVAL {
			t.Errorf("sandboxCheck 0x13 arg=0 = %d, want %d", r, -eINVAL)
			return
		}
		if r, _ := callCheck(badOpAddr, argAddr, 0); r != -eINVAL {
			t.Errorf("sandboxCheck 0x13 invalid op = %d, want %d", r, -eINVAL)
			return
		}

		// Sandbox extension flags=0x10 must match flags=0 token byte-for-byte.
		classAddr := base + 0x300
		pathAddr := base + 0x380
		buf0Addr := base + 0x400
		buf10Addr := base + 0x800
		issueAddr := base + 0xC00
		p.write(classAddr, str("com.apple.app-sandbox.read"))
		p.write(pathAddr, str(guestPath))

		issue := func(flags, dst uint64) int64 {
			w := make([]byte, 56)
			le.PutUint64(w[0:], classAddr)
			le.PutUint64(w[8:], 0) // file extension
			le.PutUint64(w[16:], pathAddr)
			le.PutUint64(w[24:], flags)
			le.PutUint64(w[32:], dst)
			p.write(issueAddr, w)
			return p.sandboxIssue([]uint64{0, 5, issueAddr})
		}
		if r := issue(0, buf0Addr); r != 0 {
			t.Errorf("sandboxIssue flags=0 = %d, want 0", r)
			return
		}
		if r := issue(0x10, buf10Addr); r != 0 {
			t.Errorf("sandboxIssue flags=0x10 = %d, want 0", r)
			return
		}
		t0, t10 := p.cstr(buf0Addr), p.cstr(buf10Addr)
		if t0 == "" || t0 != t10 {
			t.Errorf("sandboxIssue tokens differ:\n  flags=0:    %q\n  flags=0x10: %q", t0, t10)
		}

		// The flag 0x4000 is said in a token for a process by its audit token, but not with the
		// storage class left out, and is EINVAL of one for the caller (macOS 27.2).
		issueTo := func(flags, dst uint64) int64 {
			w := make([]byte, 56)
			le.PutUint64(w[0:], classAddr)
			le.PutUint64(w[16:], pathAddr)
			le.PutUint64(w[24:], flags)
			le.PutUint64(w[32:], dst)
			le.PutUint64(w[40:], uint64(p.pid))
			le.PutUint64(w[48:], uint64(p.version))
			p.write(issueAddr, w)
			return p.sandboxIssue([]uint64{0, 5, issueAddr})
		}
		if r := issue(saidFlag, buf0Addr); r != -eINVAL {
			t.Errorf("sandboxIssue flags=0x4000 for the caller = %d, want %d", r, -eINVAL)
		}
		for _, c := range []struct {
			flags uint64
			said  string
		}{{toProcess | saidFlag, ";00034000;"}, {toProcess | saidFlag | noStorageClass, ";00030000;"}} {
			if r := issueTo(c.flags, buf0Addr); r != 0 || !strings.Contains(p.cstr(buf0Addr), c.said) {
				t.Errorf("sandboxIssue flags=%#x = %d, %q, want 0 and a token with %s", c.flags, r, p.cstr(buf0Addr), c.said)
			}
		}
	})
}

func TestProcRlimitControlKinds3And4(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		self := uint64(p.pid)
		minusOne := ^uint64(0)

		// Kind 3 (RLIMIT_THREAD_CPULIMITS): (ms_refill<<8)|pct, pid must be -1.
		cases3 := []struct {
			name string
			pid  uint64
			arg  uint64
			want int64
		}{
			{"valid 50ms 90%", minusOne, (50 << 8) | 90, 0},
			{"valid 50ms 99%", minusOne, (50 << 8) | 99, 0},
			{"hi32 ignored", minusOne, (1 << 32) | (50 << 8) | 50, 0},
			{"self pid rejected", self, (50 << 8) | 90, -eINVAL},
			{"launchd non-root", 1, (50 << 8) | 90, -eACCES},
			{"unknown pid", 99999, (50 << 8) | 90, -eSRCH},
			{"zero arg", minusOne, 0, -eINVAL},
			{"zero pct", minusOne, 100 << 8, -eINVAL},
			{"zero refill", minusOne, 50, -eINVAL},
			{"pct 100", minusOne, (50 << 8) | 100, -eINVAL},
		}
		for _, tc := range cases3 {
			if got := sysProcRlimitControl(p, []uint64{tc.pid, 3, tc.arg}); got != tc.want {
				t.Errorf("kind=3 %s = %d, want %d", tc.name, got, tc.want)
			}
		}

		// Kind 4 (RLIMIT_FOOTPRINT_INTERVAL): bit 0 (FOOTPRINT_INTERVAL_RESET) required.
		cases4 := []struct {
			name string
			pid  uint64
			arg  uint64
			want int64
		}{
			{"pid=-1 reset", minusOne, 1, 0},
			{"pid=self reset", self, 1, 0},
			{"extra bits with reset", minusOne, 5, 0},
			{"hi32 ignored", minusOne, (1 << 32) | 1, 0},
			{"flags=0", minusOne, 0, -eINVAL},
			{"flags=2", minusOne, 2, -eINVAL},
			{"launchd non-root", 1, 1, -eACCES},
			{"unknown pid", 99999, 1, -eSRCH},
		}
		for _, tc := range cases4 {
			if got := sysProcRlimitControl(p, []uint64{tc.pid, 4, tc.arg}); got != tc.want {
				t.Errorf("kind=4 %s = %d, want %d", tc.name, got, tc.want)
			}
		}
	})
}

func TestAccessExtended(t *testing.T) {
	p := newProcess(t)
	home := p.m.cfg.Home
	rwHost := filepath.Join(home, "rw.txt")
	roHost := filepath.Join(home, "ro.txt")
	closedDir := filepath.Join(home, "closed")
	if err := os.WriteFile(rwHost, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roHost, []byte("b"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(closedDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closedDir, 0o755) })

	rwGuest := p.m.user.home + "/rw.txt"
	roGuest := p.m.user.home + "/ro.txt"
	missGuest := p.m.user.home + "/missing.txt"
	closedGuest := p.m.user.home + "/closed/sub"
	p.system = func(path string) (SystemFile, error) {
		if path == "/sysdir" {
			return SystemFile{Dir: true, Inode: &Inode{Mode: 0o040755, Flags: 0x80000}}, nil
		}
		return SystemFile{}, nil
	}

	onMain(func() {
		base, ok := p.alloc(0x8000, allocation{name: "test-accessx"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		inAddr := base
		resAddr := base + 0x5000

		type req struct {
			path  string // empty string reuses previous
			flags uint32
		}
		run := func(reqs []req, uid uint64) (int64, []uint32) {
			descBytes := len(reqs) * 16
			var buf []byte
			buf = append(buf, make([]byte, descBytes)...)
			for i, rq := range reqs {
				var off uint32
				if rq.path != "" {
					off = uint32(len(buf))
					buf = append(buf, []byte(rq.path)...)
					buf = append(buf, 0)
				}
				le.PutUint32(buf[i*16:], off)
				le.PutUint32(buf[i*16+4:], rq.flags)
			}
			p.write(inAddr, buf)
			sentinel := make([]byte, len(reqs)*4)
			for i := range reqs {
				le.PutUint32(sentinel[i*4:], 999)
			}
			p.write(resAddr, sentinel)
			r := sysAccessExtended(p, []uint64{inAddr, uint64(len(buf)), resAddr, uid})
			raw := p.read(resAddr, uint64(len(reqs)*4))
			out := make([]uint32, len(reqs))
			for i := range reqs {
				out[i] = le.Uint32(raw[i*4:])
			}
			return r, out
		}

		// Batch: rw (R|W, reuse prev X, reuse prev _CHOWN_OK), blocked dir, ro (_WRITE_OK), missing (F_OK), rw (_DELETE_OK|_WATTR_OK).
		const (
			extWrite  = 1 << 10
			extDelete = 1 << 12
			extWAttr  = 1 << 16
			extChown  = 1 << 21
		)
		r, out := run([]req{
			{rwGuest, 6},                    // R_OK|W_OK -> 0
			{"", 1},                         // reuse rwGuest, X_OK -> EACCES
			{"", extChown},                  // reuse rwGuest, _CHOWN_OK -> EACCES
			{closedGuest, 0},                // behind 0000 dir -> EACCES (must not leak p.blocked!)
			{roGuest, extWrite},             // ro file _WRITE_OK -> EACCES
			{missGuest, 0},                  // missing -> ENOENT
			{rwGuest, extDelete | extWAttr}, // owned writable -> 0
			{"/sysdir", 2},                  // restricted system volume POSIX W_OK -> EPERM
			{"/sysdir", extWrite},           // system volume _WRITE_OK -> EROFS
			{"/sysdir", extChown},           // system volume _CHOWN_OK -> EROFS (checked before non-root EACCES)
		}, 0) // non-root uid=0 is ignored
		want := []uint32{0, eACCES, eACCES, eACCES, eACCES, eNOENT, 0, ePERM, eROFS, eROFS}
		if r != 0 {
			t.Errorf("sysAccessExtended batch = %d, want 0", r)
			return
		}
		for i, w := range want {
			if out[i] != w {
				t.Errorf("batch result[%d] = %d, want %d", i, out[i], w)
			}
		}

		// Error cases: size limits, descriptor count limit, invalid offsets, empty path.
		if r := sysAccessExtended(p, []uint64{inAddr, 0, resAddr, ^uint64(0)}); r != -eINVAL {
			t.Errorf("size=0 = %d, want %d", r, -eINVAL)
		}
		if r := sysAccessExtended(p, []uint64{inAddr, 15, resAddr, ^uint64(0)}); r != -eINVAL {
			t.Errorf("size=15 = %d, want %d", r, -eINVAL)
		}
		if r := sysAccessExtended(p, []uint64{inAddr, 16385, resAddr, ^uint64(0)}); r != -eNOMEM {
			t.Errorf("size=16385 = %d, want %d", r, -eNOMEM)
		}
		// 101 descriptors -> ENOMEM.
		reqs101 := make([]req, 101)
		reqs101[0] = req{rwGuest, 0}
		if r, _ := run(reqs101, ^uint64(0)); r != -eNOMEM {
			t.Errorf("101 descriptors = %d, want %d", r, -eNOMEM)
		}
		// Empty path string -> EINVAL and results untouched.
		emptyBuf := make([]byte, 17)
		le.PutUint32(emptyBuf[0:], 16)
		p.write(inAddr, emptyBuf)
		p.write(resAddr, le32(777))
		if r := sysAccessExtended(p, []uint64{inAddr, 17, resAddr, ^uint64(0)}); r != -eINVAL || p.u32(resAddr) != 777 {
			t.Errorf("empty path = (%d, res=%d), want (%d, 777)", r, p.u32(resAddr), -eINVAL)
		}
	})
}

func TestUDPExtraOptionsAndCmsgs(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "test-udp-extra"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		valAddr := base
		lenAddr := base + 0x40
		saAddr := base + 0x80
		mreqAddr := base + 0x100
		dataAddr := base + 0x200
		iovAddr := base + 0x300
		cmsgAddr := base + 0x400
		msgAddr := base + 0x800

		s4 := p.udpSocket(false, []uint64{domainInternet, socketDatagram, 17})
		tx4 := p.udpSocket(false, []uint64{domainInternet, socketDatagram, 17})
		s6 := p.udpSocket(true, []uint64{domainSix, socketDatagram, 17})
		tx6 := p.udpSocket(true, []uint64{domainSix, socketDatagram, 17})
		if s4 < 0 || tx4 < 0 || s6 < 0 || tx6 < 0 {
			t.Errorf("udpSocket failed: %d %d %d %d", s4, tx4, s6, tx6)
			return
		}

		setU32 := func(fd int64, level, opt uint64, v uint32) int64 {
			p.write(valAddr, le32(v))
			return sysSetsockopt(p, []uint64{uint64(fd), level, opt, valAddr, 4})
		}
		getU32 := func(fd int64, level, opt uint64) (int64, uint32) {
			p.write(valAddr, le32(0xdeadbeef))
			p.write(lenAddr, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(fd), level, opt, valAddr, lenAddr})
			return r, p.u32(valAddr)
		}

		// Bitmask options SO_NOWAKEFROMSLEEP (0x10000) and SO_TIMESTAMP_CONTINUOUS (0x40000).
		for _, opt := range []uint64{0x10000, 0x40000} {
			if r := setU32(s6, levelSocket, opt, 1); r != 0 {
				t.Errorf("set SOL_SOCKET %#x = %d, want 0", opt, r)
			}
			if r, v := getU32(s6, levelSocket, opt); r != 0 || uint64(v) != opt {
				t.Errorf("get SOL_SOCKET %#x = (%d, %#x), want (0, %#x)", opt, r, v, opt)
			}
			if r := setU32(s6, levelSocket, opt, 0); r != 0 {
				t.Errorf("clear SOL_SOCKET %#x = %d, want 0", opt, r)
			}
			if r, v := getU32(s6, levelSocket, opt); r != 0 || v != 0 {
				t.Errorf("get cleared SOL_SOCKET %#x = (%d, %#x), want (0, 0)", opt, r, v)
			}
		}

		// SO_DELEGATED_UUID (0x1108): 16B -> EACCES non-root, NULL/16B -> EFAULT, 4B -> EINVAL, getsockopt -> ENOPROTOOPT.
		if r := sysSetsockopt(p, []uint64{uint64(s4), levelSocket, 0x1108, mreqAddr, 16}); r != -eACCES {
			t.Errorf("SO_DELEGATED_UUID set(16) = %d, want %d", r, -eACCES)
		}
		if r := p.call(handler{5, sysSetsockopt}, []uint64{uint64(s4), levelSocket, 0x1108, 0, 16}, -eFAULT); r != -eFAULT {
			t.Errorf("SO_DELEGATED_UUID set(NULL, 16) = %d, want %d", r, -eFAULT)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s4), levelSocket, 0x1108, mreqAddr, 4}); r != -eINVAL {
			t.Errorf("SO_DELEGATED_UUID set(4) = %d, want %d", r, -eINVAL)
		}
		p.write(lenAddr, le32(16))
		if r := sysGetsockopt(p, []uint64{uint64(s4), levelSocket, 0x1108, mreqAddr, lenAddr}); r != -eNOPROTOOPT {
			t.Errorf("SO_DELEGATED_UUID get = %d, want %d", r, -eNOPROTOOPT)
		}

		// IPV6_JOIN_GROUP / IPV6_LEAVE_GROUP (41, 12/13).
		mreq := make([]byte, 20)
		mreq[0], mreq[1], mreq[14], mreq[15] = 0xff, 0x02, 0x02, 0x02 // ff02::202
		le.PutUint32(mreq[16:], 0)                                    // if=0 -> EADDRNOTAVAIL
		p.write(mreqAddr, mreq)
		if r := sysSetsockopt(p, []uint64{uint64(s6), levelSix, 12, mreqAddr, 20}); r != -eADDRNOTAVAIL {
			t.Errorf("IPV6_JOIN_GROUP if=0 = %d, want %d", r, -eADDRNOTAVAIL)
		}
		le.PutUint32(mreq[16:], 1) // lo0
		p.write(mreqAddr, mreq)
		if r := sysSetsockopt(p, []uint64{uint64(s6), levelSix, 12, mreqAddr, 20}); r != 0 {
			t.Errorf("IPV6_JOIN_GROUP if=1 = %d, want 0", r)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s6), levelSix, 12, mreqAddr, 20}); r != -eADDRINUSE {
			t.Errorf("duplicate IPV6_JOIN_GROUP = %d, want %d", r, -eADDRINUSE)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s6), levelSix, 13, mreqAddr, 20}); r != 0 {
			t.Errorf("IPV6_LEAVE_GROUP = %d, want 0", r)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s6), levelSix, 13, mreqAddr, 20}); r != -eADDRNOTAVAIL {
			t.Errorf("second IPV6_LEAVE_GROUP = %d, want %d", r, -eADDRNOTAVAIL)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s4), levelSix, 12, mreqAddr, 20}); r != -eINVAL {
			t.Errorf("IPV6_JOIN_GROUP on v4 = %d, want %d", r, -eINVAL)
		}
		p.write(lenAddr, le32(20))
		if r := sysGetsockopt(p, []uint64{uint64(s6), levelSix, 12, mreqAddr, lenAddr}); r != -eNOPROTOOPT {
			t.Errorf("IPV6_JOIN_GROUP get on v6 = %d, want %d", r, -eNOPROTOOPT)
		}

		// Cross-family EINVAL for IP_RECVDSTADDR (7), IP_RECVIF (20), IP_RECVTTL (24), IPV6_RECVHOPLIMIT (37).
		for _, opt := range []uint64{7, 20, 24} {
			if r := setU32(s6, 0, opt, 1); r != -eINVAL {
				t.Errorf("v4 opt %d set on v6 = %d, want %d", opt, r, -eINVAL)
			}
			if r, _ := getU32(s6, 0, opt); r != -eINVAL {
				t.Errorf("v4 opt %d get on v6 = %d, want %d", opt, r, -eINVAL)
			}
		}
		if r := setU32(s4, levelSix, 37, 1); r != -eINVAL {
			t.Errorf("IPV6_RECVHOPLIMIT set on v4 = %d, want %d", r, -eINVAL)
		}
		if r, _ := getU32(s4, levelSix, 37); r != -eINVAL {
			t.Errorf("IPV6_RECVHOPLIMIT get on v4 = %d, want %d", r, -eINVAL)
		}

		// IPv4 recvmsg cmsg check: SO_TIMESTAMP_CONTINUOUS + IP_RECVDSTADDR + IP_RECVIF + IP_RECVTTL + IP_RECVTOS.
		sa4 := make([]byte, 16)
		sa4[0], sa4[1], sa4[4], sa4[7] = 16, domainInternet, 127, 1
		p.write(saAddr, sa4)
		if r := sysBind(p, []uint64{uint64(s4), saAddr, 16}); r != 0 {
			t.Errorf("bind v4 = %d, want 0", r)
			return
		}
		p.write(lenAddr, le32(16))
		sysGetsockname(p, []uint64{uint64(s4), saAddr, lenAddr})

		setU32(s4, levelSocket, 0x40000, 1)
		setU32(s4, 0, 7, 2)
		setU32(s4, 0, 20, 2)
		setU32(s4, 0, 24, 2)
		setU32(s4, 0, 27, 1)
		setU32(tx4, 0, 4, 42) // IP_TTL = 42

		for _, opt := range []uint64{7, 20, 24} {
			if r, v := getU32(s4, 0, opt); r != 0 || v != 1 {
				t.Errorf("v4 opt %d get after set(2) = (%d, %d), want (0, 1)", opt, r, v)
			}
		}

		p.write(dataAddr, []byte("hi"))
		if r := sysSendto(p, []uint64{uint64(tx4), dataAddr, 2, 0, saAddr, 16}); r != 2 {
			t.Errorf("sendto v4 = %d, want 2", r)
			return
		}
		// Prepare msghdr for recvmsg
		p.write(iovAddr, append(le64(dataAddr+32), le64(16)...))
		mh := make([]byte, 48)
		le.PutUint64(mh[16:], iovAddr)
		le.PutUint32(mh[24:], 1)
		le.PutUint64(mh[32:], cmsgAddr)
		le.PutUint32(mh[40:], 256)
		p.write(msgAddr, mh)
		if r := sysRecvmsg(p, []uint64{uint64(s4), msgAddr, 0}); r != 2 {
			t.Errorf("recvmsg v4 = %d, want 2", r)
			return
		}
		clen := p.u32(msgAddr + 40)
		// 20 (SO_TIMESTAMP_CONTINUOUS) + 16 (IP_RECVDSTADDR) + 32 (IP_RECVIF) + 16 (IP_RECVTTL padded) + 16 (IP_RECVTOS padded) = 100
		if clen != 100 {
			t.Errorf("v4 controllen = %d, want 100", clen)
			return
		}
		cb := p.read(cmsgAddr, uint64(clen))
		// Check each cmsg header and payload
		if binary.LittleEndian.Uint32(cb[0:]) != 20 || binary.LittleEndian.Uint32(cb[4:]) != levelSocket || binary.LittleEndian.Uint32(cb[8:]) != 7 {
			t.Errorf("cmsg[0] SO_TIMESTAMP_CONTINUOUS header = %x", cb[:12])
		}
		if binary.LittleEndian.Uint32(cb[20:]) != 16 || binary.LittleEndian.Uint32(cb[24:]) != 0 || binary.LittleEndian.Uint32(cb[28:]) != 7 || !bytes.Equal(cb[32:36], []byte{127, 0, 0, 1}) {
			t.Errorf("cmsg[1] IP_RECVDSTADDR = %x", cb[20:36])
		}
		if binary.LittleEndian.Uint32(cb[36:]) != 32 || binary.LittleEndian.Uint32(cb[40:]) != 0 || binary.LittleEndian.Uint32(cb[44:]) != 20 || string(cb[56:59]) != "lo0" {
			t.Errorf("cmsg[2] IP_RECVIF = %x", cb[36:68])
		}
		if binary.LittleEndian.Uint32(cb[68:]) != 13 || binary.LittleEndian.Uint32(cb[72:]) != 0 || binary.LittleEndian.Uint32(cb[76:]) != 24 || cb[80] != 42 {
			t.Errorf("cmsg[3] IP_RECVTTL = %x", cb[68:84])
		}
		if binary.LittleEndian.Uint32(cb[84:]) != 13 || binary.LittleEndian.Uint32(cb[88:]) != 0 || binary.LittleEndian.Uint32(cb[92:]) != 27 {
			t.Errorf("cmsg[4] IP_RECVTOS = %x", cb[84:100])
		}

		// As measured after poll in udpflags.c, disabling continuous timestamps
		// leaves the timestamp already queued with this datagram.
		setU32(s4, 0, 7, 0)
		setU32(s4, 0, 20, 0)
		setU32(s4, 0, 24, 0)
		setU32(s4, 0, 27, 0)
		sysSendto(p, []uint64{uint64(tx4), dataAddr, 2, 0, saAddr, 16})
		setU32(s4, levelSocket, 0x40000, 0)
		p.write(msgAddr, mh)
		if r := sysRecvmsg(p, []uint64{uint64(s4), msgAddr, 0}); r != 2 || p.u32(msgAddr+40) != 20 {
			t.Errorf("disabled SO_TIMESTAMP_CONTINUOUS recvmsg = (%d, controllen=%d), want (2, 20)", r, p.u32(msgAddr+40))
		}

		// IPv6 recvmsg with IPV6_RECVPKTINFO + IPV6_RECVHOPLIMIT + IPV6_RECVTCLASS.
		sa6 := make([]byte, 28)
		sa6[0], sa6[1], sa6[23] = 28, domainSix, 1
		p.write(saAddr, sa6)
		if r := sysBind(p, []uint64{uint64(s6), saAddr, 28}); r != 0 {
			t.Errorf("bind v6 = %d, want 0", r)
			return
		}
		p.write(lenAddr, le32(28))
		sysGetsockname(p, []uint64{uint64(s6), saAddr, lenAddr})
		setU32(s6, levelSix, 61, 1) // IPV6_RECVPKTINFO
		setU32(s6, levelSix, 37, 2) // IPV6_RECVHOPLIMIT
		setU32(s6, levelSix, 35, 1) // IPV6_RECVTCLASS
		setU32(tx6, levelSix, 4, 42)
		if r := sysSendto(p, []uint64{uint64(tx6), dataAddr, 2, 0, saAddr, 28}); r != 2 {
			t.Errorf("sendto v6 = %d, want 2", r)
			return
		}
		p.write(msgAddr, mh)
		if r := sysRecvmsg(p, []uint64{uint64(s6), msgAddr, 0}); r != 2 {
			t.Errorf("recvmsg v6 = %d, want 2", r)
			return
		}
		clen6 := p.u32(msgAddr + 40)
		if clen6 != 64 {
			t.Errorf("v6 controllen = %d, want 64", clen6)
			return
		}
		cb6 := p.read(cmsgAddr, 64)
		if binary.LittleEndian.Uint32(cb6[32:]) != 16 || binary.LittleEndian.Uint32(cb6[36:]) != levelSix || binary.LittleEndian.Uint32(cb6[40:]) != 47 || binary.LittleEndian.Uint32(cb6[44:]) != 42 {
			t.Errorf("v6 cmsg[1] IPV6_HOPLIMIT = %x", cb6[32:48])
		}
	})
}

func TestUDPMulticastOptionsAndDualStackBinds(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "test-mcast-dual"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		valAddr := base
		lenAddr := base + 0x40
		mreqAddr := base + 0x80
		sa4Addr := base + 0x100
		sa6Addr := base + 0x140

		s4 := p.udpSocket(false, []uint64{domainInternet, socketDatagram, 17})
		s6 := p.udpSocket(true, []uint64{domainSix, socketDatagram, 17})
		setU32 := func(fd int64, level, opt uint64, v uint32) int64 {
			p.write(valAddr, le32(v))
			return sysSetsockopt(p, []uint64{uint64(fd), level, opt, valAddr, 4})
		}
		getU32 := func(fd int64, level, opt uint64) (int64, uint32) {
			p.write(valAddr, le32(0xdeadbeef))
			p.write(lenAddr, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(fd), level, opt, valAddr, lenAddr})
			return r, p.u32(valAddr)
		}

		// IP_MULTICAST_TTL: default 1, accepts 1-byte and 4-byte, 0..255 valid.
		if r, v := getU32(s4, 0, optionIPMulticastTTL); r != 0 || v != 1 {
			t.Errorf("IP_MULTICAST_TTL default = (%d, %d), want (0, 1)", r, v)
		}
		p.write(valAddr, []byte{42})
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPMulticastTTL, valAddr, 1}); r != 0 {
			t.Errorf("IP_MULTICAST_TTL set(42, 1B) = %d, want 0", r)
		}
		for _, req := range []uint32{0, 1, 2, 3, 4, 5} {
			p.write(valAddr, []byte{0xaa, 0xaa, 0xaa, 0xaa})
			p.write(lenAddr, le32(req))
			r := sysGetsockopt(p, []uint64{uint64(s4), 0, optionIPMulticastTTL, valAddr, lenAddr})
			wantLen := min(req, 4)
			got := p.read(valAddr, 4)
			if r != 0 || p.u32(lenAddr) != wantLen || (wantLen >= 1 && got[0] != 42) || (wantLen >= 2 && got[1] != 0) {
				t.Errorf("IP_MULTICAST_TTL get(req=%d) = (r=%d, len=%d, bytes=%x)", req, r, p.u32(lenAddr), got)
			}
		}
		if r := setU32(s4, 0, optionIPMulticastTTL, 256); r != -eINVAL {
			t.Errorf("IP_MULTICAST_TTL set(256) = %d, want %d", r, -eINVAL)
		}
		if r := setU32(s6, 0, optionIPMulticastTTL, 1); r != -eINVAL {
			t.Errorf("IP_MULTICAST_TTL on v6 = %d, want %d", r, -eINVAL)
		}

		// IP_MULTICAST_LOOP: default 1, 1-byte or 4-byte, normalized to 0/1.
		if r, v := getU32(s4, 0, optionIPMulticastLoop); r != 0 || v != 1 {
			t.Errorf("IP_MULTICAST_LOOP default = (%d, %d), want (0, 1)", r, v)
		}
		if r := setU32(s4, 0, optionIPMulticastLoop, 2); r != 0 {
			t.Errorf("IP_MULTICAST_LOOP set(2) = %d, want 0", r)
		}
		if r, v := getU32(s4, 0, optionIPMulticastLoop); r != 0 || v != 1 {
			t.Errorf("IP_MULTICAST_LOOP after set(2) = (%d, %d), want (0, 1)", r, v)
		}

		// IP_MULTICAST_IF: default 0, 127.0.0.1 ok, 8.8.8.8 -> EADDRNOTAVAIL.
		p.write(valAddr, []byte{127, 0, 0, 1})
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPMulticastIf, valAddr, 4}); r != 0 {
			t.Errorf("IP_MULTICAST_IF(127.0.0.1) = %d, want 0", r)
		}
		p.write(valAddr, []byte{8, 8, 8, 8})
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPMulticastIf, valAddr, 4}); r != -eADDRNOTAVAIL {
			t.Errorf("IP_MULTICAST_IF(8.8.8.8) = %d, want %d", r, -eADDRNOTAVAIL)
		}

		// IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP.
		p.write(mreqAddr, []byte{224, 0, 0, 251, 127, 0, 0, 1})
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPAddMembership, mreqAddr, 8}); r != 0 {
			t.Errorf("IP_ADD_MEMBERSHIP = %d, want 0", r)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPAddMembership, mreqAddr, 8}); r != -eADDRINUSE {
			t.Errorf("dup IP_ADD_MEMBERSHIP = %d, want %d", r, -eADDRINUSE)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPDropMembership, mreqAddr, 8}); r != 0 {
			t.Errorf("IP_DROP_MEMBERSHIP = %d, want 0", r)
		}
		if r := sysSetsockopt(p, []uint64{uint64(s4), 0, optionIPDropMembership, mreqAddr, 8}); r != -eADDRNOTAVAIL {
			t.Errorf("2nd IP_DROP_MEMBERSHIP = %d, want %d", r, -eADDRNOTAVAIL)
		}
		p.write(lenAddr, le32(8))
		if r := sysGetsockopt(p, []uint64{uint64(s4), 0, optionIPAddMembership, mreqAddr, lenAddr}); r != -eNOPROTOOPT {
			t.Errorf("getsockopt IP_ADD_MEMBERSHIP v4 = %d, want %d", r, -eNOPROTOOPT)
		}

		// IPV6_MULTICAST_HOPS, IPV6_MULTICAST_LOOP, IPV6_MULTICAST_IF, IPV6_USE_MIN_MTU.
		if r, v := getU32(s6, levelSix, optionIPv6MulticastHop); r != 0 || v != 1 {
			t.Errorf("IPV6_MULTICAST_HOPS default = (%d, %d), want (0, 1)", r, v)
		}
		if r := setU32(s6, levelSix, optionIPv6MulticastHop, 255); r != 0 {
			t.Errorf("IPV6_MULTICAST_HOPS(255) = %d, want 0", r)
		}
		if r := setU32(s6, levelSix, optionIPv6MulticastHop, 0xFFFFFFFF); r != 0 {
			t.Errorf("IPV6_MULTICAST_HOPS(-1) = %d, want 0", r)
		}
		if r, v := getU32(s6, levelSix, optionIPv6MulticastHop); r != 0 || v != 1 {
			t.Errorf("IPV6_MULTICAST_HOPS after -1 = (%d, %d), want (0, 1)", r, v)
		}
		if r := setU32(s6, levelSix, optionIPv6MulticastLp, 2); r != -eINVAL {
			t.Errorf("IPV6_MULTICAST_LOOP(2) = %d, want %d", r, -eINVAL)
		}
		if r := setU32(s6, levelSix, optionIPv6MulticastIf, 99); r != -eINVAL {
			t.Errorf("IPV6_MULTICAST_IF(99) = %d, want %d", r, -eINVAL)
		}
		if r, v := getU32(s6, levelSix, optionIPv6UseMinMTU); r != 0 || int32(v) != -1 {
			t.Errorf("UDP IPV6_USE_MIN_MTU default = (%d, %d), want (0, -1)", r, int32(v))
		}
		if r := setU32(s6, levelSix, optionIPv6UseMinMTU, 2); r != -eINVAL {
			t.Errorf("UDP IPV6_USE_MIN_MTU(2) = %d, want %d", r, -eINVAL)
		}

		// Dual-stack TCP bind with SO_REUSEADDR + IPV6_V6ONLY (slapd pattern) and dual-stack conflict.
		t6 := sysSocket(p, []uint64{domainSix, socketStream, 0})
		t4 := sysSocket(p, []uint64{domainInternet, socketStream, 0})
		setU32(t6, levelSocket, optionReuse, 1)
		setU32(t6, levelSix, optionOnlySix, 1)
		setU32(t4, levelSocket, optionReuse, 1)
		a6 := make([]byte, 28)
		a6[0], a6[1], a6[2], a6[3] = 28, domainSix, 0x4e, 0x20 // port 20000
		a4 := make([]byte, 16)
		a4[0], a4[1], a4[2], a4[3] = 16, domainInternet, 0x4e, 0x20
		p.write(sa6Addr, a6)
		p.write(sa4Addr, a4)
		if r := sysBind(p, []uint64{uint64(t6), sa6Addr, 28}); r != 0 {
			t.Errorf("TCP bind v6(::,v6only,reuse) = %d, want 0", r)
		}
		if r := sysBind(p, []uint64{uint64(t4), sa4Addr, 16}); r != 0 {
			t.Errorf("TCP bind v4(0.0.0.0,reuse) beside v6only = %d, want 0", r)
		}
		// v4(127.0.0.1, reuse) -> v6(::, dual, no reuse) must return EADDRINUSE.
		c4 := sysSocket(p, []uint64{domainInternet, socketStream, 0})
		c6 := sysSocket(p, []uint64{domainSix, socketStream, 0})
		setU32(c4, levelSocket, optionReuse, 1)
		ca4 := make([]byte, 16)
		ca4[0], ca4[1], ca4[2], ca4[3], ca4[4], ca4[7] = 16, domainInternet, 0x4e, 0x21, 127, 1 // 127.0.0.1:20001
		ca6 := make([]byte, 28)
		ca6[0], ca6[1], ca6[2], ca6[3] = 28, domainSix, 0x4e, 0x21 // [::]:20001
		p.write(sa4Addr, ca4)
		p.write(sa6Addr, ca6)
		if r := sysBind(p, []uint64{uint64(c4), sa4Addr, 16}); r != 0 {
			t.Errorf("TCP bind v4(127.0.0.1,reuse) = %d, want 0", r)
		}
		if r := sysBind(p, []uint64{uint64(c6), sa6Addr, 28}); r != -eADDRINUSE {
			t.Errorf("TCP bind v6(::,dual,no reuse) beside v4(127,reuse) = %d, want %d", r, -eADDRINUSE)
		}
		// v6(::, dual, reuse) -> v4(127.0.0.1, no reuse) must return EADDRINUSE; with reuse=1 succeeds.
		d6 := sysSocket(p, []uint64{domainSix, socketStream, 0})
		d4no := sysSocket(p, []uint64{domainInternet, socketStream, 0})
		d4yes := sysSocket(p, []uint64{domainInternet, socketStream, 0})
		setU32(d6, levelSocket, optionReuse, 1)
		setU32(d4yes, levelSocket, optionReuse, 1)
		ca6[3], ca4[3] = 0x22, 0x22 // port 20002
		p.write(sa6Addr, ca6)
		p.write(sa4Addr, ca4)
		if r := sysBind(p, []uint64{uint64(d6), sa6Addr, 28}); r != 0 {
			t.Errorf("TCP bind v6(::,dual,reuse) = %d, want 0", r)
		}
		if r := sysBind(p, []uint64{uint64(d4no), sa4Addr, 16}); r != -eADDRINUSE {
			t.Errorf("TCP bind v4(127,no reuse) beside v6(::,dual,reuse) = %d, want %d", r, -eADDRINUSE)
		}
		if r := sysBind(p, []uint64{uint64(d4yes), sa4Addr, 16}); r != 0 {
			t.Errorf("TCP bind v4(127,reuse) beside v6(::,dual,reuse) = %d, want 0", r)
		}

		// Dual-stack UDP bind with SO_REUSEPORT + IPV6_V6ONLY (mDNSResponder pattern).
		u6 := p.udpSocket(true, []uint64{domainSix, socketDatagram, 17})
		u4 := p.udpSocket(false, []uint64{domainInternet, socketDatagram, 17})
		setU32(u6, levelSocket, optionShare, 1)
		setU32(u6, levelSix, optionOnlySix, 1)
		setU32(u4, levelSocket, optionShare, 1)
		a6[2], a6[3] = 0x14, 0xe9 // port 5353
		a4[2], a4[3] = 0x14, 0xe9
		p.write(sa6Addr, a6)
		p.write(sa4Addr, a4)
		if r := sysBind(p, []uint64{uint64(u4), sa4Addr, 16}); r != 0 {
			t.Errorf("UDP bind v4(5353,reuseport) = %d, want 0", r)
		}
		if r := sysBind(p, []uint64{uint64(u6), sa6Addr, 28}); r != 0 {
			t.Errorf("UDP bind v6(5353,v6only,reuseport) = %d, want 0", r)
		}
	})
}

func TestNoUnlinkFolder(t *testing.T) {
	dir := fileInfo{mode: 0o40755, flags: flagNoUnlink}
	for _, c := range []struct {
		whole string
		info  fileInfo
		want  bool
	}{
		{"/System/Volumes/Data", dir, true},
		{"/Users", fileInfo{mode: 0o40755, flags: flagNoUnlink | 0x800000}, true},
		{"/private", fileInfo{mode: 0o40755, flags: flagNoUnlink | 0x8000}, true},
		{"/private/var/folders", dir, true},
		{"/private/var/folders/dn", dir, false},                              // its folders' classes were not found
		{"/private/var/Folders/dn", dir, false},                              // the same folders
		{"/System/Volumes/Data/x", dir, false},                               // through the volume's own mount, no firmlink's name
		{"/Users/demo", fileInfo{mode: 0o40755}, false},                      // no flag
		{"/Library/x", fileInfo{mode: 0o100644, flags: flagNoUnlink}, false}, // not a folder
		{"/Library", fileInfo{mode: 0o40755, flags: flagNoUnlink | flagRestricted}, false},
	} {
		if got := noUnlinkFolder(c.whole, c.info); got != c.want {
			t.Errorf("noUnlinkFolder(%q, %#x) = %v, want %v", c.whole, c.info.flags, got, c.want)
		}
	}
}
