package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLocalSocketShutdownReadWrite(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		a := newLocalStreamSocket(&socketPair{id: 1}, false, false)
		b := newLocalStreamSocket(a.pair, true, false)
		b.peer = a
		a.local().sends, a.local().takes = socketSize, socketSize
		b.local().sends, b.local().takes = socketSize, socketSize
		a.peer = b
		fa := &socketFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, sock: a}
		fb := &socketFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, sock: b}
		p.fds[3] = fa
		p.fds[4] = fb

		// Unread data is dropped on SHUT_RD, and subsequent SHUT_RD is ENOTCONN.
		a.data = []byte("hello")
		if got := sysShutdown(p, []uint64{3, 0}); got != 0 {
			t.Errorf("shutdown(SHUT_RD) = %d, want 0", got)
			return
		}
		if len(a.data) != 0 || !a.cantReceive {
			t.Errorf("after SHUT_RD: len=%d cantReceive=%v", len(a.data), a.cantReceive)
			return
		}
		if got := sysShutdown(p, []uint64{3, 0}); got != -eNOTCONN {
			t.Errorf("second shutdown(SHUT_RD) = %d, want %d", got, -eNOTCONN)
			return
		}

		// Peer write into SHUT_RD socket succeeds and drops bytes.
		op := &pipeOp{f: fb, data: []byte("abc"), sending: true}
		if n, ok := p.trySend(op); !ok || n != 3 {
			t.Errorf("peer write after SHUT_RD = (%d, %v), want (3, true)", n, ok)
			return
		}
		if len(a.data) != 0 {
			t.Errorf("peer bytes buffered after SHUT_RD: %q", a.data)
			return
		}

		// SHUT_RDWR when cantReceive is already set returns ENOTCONN and leaves send open (matching XNU soshutdownlock).
		if got := sysShutdown(p, []uint64{3, 2}); got != -eNOTCONN {
			t.Errorf("shutdown(SHUT_RDWR) after SHUT_RD = %d, want %d", got, -eNOTCONN)
			return
		}
		if a.cantSend || b.cantReceive {
			t.Errorf("failed SHUT_RDWR should not close send: a.cantSend=%v b.cantReceive=%v", a.cantSend, b.cantReceive)
			return
		}

		// SHUT_WR after SHUT_RD succeeds and closes send.
		if got := sysShutdown(p, []uint64{3, 1}); got != 0 {
			t.Errorf("shutdown(SHUT_WR) after SHUT_RD = %d, want 0", got)
			return
		}
		if !a.cantSend || !b.cantReceive {
			t.Errorf("after SHUT_WR: a.cantSend=%v b.cantReceive=%v", a.cantSend, b.cantReceive)
			return
		}

		// Fresh pair: SHUT_RDWR closes both sides; a second SHUT_RDWR is ENOTCONN.
		c := newLocalStreamSocket(&socketPair{id: 2}, false, false)
		d := newLocalStreamSocket(c.pair, true, false)
		d.peer = c
		c.local().sends, c.local().takes = socketSize, socketSize
		d.local().sends, d.local().takes = socketSize, socketSize
		c.peer = d
		p.fds[5] = &socketFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, sock: c}
		p.fds[6] = &socketFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, sock: d}
		if got := sysShutdown(p, []uint64{5, 2}); got != 0 {
			t.Errorf("fresh shutdown(SHUT_RDWR) = %d, want 0", got)
			return
		}
		if !c.cantReceive || !c.cantSend || !d.cantReceive {
			t.Errorf("after fresh SHUT_RDWR: c=(%v,%v) d.cantReceive=%v", c.cantReceive, c.cantSend, d.cantReceive)
			return
		}
		if got := sysShutdown(p, []uint64{5, 2}); got != -eNOTCONN {
			t.Errorf("second shutdown(SHUT_RDWR) = %d, want %d", got, -eNOTCONN)
			return
		}
	})
}

func TestFsyncTTYAndFsctlPurgeable(t *testing.T) {
	p := newProcess(t)
	home := t.TempDir()
	file := filepath.Join(home, "cache.bin")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	hfd, err := syscall.Open(file, syscall.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(hfd)

	root, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	onMain(func() {
		p.fds[3] = &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: &terminal{id: 1}}
		if got := sysFsync(p, []uint64{3}); got != 0 {
			t.Errorf("fsync(ttyFD) = %d, want 0", got)
			return
		}

		p.m.mounts = []mounted{{guest: "/Users/emu", root: root}}
		p.fds[4] = &hostFileFD{fdBase: fdBase{path: "/Users/emu/cache.bin", flags: 2}, host: hfd}
		const dataAddr2 = dataAddr + 0x200
		p.write(dataAddr2, le64(0x10001))
		if got := sysFfsctl(p, []uint64{4, 0xc0084a44, dataAddr2, 0}); got != 0 {
			t.Errorf("ffsctl(APFS_MARK_PURGEABLE) = %d, want 0", got)
			return
		}
		if got := p.u64(dataAddr2); got != 0x10001 {
			t.Errorf("purgeable flags = %#x, want 0x10001", got)
			return
		}
		// Invalid bit 19 returns EINVAL; root-only bit 8 returns EPERM for non-root.
		p.uid = 501
		p.write(dataAddr2, le64(1<<19))
		if got := sysFfsctl(p, []uint64{4, 0xc0084a44, dataAddr2, 0}); got != -eINVAL {
			t.Errorf("ffsctl(bit 19) = %d, want %d", got, -eINVAL)
			return
		}
		p.write(dataAddr2, le64(1<<8))
		if got := sysFfsctl(p, []uint64{4, 0xc0084a44, dataAddr2, 0}); got != -ePERM {
			t.Errorf("ffsctl(bit 8 non-root) = %d, want %d", got, -ePERM)
			return
		}
	})
}

func TestPowerRootPropertiesAndMethods(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Serialize default power properties and round-trip via ioDictionary.
		raw := serializeIODict(p.powerProperties())
		if len(raw) < 12 {
			t.Errorf("serialized power properties too short: %d", len(raw))
			return
		}
		conn := &powerConnection{}
		// Test RootDomainUserClient SetAggressiveness (0) + GetAggressiveness (1).
		setBody := append(make([]byte, 32), le32(0, 2)...)
		setBody = append(setBody, le64(3, 42)...)
		setBody = append(setBody, le32(0)...)
		setBody = append(setBody, le64(0, 0)...)
		setBody = append(setBody, le32(0, 1)...)
		setBody = append(setBody, le64(0, 0)...)
		if _, ok := conn.request(p, 2865, setBody); !ok {
			t.Errorf("kPMSetAggressiveness failed")
			return
		}
		if p.m.powerAggressiveness[3] != 42 {
			t.Errorf("powerAggressiveness[3] = %d, want 42", p.m.powerAggressiveness[3])
			return
		}
		// GetAggressiveness (1) with scalarRoom=0 returns kIOReturnBadArgument (0xe00002c2).
		getBadBody := append(make([]byte, 32), le32(1, 1)...)
		getBadBody = append(getBadBody, le64(3)...)
		getBadBody = append(getBadBody, le32(0)...)
		getBadBody = append(getBadBody, le64(0, 0)...)
		getBadBody = append(getBadBody, le32(0, 0)...)
		getBadBody = append(getBadBody, le64(0, 0)...)
		if rep, ok := conn.request(p, 2865, getBadBody); !ok || le.Uint32(rep.body[8:]) != ioReturnBadArgument {
			t.Errorf("kPMGetAggressiveness room=0 = (%x, %v), want kIOReturnBadArgument", rep.body, ok)
			return
		}
		// kPMGetSystemSleepType (11): kIOReturnNotPrivileged for non-root, [2, 0] for root.
		sleepBody := append(make([]byte, 32), le32(11, 0, 0)...)
		sleepBody = append(sleepBody, le64(0, 0)...)
		sleepBody = append(sleepBody, le32(0, 2)...)
		sleepBody = append(sleepBody, le64(0, 0)...)
		p.uid = 501
		if rep, ok := conn.request(p, 2865, sleepBody); !ok || le.Uint32(rep.body[8:]) != ioReturnNotPrivileged {
			t.Errorf("kPMGetSystemSleepType non-root = (%x, %v), want kIOReturnNotPrivileged", rep.body, ok)
			return
		}
		p.uid = 0
		if rep, ok := conn.request(p, 2865, sleepBody); !ok || le.Uint32(rep.body[8:]) != 0 {
			t.Errorf("kPMGetSystemSleepType root = (%x, %v), want 0", rep.body, ok)
			return
		}
		// kPMSleepWakeWatchdogEnable (13): kIOReturnNotPrivileged for non-root, allowed for root.
		wdBody := append(make([]byte, 32), le32(13, 0, 0)...)
		wdBody = append(wdBody, le64(0, 0)...)
		wdBody = append(wdBody, le32(0, 0)...)
		wdBody = append(wdBody, le64(0, 0)...)
		p.uid = 501
		if rep, ok := conn.request(p, 2865, wdBody); !ok || le.Uint32(rep.body[8:]) != ioReturnNotPrivileged {
			t.Errorf("kPMSleepWakeWatchdogEnable non-root = (%x, %v), want kIOReturnNotPrivileged", rep.body, ok)
			return
		}
		p.uid = 0
		if rep, ok := conn.request(p, 2865, wdBody); !ok || le.Uint32(rep.body[8:]) != 0 {
			t.Errorf("kPMSleepWakeWatchdogEnable root = (%x, %v), want 0", rep.body, ok)
			return
		}
		// Calling after io_service_close (2816) returns kIOReturnBadArgument.
		if _, ok := conn.request(p, 2816, nil); !ok {
			t.Errorf("io_service_close failed")
			return
		}
		if rep, ok := conn.request(p, 2865, wdBody); !ok || le.Uint32(rep.body[8:]) != ioReturnBadArgument {
			t.Errorf("method after close = (%x, %v), want kIOReturnBadArgument", rep.body, ok)
			return
		}
	})
}

func TestSyscallEfaultOnProtectedMemory(t *testing.T) {
	p := newProcess(t)
	home := t.TempDir()
	file := filepath.Join(home, "data.txt")
	if err := os.WriteFile(file, []byte("abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	hfd, err := syscall.Open(file, syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(hfd)

	onMain(func() {
		roAddr, ok := p.alloc(pageSize, allocation{deny: denied(protRead), name: "ro-test"})
		if !ok {
			t.Errorf("alloc ro page failed")
			return
		}
		noneAddr, ok := p.alloc(pageSize, allocation{deny: denied(0), name: "none-test"})
		if !ok {
			t.Errorf("alloc none page failed")
			return
		}
		// Kernel write into PROT_READ via p.call must return -eFAULT.
		if got := p.call(handler{2, sysGetentropy}, []uint64{roAddr, 4}, -eFAULT); got != -eFAULT {
			t.Errorf("getentropy(PROT_READ) = %d, want %d", got, -eFAULT)
			return
		}
		// Kernel read from PROT_NONE via p.call must return -eFAULT.
		if got := p.call(handler{3, sysWrite}, []uint64{1, noneAddr, 4}, -eFAULT); got != -eFAULT {
			t.Errorf("write(PROT_NONE) = %d, want %d", got, -eFAULT)
			return
		}
		// read(hostFD, PROT_READ, 4) must return -eFAULT and NOT advance host file position.
		p.fds[3] = &hostFileFD{fdBase: fdBase{path: "/Users/emu/data.txt", flags: 0}, host: hfd}
		if got := p.call(handler{3, sysRead}, []uint64{3, roAddr, 4}, -eFAULT); got != -eFAULT {
			t.Errorf("read(hostFD, PROT_READ) = %d, want %d", got, -eFAULT)
			return
		}
		pos, err := syscall.Seek(hfd, 0, 1)
		if err != nil || pos != 0 {
			t.Errorf("hostFD pos after EFAULT = (%d, %v), want (0, nil)", pos, err)
			return
		}
		// write(pipe_read_end, PROT_NONE, 4) must return -eBADF before faulting (matching macOS 27.2.1).
		q := &pipe{id: 99, readers: 1, writers: 1}
		p.fds[4] = &pipeFD{refFD: refFD{refs: 1}, pipe: q}
		if got := p.call(handler{3, sysWrite}, []uint64{4, noneAddr, 4}, -eFAULT); got != -eBADF {
			t.Errorf("write(pipe_read_end, PROT_NONE) = %d, want %d", got, -eBADF)
			return
		}
		// Kernel read from PROT_READ succeeds (p.readInto allows PROT_READ).
		if got := p.call(handler{1, func(p *Process, a []uint64) int64 {
			_ = p.read(a[0], 4)
			return 0
		}}, []uint64{roAddr}, -eFAULT); got != 0 {
			t.Errorf("kernel read(PROT_READ) = %d, want 0", got)
			return
		}
	})
}

func TestOutboundUDPErrorSignsAndCleanup(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.cfg.Network = true
		// Create an IPv6 UDP socket and attempt to connect to an invalid/zero-port or unreachable addr.
		fdNum := sysSocket(p, []uint64{domainInternet, 2, 0}) // AF_INET, SOCK_DGRAM
		if fdNum < 0 {
			t.Errorf("socket(AF_INET, SOCK_DGRAM) = %d", fdNum)
			return
		}
		s := p.fds[uint64(fdNum)].(*socketFD).sock
		// Port 0 outbound connect returns -eADDRNOTAVAIL and leaves u.host nil.
		addr := make([]byte, 16)
		addr[0], addr[1] = 16, domainInternet
		addr[4], addr[5], addr[6], addr[7] = 1, 1, 1, 1 // 1.1.1.1:0
		p.write(dataAddr, addr)
		if got := p.udpConnect(s, []uint64{uint64(fdNum), dataAddr, 16}); got != -eADDRNOTAVAIL {
			t.Errorf("udpConnect(1.1.1.1:0) = %d, want %d", got, -eADDRNOTAVAIL)
			return
		}
		if s.udpProto().host != nil || len(p.m.dgramHosts) != 0 {
			t.Errorf("failed connect leaked host socket: host=%v dgramHosts=%d", s.udpProto().host, len(p.m.dgramHosts))
			return
		}
	})
}

// What a UDP socket was told of how far a datagram goes is told to the host's socket that
// carries it beyond the machine, when that is made and when it is told again.
func TestOutboundUDPTellsTheHostHowFar(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.cfg.Network = true
		fdNum := sysSocket(p, []uint64{domainInternet, 2, 0})
		f := p.fds[uint64(fdNum)].(*socketFD)
		far := func(want int) {
			var got int
			f.sock.udpProto().host.raw.Control(func(fd uintptr) { got, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL) })
			if got != want {
				t.Errorf("the host's socket sends %d far, want %d", got, want)
			}
		}
		p.write(dataAddr, le32(5))
		if got := p.udpSetsockopt(f, []uint64{uint64(fdNum), 0, 4, dataAddr, 4}); got != 0 {
			t.Errorf("setsockopt(IP_TTL, 5) = %d", got)
			return
		}
		if _, _, errno := p.udpEnsureHost(f.sock); errno != 0 {
			t.Errorf("no host socket: %d", errno)
			return
		}
		far(5)
		p.write(dataAddr, le32(9))
		p.udpSetsockopt(f, []uint64{uint64(fdNum), 0, 4, dataAddr, 4})
		far(9)
	})
}

func TestHostStdinReadinessAndKqueue(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	p := newProcess(t)
	onMain(func() {
		defer p.m.hostClose()
		// Arm hostStdin on r and write asynchronously; verify an event is posted without stealing bytes.
		p.m.armHostStdin(int(r.Fd()))
		go func() {
			time.Sleep(30 * time.Millisecond)
			_, _ = w.Write([]byte("hello"))
		}()
		if !p.m.hostWait(p.m.clock.now().Add(2 * time.Second)) {
			t.Errorf("hostWait timed out waiting for hostStdin readiness")
			return
		}
		if p.m.stdinChanges == 0 {
			t.Errorf("m.stdinChanges = 0, want > 0")
			return
		}
		sf := &stdioFile{host: int(r.Fd())}
		if avail := hostFDInput(sf.host, sf.input()).hostBytesAvailable(); avail != 5 {
			t.Errorf("hostBytesAvailable = %d, want 5", avail)
			return
		}
		// stdinWaiterFD must return -1 when the waited host fd already has unread bytes or EOF
		// (prevents level-triggered unix.Poll busy-spins).
		p.current.state = waiting
		p.current.polling = &polling{stdinFD: int(r.Fd())}
		if got := p.m.stdinWaiterFD(); got != -1 {
			t.Errorf("stdinWaiterFD with unread bytes = %d, want -1", got)
			return
		}
		p.current.polling = nil
		p.current.state = runnable
		// Drain r and close w (EOF), then verify stdinWaiterFD still returns -1 on EOF.
		var sink [16]byte
		_, _ = r.Read(sink[:])
		_ = w.Close()
		p.current.state = waiting
		p.current.polling = &polling{stdinFD: int(r.Fd())}
		if got := p.m.stdinWaiterFD(); got != -1 {
			t.Errorf("stdinWaiterFD at EOF = %d, want -1", got)
			return
		}
		p.current.polling = nil
		p.current.state = runnable
		// Verify /dev/null returns EINVAL for kqueue EVFILT_READ (matching macOS 27.2.1).
		dn, err := syscall.Open("/dev/null", syscall.O_RDWR, 0)
		if err != nil {
			t.Errorf("open /dev/null: %v", err)
			return
		}
		defer syscall.Close(dn)
		p.fds[7] = &stdioFile{host: dn}
		n := &knote{event: kevent{ident: 7, filter: filterRead, flags: evAdd}}
		if got := p.newNote(n); got != -eINVAL {
			t.Errorf("newNote(/dev/null, EVFILT_READ) = %d, want %d", got, -eINVAL)
			return
		}
	})
}

func TestTerminalRecanonOnModeSwitch(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		term := &terminal{id: 1, number: 0, clock: p.m.clock}
		term.reset()
		term.firsts, term.seconds = 1, 1
		// Start in ~ICANON, ~ICRNL, ~ECHO with unread "ab\x7fc\rdef".
		term.input &^= termReturnNewline
		term.local &^= termLines | termEcho
		term.typed = []byte("ab\x7fc\rdef")
		f := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: term}

		// Build canonical termios with ICANON | ICRNL | ECHO.
		setting := make([]byte, 72)
		le.PutUint64(setting[0:], term.input|termReturnNewline)
		le.PutUint64(setting[8:], term.output)
		le.PutUint64(setting[16:], term.control)
		le.PutUint64(setting[24:], term.local|termLines|termEcho)
		copy(setting[32:52], term.characters[:])
		le.PutUint64(setting[56:], term.inSpeed)
		le.PutUint64(setting[64:], term.outSpeed)

		op := &pipeOp{f: f, setting: setting, flags: ioctlSetTerm}
		if r, ok := p.trySetTerminal(op); !ok || r != 0 {
			t.Errorf("trySetTerminal(~ICANON->ICANON) = (%d, %v), want (0, true)", r, ok)
			return
		}
		if string(term.typed) != "ac\n" {
			t.Errorf("canonical completed line = %q, want %q", term.typed, "ac\n")
			return
		}
		if string(term.line) != "def" {
			t.Errorf("incomplete canonical line = %q, want %q", term.line, "def")
			return
		}
	})
}

func TestUDPSockoptAndInterfaceIoctls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		fd6 := sysSocket(p, []uint64{domainSix, 2, 0})
		fd4 := sysSocket(p, []uint64{domainInternet, 2, 0})
		if fd6 < 0 || fd4 < 0 {
			t.Fatalf("socket failed: fd6=%d fd4=%d", fd6, fd4)
		}
		f6, f4 := p.fds[uint64(fd6)].(*socketFD), p.fds[uint64(fd4)].(*socketFD)

		// SO_TRAFFIC_CLASS: legacy 1/2/3 map to 200/700/800, 100..900 kept, invalid -> EINVAL.
		p.write(dataAddr, le32(1))
		if got := p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSocket, optionTrafficClass, dataAddr, 8}); got != 0 {
			t.Errorf("SO_TRAFFIC_CLASS(1, len=8) = %d, want 0", got)
		}
		if b, errno, ok := p.udpOption(f6, []uint64{uint64(fd6), levelSocket, optionTrafficClass}); !ok || errno != 0 || le.Uint32(b) != 200 {
			t.Errorf("SO_TRAFFIC_CLASS get = (%x, %d, %v), want 200", b, errno, ok)
		}
		p.write(dataAddr, le32(50))
		if got := p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSocket, optionTrafficClass, dataAddr, 4}); got != -eINVAL {
			t.Errorf("SO_TRAFFIC_CLASS(50) = %d, want %d", got, -eINVAL)
		}

		// SO_RECV_ANYIF: boolean int normalized to 0/1.
		p.write(dataAddr, le32(42))
		if got := p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSocket, optionRecvAnyIf, dataAddr, 4}); got != 0 {
			t.Errorf("SO_RECV_ANYIF(42) = %d, want 0", got)
		}
		if b, errno, ok := p.udpOption(f6, []uint64{uint64(fd6), levelSocket, optionRecvAnyIf}); !ok || errno != 0 || le.Uint32(b) != 1 {
			t.Errorf("SO_RECV_ANYIF get = (%x, %d, %v), want 1", b, errno, ok)
		}

		// IPV6_BOUND_IF: 0 on v6, EINVAL on v4; setsockopt 0/1 succeeds, 99 -> ENXIO.
		if b, errno, ok := p.udpOption(f6, []uint64{uint64(fd6), levelSix, optionIPv6BoundIf}); !ok || errno != 0 || le.Uint32(b) != 0 {
			t.Errorf("IPV6_BOUND_IF v6 = (%x, %d, %v), want 0", b, errno, ok)
		}
		if _, errno, ok := p.udpOption(f4, []uint64{uint64(fd4), levelSix, optionIPv6BoundIf}); !ok || errno != -eINVAL {
			t.Errorf("IPV6_BOUND_IF v4 = (%d, %v), want EINVAL", errno, ok)
		}
		p.write(dataAddr, le32(1))
		if got := p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSix, optionIPv6BoundIf, dataAddr, 4}); got != 0 {
			t.Errorf("setsockopt(IPV6_BOUND_IF, 1) = %d, want 0", got)
		}
		if b, errno, ok := p.udpOption(f6, []uint64{uint64(fd6), levelSix, optionIPv6BoundIf}); !ok || errno != 0 || le.Uint32(b) != 1 {
			t.Errorf("IPV6_BOUND_IF after set 1 = (%x, %d, %v), want 1", b, errno, ok)
		}
		p.write(dataAddr, le32(99))
		if got := p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSix, optionIPv6BoundIf, dataAddr, 4}); got != -eNXIO {
			t.Errorf("setsockopt(IPV6_BOUND_IF, 99) = %d, want ENXIO", got)
		}

		// The NECP client of a socket, and the one it listens for, as measured natively.
		necpOpt := func(o uint64) (string, int64) {
			b, errno, ok := p.udpOption(f6, []uint64{uint64(fd6), levelSocket, o})
			if !ok {
				t.Fatalf("getsockopt(%#x) is not answered", o)
			}
			return string(b), errno
		}
		necpSet := func(o uint64, v []byte, n uint64) int64 {
			p.write(dataAddr, v)
			return p.udpSetsockopt(f6, []uint64{uint64(fd6), levelSocket, o, dataAddr, n})
		}
		none, unknown := make([]byte, 17), []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}
		for _, o := range []uint64{optionNecpClientUUID, optionNecpListenUUID} {
			if got := necpSet(o, unknown, 4); got != -eINVAL {
				t.Errorf("%#x of 4 bytes = %d, want EINVAL", o, got)
			}
			if got := necpSet(o, unknown, 17); got != -eNOENT {
				t.Errorf("%#x of 17 bytes = %d, want ENOENT", o, got)
			}
			if got := necpSet(o, none, 16); got != -eINVAL {
				t.Errorf("%#x of none = %d, want EINVAL", o, got)
			}
		}
		if b, errno := necpOpt(optionNecpClientUUID); errno != 0 || b != string(none[:16]) {
			t.Errorf("SO_NECP_CLIENTUUID unset = (%x, %d), want sixteen zeros", b, errno)
		}
		if _, errno := necpOpt(optionNecpListenUUID); errno != -eNOENT {
			t.Errorf("SO_NECP_LISTENUUID = %d, want ENOENT", errno)
		}
		cid := [16]byte(unknown)
		ncFD := sysNecpOpen(p, []uint64{0})
		p.fds[uint64(ncFD)].(*necpClientFD).clients[cid] = &necpClientEntry{id: cid}
		if got := necpSet(optionNecpListenUUID, cid[:], 16); got != -eINVAL {
			t.Errorf("SO_NECP_LISTENUUID of a client = %d, want EINVAL", got)
		}
		if got := necpSet(optionNecpClientUUID, cid[:], 16); got != 0 {
			t.Errorf("SO_NECP_CLIENTUUID of a client = %d, want 0", got)
		}
		if b, errno := necpOpt(optionNecpClientUUID); errno != 0 || b != string(cid[:]) {
			t.Errorf("SO_NECP_CLIENTUUID set = (%x, %d), want %x", b, errno, cid)
		}
		if got := necpSet(optionNecpClientUUID, append([]byte{9}, unknown[1:]...), 16); got != -eNOENT {
			t.Errorf("SO_NECP_CLIENTUUID of no client = %d, want ENOENT", got)
		}
		if b, errno := necpOpt(optionNecpClientUUID); errno != 0 || b != string(none[:16]) {
			t.Errorf("SO_NECP_CLIENTUUID after one unknown = (%x, %d), want sixteen zeros", b, errno)
		}

		// Interface ioctls: SIOCIFCREATE -> EPERM for non-root, SIOCGIFEFLAGS -> 0x10000000 on lo0, ENXIO on unknown.
		p.write(dataAddr, append([]byte("nope0\x00"), make([]byte, 26)...))
		if got, ok := p.interfaceIoctl(false, 0xc0206978, dataAddr); !ok || got != -ePERM {
			t.Errorf("SIOCIFCREATE non-root = (%d, %v), want EPERM", got, ok)
		}
		if got, ok := p.interfaceIoctl(false, 0xc020698e, dataAddr); !ok || got != -eNXIO {
			t.Errorf("SIOCGIFEFLAGS nope0 = (%d, %v), want ENXIO", got, ok)
		}
		p.write(dataAddr, append([]byte("lo0\x00"), make([]byte, 28)...))
		if got, ok := p.interfaceIoctl(false, 0xc020698e, dataAddr); !ok || got != 0 || le.Uint64(p.read(dataAddr+16, 8)) != 0x10000000 {
			t.Errorf("SIOCGIFEFLAGS lo0 = (%d, %v, %#x)", got, ok, le.Uint64(p.read(dataAddr+16, 8)))
		}

		// SIOCGIFCONF (0xc00c6924): packed struct ifconf {int32 len; uint64 buf}.
		const ifconfAddr, ifconfBuf = dataAddr + 0x100, dataAddr + 0x200
		p.write(ifconfAddr, append(le32(0xffffffff), le64(ifconfBuf)...))
		if got, ok := p.interfaceIoctl(false, 0xc00c6924, ifconfAddr); !ok || got != 0 || p.u32(ifconfAddr) != 156 {
			t.Errorf("SIOCGIFCONF neg len = (%d, %v, len=%d), want (0, true, 156)", got, ok, p.u32(ifconfAddr))
		}
		p.write(ifconfAddr, append(le32(4096), le64(0)...))
		if got, ok := p.interfaceIoctl(false, 0xc00c6924, ifconfAddr); !ok || got != -eFAULT {
			t.Errorf("SIOCGIFCONF NULL buf len=4096 = (%d, %v), want EFAULT", got, ok)
		}
		p.write(ifconfAddr, append(le32(16), le64(ifconfBuf)...))
		if got, ok := p.interfaceIoctl(false, 0xc00c6924, ifconfAddr); !ok || got != 0 || p.u32(ifconfAddr) != 0 {
			t.Errorf("SIOCGIFCONF 16B buf = (%d, %v, len=%d), want (0, true, 0)", got, ok, p.u32(ifconfAddr))
		}
		p.write(ifconfAddr, append(le32(68), le64(ifconfBuf)...))
		if got, ok := p.interfaceIoctl(false, 0xc00c6924, ifconfAddr); !ok || got != 0 || p.u32(ifconfAddr) != 68 {
			t.Errorf("SIOCGIFCONF 68B buf = (%d, %v, len=%d), want (0, true, 68)", got, ok, p.u32(ifconfAddr))
		}
		p.write(ifconfAddr, append(le32(4096), le64(ifconfBuf)...))
		if got, ok := p.interfaceIoctl(false, 0xc00c6924, ifconfAddr); !ok || got != 0 || p.u32(ifconfAddr) != 156 {
			t.Errorf("SIOCGIFCONF 4096B buf = (%d, %v, len=%d), want (0, true, 156)", got, ok, p.u32(ifconfAddr))
		}
		buf := p.read(ifconfBuf, 156)
		if string(buf[:4]) != "lo0\x00" || buf[17] != 18 || buf[36+17] != domainInternet || buf[68+17] != domainSix || buf[112+17] != domainSix {
			t.Errorf("SIOCGIFCONF entries mismatch: fams=%d,%d,%d,%d", buf[17], buf[36+17], buf[68+17], buf[112+17])
		}

		// TCP bind < 1024 as non-root: non-wildcard -> EACCES, unowned -> EADDRNOTAVAIL, wildcard -> 0.
		t4 := sysSocket(p, []uint64{domainInternet, 1, 0})
		p.write(dataAddr, []byte{16, domainInternet, 0, 111, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
		if got := p.tcpBind(p.fds[uint64(t4)].(*socketFD).sock, []uint64{uint64(t4), dataAddr, 16}); got != -eACCES {
			t.Errorf("TCP bind 127.0.0.1:111 = %d, want EACCES", got)
		}
		p.write(dataAddr, []byte{16, domainInternet, 0, 111, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0})
		if got := p.tcpBind(p.fds[uint64(t4)].(*socketFD).sock, []uint64{uint64(t4), dataAddr, 16}); got != -eADDRNOTAVAIL {
			t.Errorf("TCP bind 192.0.2.1:111 = %d, want EADDRNOTAVAIL", got)
		}
		p.write(dataAddr, []byte{16, domainInternet, 0, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		if got := p.tcpBind(p.fds[uint64(t4)].(*socketFD).sock, []uint64{uint64(t4), dataAddr, 16}); got != 0 {
			t.Errorf("TCP bind 0.0.0.0:111 = %d, want 0", got)
		}

		// IP_RECVPKTINFO enabled after a UDP socket already has a host outbound socket must stop.
		outFD := uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))
		p.fds[outFD].(*socketFD).sock.udpProto().host = &outboundDgram{}
		p.write(dataAddr, le32(1))
		if _, _, stopped := p.trap(number(t, "setsockopt"), outFD, 0, 26, dataAddr, 4); stopped == "" {
			t.Errorf("setsockopt(IP_RECVPKTINFO) on outbound UDP socket did not stop")
		}
		p.fds[outFD].(*socketFD).sock.udpProto().host = nil

		// sendmsg_x with MSG_NBIO succeeds on a local stream socket, and stops on a partial write.
		const svAddr, iovAddr, msgAddr, payloadAddr = dataAddr + 0x400, dataAddr + 0x500, dataAddr + 0x600, dataAddr + 0x800
		if got := p.result(t, "socketpair", 1, 1, 0, svAddr); got != 0 {
			t.Fatalf("socketpair = %d", got)
		}
		s0 := uint64(p.u32(svAddr))
		p.write(payloadAddr, []byte("hi"))
		p.write(iovAddr, append(le64(payloadAddr), le64(2)...))
		hdr := make([]byte, manyHeader)
		le.PutUint64(hdr[16:], iovAddr)
		le.PutUint32(hdr[24:], 1)
		p.write(msgAddr, hdr)
		if got := p.result(t, "sendmsg_x", s0, msgAddr, 1, messageNBIO); got != 1 {
			t.Errorf("sendmsg_x(MSG_NBIO) = %d, want 1", got)
		}
		// Fill the peer buffer to within 1 byte of full so a 2-byte non-blocking sendmsg_x is partial.
		peer := p.fds[s0].(*socketFD).sock.peer
		peer.data = make([]byte, peer.local().takes-1)
		if _, _, stopped := p.trap(number(t, "sendmsg_x"), s0, msgAddr, 1, messageDontWait); stopped == "" {
			t.Errorf("partial non-blocking sendmsg_x on stream socket did not stop")
		}
	})
}
