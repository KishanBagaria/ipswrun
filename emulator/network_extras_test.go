package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLocalSocketShutdownReadWrite(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		a := &socket{pair: &socketPair{id: 1}, sends: socketSize, takes: socketSize}
		b := &socket{pair: a.pair, second: true, peer: a, sends: socketSize, takes: socketSize}
		a.peer = b
		fa := &fd{kind: socketFD, sock: a, flags: 2, refs: 1}
		fb := &fd{kind: socketFD, sock: b, flags: 2, refs: 1}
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
		c := &socket{pair: &socketPair{id: 2}, sends: socketSize, takes: socketSize}
		d := &socket{pair: c.pair, second: true, peer: c, sends: socketSize, takes: socketSize}
		c.peer = d
		p.fds[5] = &fd{kind: socketFD, sock: c, flags: 2, refs: 1}
		p.fds[6] = &fd{kind: socketFD, sock: d, flags: 2, refs: 1}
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
		p.fds[3] = &fd{kind: ttyFD, tty: &terminal{id: 1}, flags: 2, refs: 1}
		if got := sysFsync(p, []uint64{3}); got != 0 {
			t.Errorf("fsync(ttyFD) = %d, want 0", got)
			return
		}

		p.m.mounts = []mounted{{guest: "/Users/emu", root: root}}
		p.fds[4] = &fd{kind: hostFD, host: hfd, path: "/Users/emu/cache.bin", flags: 2}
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
		raw := serializePowerDict(p.powerProperties())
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
		p.fds[3] = &fd{kind: hostFD, host: hfd, path: "/Users/emu/data.txt", flags: 0}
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
		p.fds[4] = &fd{kind: pipeFD, pipe: q, flags: 0, refs: 1}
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
		s := p.fds[uint64(fdNum)].sock
		// Port 0 outbound connect returns -eADDRNOTAVAIL and leaves u.host nil.
		addr := make([]byte, 16)
		addr[0], addr[1] = 16, domainInternet
		addr[4], addr[5], addr[6], addr[7] = 1, 1, 1, 1 // 1.1.1.1:0
		p.write(dataAddr, addr)
		if got := p.udpConnect(s, []uint64{uint64(fdNum), dataAddr, 16}); got != -eADDRNOTAVAIL {
			t.Errorf("udpConnect(1.1.1.1:0) = %d, want %d", got, -eADDRNOTAVAIL)
			return
		}
		if s.udp.host != nil || len(p.m.udpHosts) != 0 {
			t.Errorf("failed connect leaked host socket: host=%v udpHosts=%d", s.udp.host, len(p.m.udpHosts))
			return
		}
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
		if avail := (&fd{kind: stdioFD, host: int(r.Fd())}).hostBytesAvailable(); avail != 5 {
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
		p.fds[7] = &fd{kind: stdioFD, host: dn}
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
		f := &fd{kind: ttyFD, tty: term, flags: 2, refs: 1}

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
