package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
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
			t.Errorf("ffsctl(APFSIOC_MARK_PURGEABLE) = %d, want 0", got)
			return
		}
		if got := p.u64(dataAddr2); got != 0x10001 {
			t.Errorf("purgeable flags = %#x, want 0x10001", got)
			return
		}
		// Read back with APFS_PURGEABLE_NOCHANGE.
		p.write(dataAddr2, le64(0x400000000))
		if got := sysFfsctl(p, []uint64{4, 0xc0084a44, dataAddr2, 0}); got != 0 {
			t.Errorf("ffsctl(NOCHANGE) = %d, want 0", got)
			return
		}
		if got := p.u64(dataAddr2); got != 0x10001 {
			t.Errorf("readback purgeable flags = %#x, want 0x10001", got)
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
		// Test RootDomainUserClient SetAggressiveness (0) + GetAggressiveness (1).
		setBody := append(make([]byte, 32), le32(0, 2)...)
		setBody = append(setBody, le64(3, 42)...)
		setBody = append(setBody, le32(0)...)
		setBody = append(setBody, le64(0, 0)...)
		setBody = append(setBody, le32(0, 1)...)
		setBody = append(setBody, le64(0, 0)...)
		if _, ok := (powerConnection{}).request(p, 2865, setBody); !ok {
			t.Errorf("kPMSetAggressiveness failed")
			return
		}
		if p.m.powerAggressiveness[3] != 42 {
			t.Errorf("powerAggressiveness[3] = %d, want 42", p.m.powerAggressiveness[3])
			return
		}
		// kPMSleepWakeWatchdogEnable (13): denied for non-root, allowed for root.
		wdBody := append(make([]byte, 32), le32(13, 0, 0)...)
		wdBody = append(wdBody, le64(0, 0)...)
		wdBody = append(wdBody, le32(0, 0)...)
		wdBody = append(wdBody, le64(0, 0)...)
		p.uid = 501
		if rep, ok := (powerConnection{}).request(p, 2865, wdBody); !ok || le.Uint32(rep.body[8:]) != 0xe00002e2 {
			t.Errorf("kPMSleepWakeWatchdogEnable non-root = (%x, %v), want kIOReturnNotPrivileged", rep.body, ok)
			return
		}
		p.uid = 0
		if rep, ok := (powerConnection{}).request(p, 2865, wdBody); !ok || le.Uint32(rep.body[8:]) != 0 {
			t.Errorf("kPMSleepWakeWatchdogEnable root = (%x, %v), want 0", rep.body, ok)
			return
		}
	})
}

func TestSyscallEfaultOnProtectedMemory(t *testing.T) {
	p := newProcess(t)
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
