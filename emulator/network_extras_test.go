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

		// SHUT_RDWR shuts down remaining write side cleanly; a second SHUT_RDWR is ENOTCONN.
		if got := sysShutdown(p, []uint64{3, 2}); got != 0 {
			t.Errorf("shutdown(SHUT_RDWR) = %d, want 0", got)
			return
		}
		if !a.cantSend || !b.cantReceive {
			t.Errorf("after SHUT_RDWR: a.cantSend=%v b.cantReceive=%v", a.cantSend, b.cantReceive)
			return
		}
		if got := sysShutdown(p, []uint64{3, 2}); got != -eNOTCONN {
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
