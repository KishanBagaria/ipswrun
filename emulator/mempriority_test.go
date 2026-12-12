package emulator

import (
	"bytes"
	"testing"
)

func TestMemoryPriority(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const addr = dataAddr + 0x100
		query := func(cmd uint64, pid uint32, buf, size uint64, want int64) {
			t.Helper()
			if got := p.result(t, "memorystatus_control", cmd, uint64(pid), 0, buf, size); got != want {
				t.Fatalf("cmd %d pid %d size %d got %d want %d", cmd, pid, size, got, want)
			}
		}
		p.uid = 501
		for _, val := range []string{"<key>com.apple.private.memorystatus</key><false/>", "<key>com.apple.private.memorystatus</key><string>false</string>", "<key>com.apple.private.memorystatus.other</key><true/>"} {
			p.entitlements = "<plist><dict>" + val + "</dict></plist>"
			query(1, p.pid, addr, 24, -ePERM)
		}
		p.entitlements = ""
		p.uid = 0
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		q.parent = p
		query(1, 0, 0, 0, 48)
		query(35, 0, 0, 0, 256)
		query(1, 0, addr, 47, -eINVAL)
		query(1, 999999, 0, 0, 24)
		query(1, 999999, addr, 24, -eSRCH)
		query(1, p.pid, 0, 65537, -eINVAL)
		query(35, p.pid, 0, 65537, 128)
		query(35, p.pid, addr, 127, -eINVAL)
		q.dirtying = dirtyTracked | dirtyHasWork
		query(1, 0, addr, 48, 48)
		if !bytes.Equal(p.read(addr, 48), le32(p.pid, 180, 0, 0, ^uint32(0), 0x80, q.pid, 180, 0, 0, ^uint32(0), 0xa8)) {
			t.Fatalf("list %x", p.read(addr, 48))
		}
		p.write(addr, bytes.Repeat([]byte{0xaa}, 128))
		query(35, p.pid, addr, 24, 128)
		if p.u32(addr+24) != 0xaaaaaaaa {
			t.Fatal("wrote beyond v1 buffer")
		}
		query(1, p.pid, addr, 128, 24)
		if p.u64(addr+24) > p.m.clock.ticks() || !bytes.Equal(p.read(addr+32, 96), make([]byte, 96)) {
			t.Fatal("v2 timestamp or padding")
		}
		q.exited = true
		defer func() { q.exited = false }()
		query(1, 0, 0, 0, 24)
		query(1, q.pid, addr, 24, 24)
		if p.u32(addr+16) != 0 {
			t.Fatal("zombie used a live task limit")
		}
		q.reaped = true
		query(1, q.pid, addr, 24, -eSRCH)
	})
}
