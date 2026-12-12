package emulator

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRestoreDiskRequests(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	// A section starts after the wrapper. Its final sector must be
	// readable, but a read may not spill into the trailing bytes.
	source := bytes.Repeat([]byte{0xab}, 4*virtioBlkSector)
	want := bytes.Repeat([]byte{0x42}, virtioBlkSector)
	copy(source[2*virtioBlkSector:], want)
	k.m.cfg.RestoreDisk = io.NewSectionReader(bytes.NewReader(source), virtioBlkSector, 2*virtioBlkSector)
	k.gic = &avpGIC{k: k}
	k.attachPCIe("VirtualMac2,1", &utilStore{size: virtioBlkSector, mem: make([]byte, virtioBlkSector)})
	b := k.pcie.disk
	if b == nil || b.role != virtioBlkRoleDisk || le.Uint64(b.v.config) != 2 {
		t.Fatal("restore disk not attached with the section's capacity")
	}
	const mutable = virtioBlkFlush | virtioBlkDiscard | virtioBlkWriteZeroes
	if b.v.deviceFeatures&(virtioBlkRO|mutable) != virtioBlkRO || b.punch {
		t.Fatalf("restore features %#x", b.v.deviceFeatures)
	}
	if err := b.store.writeAt(want, 0); err != syscall.EROFS {
		t.Fatalf("write to restore storage: %v", err)
	}
	if err := b.store.readAt(make([]byte, virtioBlkSector+1), virtioBlkSector); err == nil {
		t.Fatal("read past the section")
	}
	onMain(func() {
		header, data, status := k.malloc(16), k.malloc(virtioBlkSector), k.malloc(1)
		request := func(typ, sector uint64, expect byte, n uint32) {
			t.Helper()
			k.write(header, le64(typ, sector))
			k.write(status, []byte{0xff})
			bufs := []vringBuf{{header, 16, false}, {data, virtioBlkSector, typ == 0}, {status, 1, true}}
			written, ok := b.request(bufs)
			if got := k.read(status, 1)[0]; !ok || written != n || got != expect {
				t.Errorf("request %d at sector %d: completed %t, wrote %d, status %d", typ, sector, ok, written, got)
			}
		}
		request(0, 1, 0, virtioBlkSector+1)
		if !bytes.Equal(k.read(data, virtioBlkSector), want) {
			t.Error("read returned the wrong sector")
		}
		request(0, 2, 1, 1)
		request(0, 1<<55, 1, 1) // byte offset would wrap to zero
		request(1, 0, 1, 1)     // RO cannot be negotiated away
		if !bytes.Equal(k.read(data, virtioBlkSector), want) {
			t.Error("failed read altered DMA buffer")
		}
	})
}

func TestWritableBlockStorage(t *testing.T) {
	h := newPCIeHost(nil, avpPCIeAt["VirtualMac2,1"])
	path := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(path, make([]byte, virtioBlkSector), 0600); err != nil {
		t.Fatal(err)
	}
	disk := h.newDisk(path)
	h.disk = disk
	k := &kextHost{pcie: h}
	defer k.close()
	aux := h.newAuxStorage(&utilStore{mem: make([]byte, virtioBlkSector), size: virtioBlkSector})
	for _, b := range []*virtioBlock{disk, aux} {
		if b.v.deviceFeatures&(virtioBlkRO|virtioBlkFlush) != virtioBlkFlush {
			t.Fatalf("writable features %#x", b.v.deviceFeatures)
		}
		if err := b.store.writeAt([]byte{123}, virtioBlkSector-1); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if err := b.store.readAt(got[:], virtioBlkSector-1); err != nil || got[0] != 123 {
			t.Errorf("read after write: %d, %v", got[0], err)
		}
	}
	k.close()
	// Machine shutdown must release the image lock without waiting for GC.
	reopened := h.newDisk(path)
	reopened.store.file.Close()
}
