package emulator

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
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
	if b.v.deviceFeatures&(virtioBlkRO|virtioBlkFlush) != virtioBlkFlush || b.punch {
		t.Fatalf("restore features %#x", b.v.deviceFeatures)
	}
	if err := b.store.readAt(make([]byte, virtioBlkSector+1), virtioBlkSector); err == nil {
		t.Fatal("read past the section")
	}
	if err := b.store.writeAt(make([]byte, virtioBlkSector+1), virtioBlkSector); err == nil {
		t.Fatal("write past the section")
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
		written := bytes.Repeat([]byte{0x17}, virtioBlkSector)
		k.write(data, written)
		request(1, 0, 0, 1)
		k.write(data, make([]byte, virtioBlkSector))
		request(0, 0, 0, virtioBlkSector+1)
		if !bytes.Equal(k.read(data, virtioBlkSector), written) {
			t.Error("a sector written reads back otherwise")
		}
		request(0, 1, 0, virtioBlkSector+1)
		if !bytes.Equal(k.read(data, virtioBlkSector), want) {
			t.Error("a write reached the sector beside it")
		}
	})
	if !bytes.Equal(source[virtioBlkSector:2*virtioBlkSector], bytes.Repeat([]byte{0xab}, virtioBlkSector)) {
		t.Error("a write reached the restore image")
	}
}

// TestDiskWrites: a disk's writes, in part of a block or across blocks, read back over the
// image, last in their file from one run to the next, and are copied from a base's.
func TestDiskWrites(t *testing.T) {
	const size = 3*diskWritesBlock + 512 // the last block is short
	image := bytes.Repeat([]byte{0xab}, size)
	run := func(dir, base string, check func(w *diskWrites, read func([]byte, uint64) error)) {
		t.Helper()
		w, err := openDiskWrites(dir, base, size)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		read := func(p []byte, at uint64) error {
			copy(p, image[at:])
			return w.over(p, at)
		}
		check(w, read)
	}
	a, b := t.TempDir(), t.TempDir()
	run(a, "", func(w *diskWrites, read func([]byte, uint64) error) {
		if err := w.write(bytes.Repeat([]byte{1}, 100), diskWritesBlock-50, read); err != nil {
			t.Fatal(err)
		}
		if err := w.write([]byte{2, 3}, size-2, read); err != nil {
			t.Fatal(err)
		}
	})
	want := bytes.Clone(image)
	copy(want[diskWritesBlock-50:], bytes.Repeat([]byte{1}, 100))
	copy(want[size-2:], []byte{2, 3})
	for _, dirs := range [][2]string{{a, ""}, {b, a}, {b, "missing"}, {"", a}} {
		run(dirs[0], dirs[1], func(w *diskWrites, read func([]byte, uint64) error) {
			got := make([]byte, size)
			if err := read(got, 0); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%v: the disk reads otherwise than written (%v)", dirs, err)
			}
			if w.has(2) {
				t.Errorf("%v: a block not written is marked so", dirs)
			}
		})
	}
	if _, err := openDiskWrites(a, "", size+diskWritesBlock); err == nil {
		t.Error("writes to a disk of another size were taken")
	}
	run("", "", func(w *diskWrites, read func([]byte, uint64) error) {
		if err := w.write(nil, diskWritesBlock+7, read); err != nil || w.has(1) {
			t.Errorf("a write of nothing marked its block written (%v)", err)
		}
		if err := w.write([]byte{9}, 7, read); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 9)
		if err := read(got, 0); err != nil || got[7] != 9 || got[6] != 0xab || got[8] != 0xab {
			t.Errorf("in memory: %x, %v", got, err)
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
