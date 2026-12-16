//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestNativeVMCopy copies with mach_vm_copy as a native engine does it, page to page: unaligned
// and across pages, onto code that is then run, onto a page of a file mapped shared, and, the
// slow way, onto memory overlapping where it is copied from, at its own address or another.
func TestNativeVMCopy(t *testing.T) {
	requireNative(t)
	p := newProcess(t)
	if _, native := p.uc.(*vmEngine); !native {
		t.Skip("not a native engine")
	}
	vmCopy := func(from, size, to uint64) {
		t.Helper()
		body := make([]byte, 56)
		le.PutUint64(body[32:], from)
		le.PutUint64(body[40:], size)
		le.PutUint64(body[48:], to)
		if r := migVMCopy(p, body); le.Uint32(r.body[len(r.body)-4:]) != 0 {
			t.Fatalf("vm_copy %#x+%#x to %#x: %#x", from, size, to, le.Uint32(r.body[len(r.body)-4:]))
		}
	}
	onMain(func() {
		pattern := make([]byte, 3*pageSize)
		for i := range pattern {
			pattern[i] = byte(i*7 + i>>8)
		}
		src, ok := p.alloc(3*pageSize, allocation{name: "from", deny: denied(protRead | protWrite)})
		dst, ok2 := p.alloc(3*pageSize, allocation{name: "to", deny: denied(protRead | protWrite)})
		if !ok || !ok2 {
			t.Fatal("alloc")
		}
		p.write(src, pattern)

		// Unaligned, across two page boundaries of each.
		const from, size, to = 100, 2*pageSize + 300, 5000
		if !p.copyWithin(dst+to, src+from, size) {
			t.Fatal("copyWithin took the slow way for memory that does not overlap")
		}
		want := make([]byte, 3*pageSize)
		copy(want[to:], pattern[from:from+size])
		if got := p.read(dst, 3*pageSize); !bytes.Equal(got, want) {
			t.Fatalf("after the unaligned copy the destination differs at %d", firstDiff(got, want))
		}

		// Onto code: what runs is what was copied.
		code, ok := p.alloc(pageSize, allocation{name: "code", deny: denied(protAll)})
		if !ok {
			t.Fatal("alloc code")
		}
		p.write(code, le32(0xD2800020, 0xD503201F)) // mov x0, #1; nop
		if err := p.uc.start(code, code+4, 1_000_000); err != nil || p.x(0) != 1 {
			t.Fatalf("first run: x0 = %d, %v", p.x(0), err)
		}
		p.write(src, le32(0xD2800540)) // mov x0, #42
		gen := p.uc.(*vmEngine).icacheGen.Load()
		vmCopy(src, 4, code)
		if p.uc.(*vmEngine).icacheGen.Load() == gen {
			t.Error("code copied over code did not have the instruction cache made new")
		}
		if err := p.uc.start(code, code+4, 1_000_000); err != nil || p.x(0) != 42 {
			t.Fatalf("code copied over code: x0 = %d, %v (want 42)", p.x(0), err)
		}

		// Onto a page of a file mapped shared: the file has it.
		path := filepath.Join(t.TempDir(), "shared.bin")
		if err := os.WriteFile(path, make([]byte, 2*pageSize), 0600); err != nil {
			t.Fatal(err)
		}
		host, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(host)
		fd := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
		mapped := sysMmap(p, []uint64{0, 2 * pageSize, protRead | protWrite, mapShared, fd, 0})
		if mapped < 0 {
			t.Fatalf("mmap shared: %d", mapped)
		}
		p.read(uint64(mapped), 2*pageSize) // brought in to be read: a write must dirty it
		for i := range uint64(2) {
			if bits := p.mincorePage(uint64(mapped)+i*pageSize, nil); bits&mincoreWritten != 0 {
				t.Fatalf("page %d of the file is written before the copy (%#x)", i, bits)
			}
		}
		p.write(src, []byte("COPIED ACROSS"))
		vmCopy(src, 13, uint64(mapped)+pageSize-6)
		for i := range uint64(2) {
			if bits := p.mincorePage(uint64(mapped)+i*pageSize, nil); bits&mincoreWritten == 0 {
				t.Errorf("page %d of the file is not written after the copy into it (%#x)", i, bits)
			}
		}
		p.m.beforeRead(host)
		check := make([]byte, 13)
		if _, err := syscall.Pread(host, check, pageSize-6); err != nil || string(check) != "COPIED ACROSS" {
			t.Fatalf("the file after vm_copy into its mapping = %q (%v)", check, err)
		}

		// The same file mapped twice: two ranges that do not overlap are the same memory, and
		// what is copied is what was there before.
		again := sysMmap(p, []uint64{0, 2 * pageSize, protRead | protWrite, mapShared, fd, 0})
		if again < 0 {
			t.Fatalf("mmap shared again: %d", again)
		}
		p.write(uint64(mapped), pattern[:2*pageSize])
		vmCopy(uint64(mapped), pageSize+50, uint64(again)+100)
		want = append([]byte(nil), pattern[:2*pageSize]...)
		copy(want[100:], pattern[:pageSize+50])
		if got := p.read(uint64(mapped), 2*pageSize); !bytes.Equal(got, want) {
			t.Fatalf("after a copy between two mappings of one file it differs at %d", firstDiff(got, want))
		}
		p.closeFD(fd)

		// Overlapping: what is copied is what was there before.
		p.write(dst, pattern)
		if p.copyWithin(dst+100, dst, pageSize+50) {
			t.Fatal("copyWithin copied overlapping memory")
		}
		vmCopy(dst, pageSize+50, dst+100)
		want = append([]byte(nil), pattern...)
		copy(want[100:], pattern[:pageSize+50])
		if got := p.read(dst, 3*pageSize); !bytes.Equal(got, want) {
			t.Fatalf("after the overlapping copy the destination differs at %d", firstDiff(got, want))
		}
	})
}

func firstDiff(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

