package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestVMRegionRecurseAndProtections(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Allocate 3 pages with PROT_NONE, protect middle page RW, touch it.
		addr, ok := p.alloc(3*pageSize, allocation{name: "test", deny: denied(0)})
		if !ok {
			t.Fatalf("alloc failed")
		}
		p.protect(addr+pageSize, addr+2*pageSize, protRead|protWrite)
		p.write(addr+pageSize, le32(0x12345678))

		// mach_vm_region_recurse (4815): V3 (21), V2 (19), V1 (17), V0 (16), SHORT (12), <12 error, past end.
		callRecurse := func(at uint64, depth, cnt uint32) migReply {
			body := make([]byte, 48)
			le.PutUint64(body[32:], at)
			le.PutUint32(body[40:], depth)
			le.PutUint32(body[44:], cnt)
			return migVMRegionRecurse(p, body)
		}
		for _, tc := range []struct {
			in, wantErr, wantOut uint32
		}{
			{11, kernInvalidArg, 0},
			{12, 0, 12},
			{15, 0, 12},
			{16, 0, 16},
			{17, 0, 17},
			{19, 0, 19},
			{21, 0, 21},
			{30, 0, 21},
		} {
			r := callRecurse(addr+pageSize, 0, tc.in)
			if got := le.Uint32(r.body[8:12]); got != tc.wantErr {
				t.Errorf("recurse(cnt=%d) err=%d, want %d", tc.in, got, tc.wantErr)
				continue
			}
			if tc.wantErr == 0 {
				if outCnt := le.Uint32(r.body[32:36]); outCnt != tc.wantOut {
					t.Errorf("recurse(cnt=%d) outCnt=%d, want %d", tc.in, outCnt, tc.wantOut)
				}
				if gotStart, gotSize := le.Uint64(r.body[12:20]), le.Uint64(r.body[20:28]); gotStart != addr+pageSize || gotSize != pageSize {
					t.Errorf("recurse(cnt=%d) range=%#x+%#x, want %#x+%#x", tc.in, gotStart, gotSize, addr+pageSize, pageSize)
				}
				if gotProt, gotMax := le.Uint32(r.body[36:40]), le.Uint32(r.body[40:44]); gotProt != 3 || gotMax != 7 {
					t.Errorf("recurse(cnt=%d) prot=%d/%d, want 3/7", tc.in, gotProt, gotMax)
				}
			}
		}
		if r := callRecurse(^uint64(0)-pageSize, 0, 21); le.Uint32(r.body[8:12]) != kernInvalidAddress {
			t.Errorf("recurse past end = %d, want KERN_INVALID_ADDRESS", le.Uint32(r.body[8:12]))
		}

		// mmap MAP_FIXED below 4 GB (__PAGEZERO) is refused with ENOMEM.
		for _, low := range []uint64{0, pageSize, 0x100000, exeBase - pageSize} {
			if got := sysMmap(p, []uint64{low, pageSize, protRead | protWrite, 0x1010, ^uint64(0), 0}); got != -eNOMEM {
				t.Errorf("mmap MAP_FIXED %#x = %d, want -ENOMEM(%d)", low, got, -eNOMEM)
			}
		}

		// madvise MADV_PAGEOUT (10) returns ENOTSUP.
		if got := sysMadvise(p, []uint64{addr + pageSize, pageSize, 10}); got != -eNOTSUP {
			t.Errorf("madvise(MADV_PAGEOUT) = %d, want -ENOTSUP(%d)", got, -eNOTSUP)
		}

		// Lower max_protection to R only on middle page, then verify:
		// 1) mach_make_memory_entry(RW) fails with KERN_PROTECTION_FAILURE (2).
		// 2) mach_make_memory_entry(R) succeeds, mach_vm_map(RW, RW) fails with KERN_INVALID_RIGHT (17),
		//    mach_vm_map(R, R) succeeds with prot=1 max=1.
		// 3) mach_vm_protect(..., VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY) makes it RW with max=3.
		if kr := p.vmProtect(addr+pageSize, pageSize, true, protRead); kr != 0 {
			t.Fatalf("vmProtect(max=R) = %d", kr)
		}
		mkEntry := func(off, sz uint64, how uint32) migReply {
			b := make([]byte, 68)
			le.PutUint64(b[48:], sz)
			le.PutUint64(b[56:], off)
			le.PutUint32(b[64:], how)
			return migMakeMemoryEntry(p, b)
		}
		if r := mkEntry(addr+pageSize, pageSize, protRead|protWrite); le.Uint32(r.body[8:12]) != kernProtFailure {
			t.Errorf("make_memory_entry(ro, RW) = %d, want KERN_PROTECTION_FAILURE(2)", le.Uint32(r.body[8:12]))
		}
		rEntry := mkEntry(addr+pageSize, pageSize, protRead)
		if !rEntry.complex {
			t.Fatalf("make_memory_entry(ro, R) failed: %x", rEntry.body)
		}
		entryPort := le.Uint32(rEntry.body[4:8])
		mkMap := func(port uint32, cur, maxp uint32) migReply {
			b := make([]byte, 100)
			le.PutUint32(b[28:], port)
			le.PutUint64(b[56:], pageSize)
			le.PutUint32(b[72:], 1) // VM_FLAGS_ANYWHERE
			le.PutUint32(b[88:], cur)
			le.PutUint32(b[92:], maxp)
			le.PutUint32(b[96:], inheritNone)
			return migVMMap(p, b)
		}
		if r := mkMap(entryPort, protRead|protWrite, protRead|protWrite); le.Uint32(r.body[8:12]) != kernInvalidRight {
			t.Errorf("vm_map(ro entry, RW/RW) = %d, want KERN_INVALID_RIGHT(17)", le.Uint32(r.body[8:12]))
		}
		if r := mkMap(entryPort, protRead, protRead|protWrite); le.Uint32(r.body[8:12]) != kernInvalidRight {
			t.Errorf("vm_map(ro entry, R/RW) = %d, want KERN_INVALID_RIGHT(17)", le.Uint32(r.body[8:12]))
		}
		rOK := mkMap(entryPort, protRead, protRead)
		if le.Uint32(rOK.body[8:12]) != 0 {
			t.Fatalf("vm_map(ro entry, R/R) failed: %x", rOK.body)
		}
		mappedAddr := le.Uint64(rOK.body[12:20])
		if reg := p.findRegion(mappedAddr); reg == nil || reg.prot() != protRead || reg.maxProt() != protRead {
			t.Errorf("mapped ro entry region prot=%d/%d, want 1/1", reg.prot(), reg.maxProt())
		}

		// VM_PROT_COPY on read-only shared mapping detaches into private writable copy without mutating source.
		if kr := p.vmProtect(mappedAddr, pageSize, false, protRead|protWrite); kr != kernProtFailure {
			t.Errorf("vmProtect(ro, RW without COPY) = %d, want 2", kr)
		}
		if kr := p.vmProtect(mappedAddr, pageSize, false, protRead|4|vmProtCopy); kr != kernProtFailure {
			t.Errorf("vmProtect(ro, RX|COPY) = %d, want 2", kr)
		}
		if kr := p.vmProtect(mappedAddr, pageSize, false, protRead|protWrite|vmProtCopy); kr != 0 {
			t.Fatalf("vmProtect(ro, RW|COPY) = %d, want 0", kr)
		}
		p.write(mappedAddr, le32(0xdeadbeef))
		if gotSrc := p.u32(addr + pageSize); gotSrc != 0x12345678 {
			t.Errorf("VM_PROT_COPY mutated source: got %#x, want 0x12345678", gotSrc)
		}
		if gotDst := p.u32(mappedAddr); gotDst != 0xdeadbeef {
			t.Errorf("VM_PROT_COPY dst = %#x, want 0xdeadbeef", gotDst)
		}
	})
}

func TestMappedFileDynamicGrowth(t *testing.T) {
	origRoom := mappedInitialRoom
	mappedInitialRoom = 2 * pageSize
	defer func() { mappedInitialRoom = origRoom }()

	t.Run("unicorn", func(t *testing.T) { testMappedFileGrowth(t, BackendUnicorn) })
	if backend := NativeBackend(); backend != "" && vmSetup() == nil {
		t.Run(string(backend), func(t *testing.T) { testMappedFileGrowth(t, backend) })
	}
}

func testMappedFileGrowth(t *testing.T, backend Backend) {
	_, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		path := filepath.Join(t.TempDir(), "grow.bin")
		host, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		// Map while empty. A nonempty file rounds the reservation up to
		// mappedGrowAlign and a four-page test never grows the backing.
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
		defer p.closeFD(n)
		mapped := sysMmap(p, []uint64{0, 4 * pageSize, protRead | protWrite, mapShared, n, 0})
		if mapped < 0 {
			t.Fatalf("mmap shared failed: %d", mapped)
		}
		addr := uint64(mapped)
		mf := p.m.mappedOf(host)
		if got := uint64(len(mf.shared.data)); got != mappedInitialRoom {
			t.Fatalf("initial room = %d, want %d", got, mappedInitialRoom)
		}
		if err := syscall.Ftruncate(host, pageSize); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Pwrite(host, []byte("head"), 0); err != nil {
			t.Fatal(err)
		}
		p.m.refreshOne(mf)
		if got := string(p.read(addr, 4)); got != "head" {
			t.Fatalf("initial read = %q, want head", got)
		}
		// The host grows the file while a guest store is still pending.
		p.write(addr+4, []byte("G"))
		if err := syscall.Ftruncate(host, 4*pageSize); err != nil {
			t.Fatal(err)
		}
		if _, err := syscall.Pwrite(host, []byte("tail"), 3*pageSize); err != nil {
			t.Fatal(err)
		}
		p.m.refreshOne(mf)
		if got := string(p.read(addr+3*pageSize, 4)); got != "tail" {
			t.Fatalf("after growth read page 3 = %q, want tail", got)
		}
		if got := string(p.read(addr, 5)); got != "headG" {
			t.Errorf("after growth read page 0 = %q, want headG", got)
		}
		p.write(addr+3*pageSize, []byte("DONE"))
		p.m.beforeRead(host)
		check := make([]byte, 4)
		if _, err := syscall.Pread(host, check, 3*pageSize); err != nil || string(check) != "DONE" {
			t.Fatalf("host file after write through grown mapping = %q (%v), want DONE", string(check), err)
		}
		check = make([]byte, 5)
		if _, err := syscall.Pread(host, check, 0); err != nil || string(check) != "headG" {
			t.Errorf("after writeback page 0 = %q (%v), want headG", check, err)
		}
	})
}

func TestMappedFileReadThenWritten(t *testing.T) {
	// A file mapped to be read, and then mapped again by a descriptor that can write it: what
	// is written through the second mapping reaches the file.
	p := newProcess(t)
	stored := false // a write that cannot be stored stops the machine, and the rest is not come to
	defer func() {
		if !stored {
			t.Error("what was written through the second mapping was not stored")
		}
	}()
	onMain(func() {
		path := filepath.Join(t.TempDir(), "index.bin")
		if err := os.WriteFile(path, make([]byte, pageSize), 0600); err != nil {
			t.Fatal(err)
		}
		reader, err := syscall.Open(path, syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(reader)
		writer, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(writer)
		r, w := p.newFD(&hostFileFD{fdBase: fdBase{path: path}, host: reader}), p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: writer})
		read := sysMmap(p, []uint64{0, pageSize, protRead, mapShared, r, 0})
		written := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, w, 0})
		if read < 0 || written < 0 {
			t.Fatalf("mmap shared: %d to read, %d to write", read, written)
		}
		p.read(uint64(read), 1)
		if p.writeFilePage(uint64(read)/pageSize) || p.mincorePage(uint64(read), nil) != mincoreIn|mincoreLookedAt {
			t.Fatal("a denied store dirtied the read-only mapping")
		}
		p.write(uint64(written), []byte("DONE"))
		if got := string(p.read(uint64(read), 4)); got != "DONE" {
			t.Errorf("the mapping to read after a write through the other = %q", got)
		}
		p.m.beforeRead(reader)
		check := make([]byte, 4)
		if _, err := syscall.Pread(reader, check, 0); err != nil || string(check) != "DONE" {
			t.Errorf("the file after a write through the second mapping = %q (%v)", check, err)
		}
		stored = true
		p.closeFD(r)
		p.closeFD(w)
	})
}

func TestMappedFileStoredWhenLetGoOrAtEnd(t *testing.T) {
	// What is written through a file's mapping reaches the file when its last mapping goes, and
	// for one still mapped when the machine ends.
	p := newProcess(t)
	onMain(func() {
		dir := t.TempDir()
		check := func(path, want string) {
			t.Helper()
			got, err := os.ReadFile(path)
			if err != nil || string(got[:4]) != want {
				t.Errorf("%s = %q (%v), want %q", filepath.Base(path), got[:4], err, want)
			}
		}
		mapWritten := func(name string) (string, uint64, uint64) {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, make([]byte, pageSize), 0600); err != nil {
				t.Fatal(err)
			}
			host, err := syscall.Open(path, syscall.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
			at := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, n, 0})
			if at < 0 {
				t.Fatalf("mmap shared: %d", at)
			}
			p.write(uint64(at), []byte("DONE"))
			return path, n, uint64(at)
		}
		gone, goneFD, goneAt := mapWritten("gone.bin")
		kept, keptFD, _ := mapWritten("kept.bin")
		p.closeFD(goneFD)
		p.closeFD(keptFD)
		if r := sysMunmap(p, []uint64{goneAt, pageSize}); r != 0 {
			t.Fatalf("munmap = %d", r)
		}
		p.m.runDeferred()
		check(gone, "DONE")
		p.m.closeMapped()
		check(kept, "DONE")
	})
}

func TestVMMapZeroAndShareProtNone(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. mach_vm_map with size == 0 and fixed-address overflow -> KERN_INVALID_ARGUMENT.
		mapReq := func(addr, size uint64, flags uint32) uint32 {
			b := make([]byte, 100)
			le.PutUint64(b[48:], addr)
			le.PutUint64(b[56:], size)
			le.PutUint32(b[72:], flags)
			le.PutUint32(b[88:], protRead|protWrite)
			le.PutUint32(b[92:], protRead|protWrite)
			return le.Uint32(migVMMap(p, b).body[8:])
		}
		if kr := mapReq(0, 0, 1); kr != kernInvalidArg {
			t.Fatalf("migVMMap(size=0) = %d, want KERN_INVALID_ARGUMENT (4)", kr)
		}
		if kr := mapReq(^uint64(0xfff), pageSize, 0); kr != kernInvalidArg {
			t.Fatalf("migVMMap(fixed overflow) = %d, want KERN_INVALID_ARGUMENT (4)", kr)
		}

		// 2. Sharing/remapping a PROT_NONE region (both unmapped and previously materialized)
		// must not fault inside p.share.
		base, ok := p.vmMap(0, 2*pageSize, 0, 1, allocation{name: "prot-none-src"})
		if !ok {
			t.Fatal("vmMap failed")
		}
		// Materialize page 0 with known data, leave page 1 unmapped, then set both PROT_NONE.
		p.write(base, []byte("secret"))
		if kr := p.vmProtect(base, 2*pageSize, false, 0); kr != 0 {
			t.Fatalf("vmProtect(PROT_NONE) = %d", kr)
		}
		// An entry is of what the memory allows as it stands (measured natively, macOS 27.2):
		// asked for reading or writing of memory that allows nothing it fails; asked for
		// nothing it is made, and maps for nothing.
		entryBody := make([]byte, 68)
		le.PutUint64(entryBody[48:], 2*pageSize)
		le.PutUint64(entryBody[56:], base)
		for _, how := range []uint32{protRead | protWrite, protRead, protIsMask | protRead | protWrite} {
			le.PutUint32(entryBody[64:], how)
			if rep := migMakeMemoryEntry(p, entryBody); rep.complex || le.Uint32(rep.body[8:]) != kernProtFailure {
				t.Fatalf("migMakeMemoryEntry(%#x) on PROT_NONE = %x, want KERN_PROTECTION_FAILURE", how, rep.body)
			}
		}
		le.PutUint32(entryBody[64:], 0)
		entryRep := migMakeMemoryEntry(p, entryBody)
		if !entryRep.complex {
			t.Fatalf("migMakeMemoryEntry for nothing on PROT_NONE failed: %x", entryRep.body)
		}
		entryPort := le.Uint32(entryRep.body[4:])
		mb := make([]byte, 100)
		le.PutUint32(mb[28:], entryPort)
		le.PutUint64(mb[56:], 2*pageSize)
		le.PutUint32(mb[72:], 1)
		le.PutUint32(mb[88:], protRead)
		le.PutUint32(mb[92:], protRead)
		if kr := le.Uint32(migVMMap(p, mb).body[8:]); kr != kernInvalidRight {
			t.Fatalf("migVMMap for reading of an entry made for nothing = %d, want KERN_INVALID_RIGHT", kr)
		}

		// Memory held to reading, asked for reading and writing: the failure, and with the mask
		// an entry that maps for reading and no more, of the same memory.
		ro, ok := p.vmMap(0, pageSize, protRead|protWrite, 1, allocation{name: "held to reading"})
		if !ok {
			t.Fatal("vmMap failed")
		}
		p.write(ro, []byte("secret"))
		if kr := p.vmProtect(ro, pageSize, true, protRead); kr != 0 {
			t.Fatalf("vmProtect(max read) = %d", kr)
		}
		le.PutUint64(entryBody[48:], pageSize)
		le.PutUint64(entryBody[56:], ro)
		le.PutUint32(entryBody[64:], 0x400000|protRead|protWrite)
		if rep := migMakeMemoryEntry(p, entryBody); rep.complex || le.Uint32(rep.body[8:]) != kernProtFailure {
			t.Fatalf("migMakeMemoryEntry for writing of memory held to reading = %x", rep.body)
		}
		le.PutUint32(entryBody[64:], 0x400000|protIsMask|protRead|protWrite)
		masked := migMakeMemoryEntry(p, entryBody)
		if !masked.complex {
			t.Fatalf("migMakeMemoryEntry as a mask of memory held to reading failed: %x", masked.body)
		}
		le.PutUint32(mb[28:], le.Uint32(masked.body[4:]))
		le.PutUint64(mb[56:], pageSize)
		le.PutUint32(mb[88:], protRead|protWrite)
		le.PutUint32(mb[92:], protRead|protWrite)
		if kr := le.Uint32(migVMMap(p, mb).body[8:]); kr != kernInvalidRight {
			t.Fatalf("migVMMap for writing of a masked entry = %d, want KERN_INVALID_RIGHT", kr)
		}
		// Mapped with a mask it is as much as the entry allows, each protection by its own.
		le.PutUint32(mb[88:], protRead|protWrite)
		le.PutUint32(mb[92:], protIsMask|protRead|protWrite)
		if kr := le.Uint32(migVMMap(p, mb).body[8:]); kr != kernInvalidRight {
			t.Fatalf("migVMMap for writing, with the mask in the maximum alone = %d, want KERN_INVALID_RIGHT", kr)
		}
		le.PutUint32(mb[88:], protIsMask|protRead|protWrite)
		le.PutUint32(mb[92:], protIsMask|protRead|protWrite)
		mrep := migVMMap(p, mb)
		if kr := le.Uint32(mrep.body[8:]); kr != 0 {
			t.Fatalf("migVMMap as a mask of a masked entry = %d", kr)
		}
		if r := p.findRegion(le.Uint64(mrep.body[12:])); r == nil || r.prot() != protRead || r.maxProt() != protRead {
			t.Fatalf("mapped as a mask, the memory is not for reading alone")
		}
		le.PutUint32(mb[88:], protRead)
		le.PutUint32(mb[92:], protRead)
		mrep = migVMMap(p, mb)
		if kr := le.Uint32(mrep.body[8:]); kr != 0 {
			t.Fatalf("migVMMap for reading of a masked entry = %d", kr)
		}
		if got := string(p.read(le.Uint64(mrep.body[12:]), 6)); got != "secret" {
			t.Fatalf("the masked entry's memory = %q, want secret", got)
		}
	})
}

func TestMincorePageWiseMixedDataAndBSS(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const vec = dataAddr + 0x100
		// Enable pageWise via an initial mincore call on an unmapped address.
		if got := p.result(t, "mincore", 0, pageSize, vec); got != 0 {
			t.Fatalf("initial mincore = %d", got)
		}
		// Map a 4-page fileRegion with 1 page of initialized data and 3 pages of trailing BSS.
		initData := make([]byte, pageSize)
		initData[0] = 0x42
		base, ok := p.alloc(4*pageSize, allocation{kind: fileRegion, data: initData, name: "data+bss"})
		if !ok {
			t.Fatal("alloc failed")
		}
		// Fault the initialized page; trailing BSS pages must not be pulled into mapped/along.
		if got := p.read(base, 1)[0]; got != 0x42 {
			t.Fatalf("data[0] = %#x, want 0x42", got)
		}
		if got := p.result(t, "mincore", base+pageSize, 3*pageSize, vec); got != 0 {
			t.Fatalf("mincore on untouched BSS = %d, want 0", got)
		}
		for i, b := range p.read(vec, 3) {
			if b != mincoreAnonymous {
				t.Errorf("BSS page %d mincore = %#x, want %#x", i, b, mincoreAnonymous)
			}
		}
	})
}

func TestMappedFileHostChanges(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		path := filepath.Join(t.TempDir(), "host-edits")
		if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: fd})
		defer p.closeFD(n)
		start := sysMmap(p, []uint64{0, 2 * pageSize, protRead | protWrite, mapShared, n, 0})
		if start < 0 {
			t.Fatalf("mmap: %d", start)
		}
		addr := uint64(start)
		p.write(addr+1, []byte("G"))
		if _, err := syscall.Pwrite(fd, []byte("H"), 0); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Ftruncate(fd, pageSize+1); err != nil {
			t.Fatal(err)
		}
		p.m.refreshMapped()
		if got := string(p.read(addr, 3)); got != "HGc" {
			t.Fatalf("after host edit and growth: %q", got)
		}
		p.write(addr+pageSize, []byte("Z"))
		if err := syscall.Ftruncate(fd, 2); err != nil {
			t.Fatal(err)
		}
		p.m.refreshMapped()
		mf := p.m.beforeRead(fd)
		if mf.valid() != pageSize || p.isMapped(addr+pageSize) {
			t.Fatal("truncated page still mapped")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != "HG" {
			t.Fatalf("after truncation: %q, %v", b, err)
		}
	})
}

// A process with a shared file needs to be preemptible, but its
// mapping alone must not start instruction counting in another task.
func TestMappedFileCounting(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		q.stopped = true
		path := filepath.Join(t.TempDir(), "shared")
		host, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path}, host: host})
		at := sysMmap(p, []uint64{0, 3 * pageSize, protRead, mapShared, n, 0})
		p.closeFD(n)
		if at < 0 || !p.counted() {
			t.Fatalf("mapping %d did not enable preemption", at)
		}
		addr := uint64(at)
		p.unmap(addr+pageSize, addr+2*pageSize)
		if p.sharedFileRegions != 2 {
			t.Errorf("partial unmap left %d regions", p.sharedFileRegions)
		}
		p.stopped, q.stopped = true, false
		if q.counted() {
			t.Error("idle owner's mapping started counting unrelated instructions")
		}
		p.stopped = false
		if !q.counted() {
			t.Error("runnable competitor no longer preempts")
		}
		q.stopped = true
		p.unmap(addr, addr+3*pageSize)
		p.cpu.until = time.Time{} // skip the linger after the last mapping
		if p.sharedFileRegions != 0 || p.counted() {
			t.Error("unmapped process still counted")
		}
	})
}

// A thread waiting on a byte may be the machine's only runnable
// thread. No syscall, timer or competing thread can end its turn.
func TestMappedFileSpin(t *testing.T) {
	t.Run("unicorn", func(t *testing.T) { testMappedFileSpin(t, BackendUnicorn) })
	if backend := NativeBackend(); backend != "" && vmSetup() == nil {
		t.Run(string(backend), func(t *testing.T) { testMappedFileSpin(t, backend) })
	}
}

func testMappedFileSpin(t *testing.T, backend Backend) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spin")
	if err := os.WriteFile(path, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, backend, t.TempDir(), dir, "")
	onMain(func() {
		fd := p.doOpen("/var/mobile/test/spin", 0, 0)
		at := sysMmap(p, []uint64{0, pageSize, protRead, mapShared, uint64(fd), 0})
		if fd < 0 || at < 0 {
			t.Fatalf("open %d, mmap %d", fd, at)
		}
		p.closeFD(uint64(fd))
		p.write(codeAddr, le32(0x39400020, 0x17FFFFFF)) // ldrb w0, [x1] and branch back
		p.setX(0, 0)
		p.setX(1, uint64(at))
		p.current.pc, m.running = codeAddr, p
		m.deadline = m.clock.now().Add(2 * time.Second)
		run := func() (err error) {
			defer guard(&err)
			p.step()
			return nil
		}
		// A vCPU can be preempted during the first page fault, before
		// executing the load. Wait for the first observation as well.
		for p.x(0) == 0 {
			if err := run(); err != nil {
				t.Fatalf("first read: %v", err)
			}
		}
		if got := p.x(0); got != 'a' {
			t.Fatalf("first read %#x, want 'a'", got)
		}
		// Grow as well so hosts with coarse timestamps see the edit.
		if err := os.WriteFile(path, []byte("bc"), 0600); err != nil {
			t.Fatal(err)
		}
		for p.x(0) == 'a' {
			if err := run(); err != nil {
				t.Fatalf("host edit missed: %v", err)
			}
		}
		if got := p.x(0); got != 'b' {
			t.Errorf("read %#x after host edit, want 'b'", got)
		}
	})
}

func TestMappedFileWriteKeepsStores(t *testing.T) {
	// A store through a mapping that lands while a write by a descriptor is brought into the
	// mapping (another vCPU's, between beforeRead and afterWrite) is kept, beside the written
	// bytes and in the same word as them; and a store to a written byte of what the file held
	// before is no store, which the write wins.
	p := newProcess(t)
	onMain(func() {
		path := filepath.Join(t.TempDir(), "shm.bin")
		if err := os.WriteFile(path, make([]byte, 2*pageSize), 0600); err != nil {
			t.Fatal(err)
		}
		host, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(host)
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
		mapped := sysMmap(p, []uint64{0, 2 * pageSize, protRead | protWrite, mapShared, n, 0})
		if mapped < 0 {
			t.Fatalf("mmap shared: %d", mapped)
		}
		addr := uint64(mapped)
		for _, whole := range []bool{false, true} {
			mf := p.m.beforeRead(host)
			p.write(addr+5, []byte{0xa5})          // the same word as the write
			p.write(addr+pageSize+8, []byte{0x5a}) // another page
			if _, err := syscall.Pwrite(host, []byte("abc"), 0); err != nil {
				t.Fatal(err)
			}
			if whole {
				p.m.afterWrite(mf, 0, wholeFile)
			} else {
				p.m.afterWrite(mf, 0, 3)
			}
			if got := p.read(addr, 6); string(got[:3]) != "abc" || got[5] != 0xa5 {
				t.Errorf("whole=%v: the mapping after the write = %q, want abc with 0xa5 at 5", whole, got)
			}
			if got := p.read(addr+pageSize+8, 1)[0]; got != 0x5a {
				t.Errorf("whole=%v: a store in another page = %#x, want 0x5a", whole, got)
			}
			p.m.beforeRead(host)
			check := make([]byte, pageSize+9)
			if _, err := syscall.Pread(host, check, 0); err != nil || check[5] != 0xa5 || check[pageSize+8] != 0x5a {
				t.Errorf("whole=%v: the file after the stores were written out = %q (%v)", whole, check[:6], err)
			}
			p.write(addr, make([]byte, 6))
			p.write(addr+pageSize+8, []byte{0})
		}
		p.closeFD(n)
	})
}

func TestMergeFile(t *testing.T) {
	data := []byte("0123456789abcdefXYZ\x00\x00\x00\x00\x00")
	was := []byte("3456789ab")
	now := []byte("3__67_9AB")
	data[5] = '!' // a store where the file changed too: kept
	data[6] = '?' // a store where it did not: kept
	mergeFile(data, was, now, 3)
	if got, want := string(data[:16]), "0123_!?7_9ABcdef"; got != want {
		t.Errorf("merged = %q, want %q", got, want)
	}
}

func TestMappedFileLetGoWhenEndedMemoryIsGivenBack(t *testing.T) {
	// A process that ends still mapping a file is the last to map it: the file is written out
	// and let go once its memory is given back, not only at the next munmap of anything.
	m, p := newOverlayTestMachine(t, nil)
	onMain(func() {
		path := filepath.Join(t.TempDir(), "ended.bin")
		if err := os.WriteFile(path, make([]byte, pageSize), 0600); err != nil {
			t.Fatal(err)
		}
		host, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
		at := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, n, 0})
		if at < 0 {
			t.Fatalf("mmap shared: %d", at)
		}
		p.write(uint64(at), []byte("DONE"))
		p.closeFD(n)
		p.giveBackMemory()
		m.runDeferred()
		if len(m.mappedFiles) != 0 {
			t.Errorf("%d mapped files kept after the last mapping's memory was given back", len(m.mappedFiles))
		}
		if got, err := os.ReadFile(path); err != nil || string(got[:4]) != "DONE" {
			t.Errorf("the file = %q (%v), want DONE", got[:4], err)
		}
	})
}

// A mapped file is looked at again only once the host's kqueue tells of a change to it, by
// whoever made it: here another descriptor of the host's, and its name.
func TestMappedFileHostWatch(t *testing.T) {
	w := newHostWatch()
	if w == nil {
		t.Skip("the host has no kqueue")
	}
	w.close()
	p := newProcess(t)
	onMain(func() {
		path := filepath.Join(t.TempDir(), "watched")
		if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: fd})
		defer p.closeFD(n)
		start := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, n, 0})
		if start < 0 {
			t.Fatalf("mmap: %d", start)
		}
		addr := uint64(start)
		p.m.refreshMapped()
		mf := p.m.beforeRead(fd)
		if !mf.watched.on {
			t.Fatal("the mapped file is not watched")
		}
		// Unchanged, it is not looked at: the time of change it was last seen with, made
		// another, is not seen again and put back.
		mf.mtime--
		seen := mf.mtime
		p.m.refreshMapped()
		if mf.mtime != seen {
			t.Fatal("an unchanged file was looked at again")
		}
		other, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if _, err := other.WriteAt([]byte("X"), 2); err != nil {
			t.Fatal(err)
		}
		p.m.refreshMapped()
		if got := string(p.read(addr, 3)); got != "abX" {
			t.Fatalf("after a write by another descriptor: %q", got)
		}
		if err := os.Truncate(path, 1); err != nil {
			t.Fatal(err)
		}
		p.m.refreshMapped()
		if got := string(p.read(addr, 3)); got != "a\x00\x00" {
			t.Fatalf("after a cut by name: %q", got)
		}
	})
}

// Memory of no file comes in a page at a time whether or not the process has asked mincore, so a
// page beside one touched is not there to be asked of (mach_vm_page_range_query, mincore).
func TestAnonymousPagesComeSingly(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		base, ok := p.alloc(4*pageSize, allocation{kind: zeroRegion, name: "anonymous"})
		if !ok {
			t.Fatal("alloc failed")
		}
		p.write(base+pageSize+9, []byte{1})
		if p.pageWise {
			t.Fatal("the process asked mincore")
		}
		for i := uint64(0); i < 4; i++ {
			_, here := p.mapped[base/pageSize+i]
			if here != (i == 1) {
				t.Errorf("page %d here: %v", i, here)
			}
		}
		if len(p.along) != 0 {
			t.Errorf("pages beside one touched: %v", p.along)
		}
	})
}
