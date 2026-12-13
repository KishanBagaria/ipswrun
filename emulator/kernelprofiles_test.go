package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// collection builds a collection of sandbox profiles in the shape kernelProfiles reads, with a
// header of the given length and records of the given length.
func collection(names []string, header, record, nodes int) []byte {
	c := make([]byte, header+len(names)*record+nodes*8)
	le.PutUint16(c, collectionMagic)
	le.PutUint16(c[2:], uint16(nodes))
	le.PutUint16(c[header-10:], uint16(len(names)))
	for len(c)%8 != 0 {
		c = append(c, 0)
	}
	pool := len(c)
	c = append(c, 2, 0, 'x', 0, 0, 0, 0, 0)       // a string that is no profile's name
	for i, name := range slices.Backward(names) { // not in the records' order
		for len(c)%8 != 0 {
			c = append(c, 0)
		}
		le.PutUint16(c[header+i*record:], uint16((len(c)-pool)/8))
		c = le.AppendUint16(c, uint16(len(name)+1))
		c = append(append(c, name...), 0)
	}
	return append(c, make([]byte, 64)...)
}

func TestKernelProfiles(t *testing.T) {
	want := []string{"com.apple.opendirectoryd", "com.openssh.sshd", "no-network", "pure-computation"}
	for _, shape := range []struct{ header, record, nodes int }{{0x14, 0x1a0, 0xf0}, {0x0e, 0x30, 3}, {0x18, 0x202, 5}} {
		kc := append(make([]byte, 4096), collection(want, shape.header, shape.record, shape.nodes)...)
		got, err := kernelProfiles(kc)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("a collection with a header of %#x and records of %#x: %v, %v", shape.header, shape.record, got, err)
		}
	}
	// The first collection is the kernel's; one after it is of other profiles.
	first, second := collection(want, 0x14, 0x40, 9), collection([]string{"tests-allow", "tests-deny", "tests-empty"}, 0x14, 0x40, 9)
	if got, err := kernelProfiles(append(first, second...)); err != nil || !slices.Equal(got, want) {
		t.Errorf("two collections: %v, %v", got, err)
	}
	// A record with a number in it that is no node's is no profile's.
	bad := collection(want, 0x14, 0x40, 9)
	le.PutUint16(bad[0x14+0x40+recordHead:], 9)
	if got, _ := kernelProfiles(bad); got != nil {
		t.Errorf("a record that names a node there is not: %v", got)
	}
	if got, err := kernelProfiles(make([]byte, 1<<16)); err == nil {
		t.Errorf("a kernelcache with no collection: %v", got)
	}
	// Two names the same are no collection, and nor is a record that leads to no name.
	if got, _ := kernelProfiles(collection([]string{"a.b", "a.b", "c.d"}, 0x14, 0x40, 1)); got != nil {
		t.Errorf("a collection that names a profile twice: %v", got)
	}

	// An iOS-shaped builtin collection with large pre-profile tables (start > 64) followed by an
	// autobox collection: the first (builtin) collection is taken.
	iosNames := []string{"baseline", "afcd", "ftp-proxy-embedded", "com.apple.networkserviceproxy", "wifiFirmwareLoader"}
	iosHeader, iosOps := 730, 204
	iosRecord, iosNodes := 8+2*iosOps, 40862
	iosCol := make([]byte, iosHeader+len(iosNames)*iosRecord+iosNodes*8)
	le.PutUint16(iosCol[0:], collectionMagic)
	le.PutUint16(iosCol[2:], uint16(iosNodes))
	iosCol[4] = byte(iosOps)
	le.PutUint16(iosCol[10:], uint16(len(iosNames)))
	for len(iosCol)%8 != 0 {
		iosCol = append(iosCol, 0)
	}
	pool := len(iosCol)
	for i, name := range slices.Backward(iosNames) {
		for len(iosCol)%8 != 0 {
			iosCol = append(iosCol, 0)
		}
		le.PutUint16(iosCol[iosHeader+i*iosRecord:], uint16((len(iosCol)-pool)/8))
		iosCol = le.AppendUint16(iosCol, uint16(len(name)+1))
		iosCol = append(append(iosCol, name...), 0)
	}
	iosCol = append(iosCol, make([]byte, 64)...)
	autobox := collection([]string{"AAUIViewService", "coredatad", "ZhuGeService"}, 24, 416, 128)
	if got, err := kernelProfiles(append(iosCol, autobox...)); err != nil || !slices.Equal(got, iosNames) {
		t.Errorf("iOS-shaped collection with large pre-profile tables: %v, %v", got, err)
	}

	// A Mac's own kernelcache, unpacked (ipsw kernel dec), where there is one to read: the 14
	// names its kernel was measured to have on macOS 27.2.1.
	path := os.Getenv("IPSWRUN_KERNELCACHE")
	if path == "" {
		return
	}
	kc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kernelProfiles(kc)
	t.Logf("%d profiles: %v (%v)", len(got), got, err)
	if os.Getenv("IPSWRUN_KERNELCACHE_BUILD") == "26B131" {
		measured := []string{"com.apple.corebrightnessd", "com.apple.dext", "com.apple.endpointsecurity.endpointsecurityd", "com.apple.oahd", "com.apple.oahd-helper", "com.apple.oahd-root-helper",
			"com.apple.opendirectoryd", "com.apple.sandboxd", "com.openssh.sshd", "no-internet", "no-network", "no-write", "no-write-except-temporary", "pure-computation"}
		slices.Sort(got)
		if !slices.Equal(got, measured) {
			t.Errorf("the profiles of macOS 27.2.1: %v", got)
		}
	}
}

// syntheticSandboxFileset builds a minimal MH_FILESET Mach-O containing a com.apple.security.sandbox
// kext entry with the given symbol names in its LC_SYMTAB.
func syntheticSandboxFileset(syms []string) []byte {
	const (
		kcBase   = uint64(0xfffffe0007004000)
		kextOff  = 0x1000
		lcSymtab = 0x2
		cpuARM64 = 0x0100000c
		machKext = 0xb
	)
	// Build sub-Mach-O at kextOff with header (32B) + LC_SYMTAB (24B) + nlist_64[] + string table.
	strtab := []byte{0}
	strOffs := make([]uint32, len(syms))
	for i, s := range syms {
		strOffs[i] = uint32(len(strtab))
		strtab = append(append(strtab, s...), 0)
	}
	symOff := uint32(kextOff + 0x100)
	strOff := symOff + uint32(len(syms)*16)
	total := int(strOff) + len(strtab)
	buf := make([]byte, total)

	// Top-level MH_FILESET header (32 bytes) + 1 LC_FILESET_ENTRY (32 + aligned entry_id = 64 bytes).
	entryID := append([]byte(sandboxExtension), 0)
	cmdSize := uint32((32 + len(entryID) + 7) &^ 7)
	le.PutUint32(buf[0:], machHeader64)
	le.PutUint32(buf[4:], cpuARM64)
	le.PutUint32(buf[8:], 2)
	le.PutUint32(buf[12:], machFileset)
	le.PutUint32(buf[16:], 1)
	le.PutUint32(buf[20:], cmdSize)
	// LC_FILESET_ENTRY at 32
	le.PutUint32(buf[32:], loadFilesetEntry)
	le.PutUint32(buf[36:], cmdSize)
	le.PutUint64(buf[40:], kcBase+kextOff)
	le.PutUint64(buf[48:], kextOff)
	le.PutUint32(buf[56:], 32) // entry_id offset within command
	copy(buf[64:], entryID)

	// Sub-Mach-O header at kextOff
	sub := buf[kextOff:]
	le.PutUint32(sub[0:], machHeader64)
	le.PutUint32(sub[4:], cpuARM64)
	le.PutUint32(sub[8:], 2)
	le.PutUint32(sub[12:], machKext)
	le.PutUint32(sub[16:], 1)
	le.PutUint32(sub[20:], 24)
	// LC_SYMTAB at kextOff+32
	le.PutUint32(sub[32:], lcSymtab)
	le.PutUint32(sub[36:], 24)
	le.PutUint32(sub[40:], symOff)
	le.PutUint32(sub[44:], uint32(len(syms)))
	le.PutUint32(sub[48:], strOff)
	le.PutUint32(sub[52:], uint32(len(strtab)))
	for i := range syms {
		e := buf[symOff+uint32(i*16):]
		le.PutUint32(e[0:], strOffs[i])
		e[4] = 0x0f // N_SECT | N_EXT
		e[5] = 1
		le.PutUint64(e[8:], kcBase+kextOff+uint64(i*4))
	}
	copy(buf[strOff:], strtab)
	return buf
}

func TestKernelRootlessSetStorageClassCall(t *testing.T) {
	cases := []struct {
		name string
		syms []string
		want uint32
	}{
		{"macOS 11-12 (no protected_volume_fd)", []string{"_syscall_rootless_protected_volume", "_syscall_rootless_set_storage_class"}, 260},
		{"macOS 13+ (has protected_volume_fd)", []string{"_syscall_rootless_protected_volume", "_syscall_rootless_protected_volume_fd", "_syscall_rootless_set_storage_class"}, 261},
		{"stripped or iOS (no set_storage_class)", []string{"_hook_policy_syscall"}, 0},
		{"empty symtab", nil, 0},
	}
	for _, tc := range cases {
		kc := syntheticSandboxFileset(tc.syms)
		got, err := kernelRootlessSetStorageClassCall(kc)
		if err != nil || got != tc.want {
			t.Errorf("%s: got (%d, %v), want (%d, nil)", tc.name, got, err, tc.want)
		}
	}
}

func TestSandbox260And261Dispatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		syms     []string
		wantCall uint64
		badCall  uint64
	}{
		{"macOS 11-12 uses 260", []string{"_syscall_rootless_set_storage_class"}, 260, 261},
		{"macOS 13+ uses 261", []string{"_syscall_rootless_protected_volume_fd", "_syscall_rootless_set_storage_class"}, 261, 260},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProcess(t)
			kc := syntheticSandboxFileset(tc.syms)
			p.m.cfg.KernelReading = func(_ string, read func([]byte) ([]byte, error)) ([]byte, error) {
				return read(kc)
			}
			dir := filepath.Join(p.m.cfg.Home, "folders_dir")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			guestDir := p.m.user.home + "/folders_dir"

			onMain(func() {
				const macSys = 381
				p.uid = 0
				p.entitlements = "<dict><key>com.apple.rootless.storage.folders</key><true/></dict>"
				base, ok := p.alloc(0x4000, allocation{name: "sb260-test"})
				if !ok {
					t.Fatal("alloc failed")
				}
				polAddr := base
				pathAddr := base + 0x40
				classAddr := base + 0x100
				argAddr := base + 0x200
				p.write(polAddr, str("Sandbox"))
				p.write(pathAddr, str(guestDir))
				p.write(classAddr, str("folders"))

				// Open the guest directory to get a real changeable fd.
				fd, carry, _ := p.trap(number(t, "open"), pathAddr, 0, 0)
				if carry {
					t.Fatalf("open %s failed with errno %d", guestDir, fd)
				}
				p.write(argAddr, le64(fd, classAddr))

				// The release's set_storage_class call succeeds and marks com.apple.rootless.
				if x0, carry, _ := p.trap(macSys, polAddr, tc.wantCall, argAddr); carry || x0 != 0 {
					t.Fatalf("Sandbox %d = carry:%v x0:%d, want 0", tc.wantCall, carry, x0)
				}
				// Verify mark via Sandbox 264.
				if x0, carry, _ := p.trap(macSys, polAddr, 264, argAddr); carry || x0 != 0 {
					t.Fatalf("Sandbox 264 verify = carry:%v x0:%d, want 0", carry, x0)
				}
				// The program that keeps the class then says the directory is restricted, and still
				// makes a file in it; a user, whom its mode lets write, is refused (EPERM).
				if err := os.Chmod(dir, 0o777); err != nil {
					t.Fatal(err)
				}
				if x0, carry, _ := p.trap(number(t, "fchflags"), fd, flagRestricted); carry || x0 != 0 {
					t.Fatalf("fchflags restricted = carry:%v x0:%d, want 0", carry, x0)
				}
				insideAddr := base + 0x300
				p.write(insideAddr, str(guestDir+"/inside"))
				if x0, carry, _ := p.trap(number(t, "mkdir"), insideAddr, 0o755); carry {
					t.Fatalf("mkdir in a restricted directory by its keeper: errno %d", x0)
				}
				p.uid = p.m.user.uid
				p.write(insideAddr, str(guestDir+"/other"))
				if x0, carry, _ := p.trap(number(t, "mkdir"), insideAddr, 0o755); !carry || x0 != ePERM {
					t.Fatalf("mkdir in a restricted directory by a user = carry:%v x0:%d, want EPERM", carry, x0)
				}
				if x0, carry, _ := p.trap(number(t, "access"), pathAddr, 2); !carry || x0 != ePERM {
					t.Fatalf("access to write a restricted directory by a user = carry:%v x0:%d, want EPERM", carry, x0)
				}
				p.uid = 0
				// It then makes a vault of the directory: what it makes there carries both flags,
				// and a user is refused when it asks about the vault.
				if x0, carry, _ := p.trap(number(t, "fchflags"), fd, flagRestricted|flagVault); carry || x0 != 0 {
					t.Fatalf("fchflags vault = carry:%v x0:%d, want 0", carry, x0)
				}
				p.write(insideAddr, str(guestDir+"/vaulted"))
				if x0, carry, _ := p.trap(number(t, "mkdir"), insideAddr, 0o755); carry {
					t.Fatalf("mkdir in a vault by its keeper: errno %d", x0)
				}
				statAddr := base + 0x1000
				if x0, carry, _ := p.trap(number(t, "lstat64"), insideAddr, statAddr); carry {
					t.Fatalf("lstat in a vault by its keeper: errno %d", x0)
				}
				if _, made, errno := p.changeableMeta(guestDir+"/vaulted", false); errno != 0 || p.m.flags[made] != flagRestricted|flagVault {
					t.Fatalf("flags of what was made in a vault = %#x (errno %d), want %#x", p.m.flags[made], errno, flagRestricted|flagVault)
				}
				// Root without the class asks about it too, as measured with SIP off.
				kept := p.entitlements
				p.entitlements = ""
				if x0, carry, _ := p.trap(number(t, "lstat64"), insideAddr, statAddr); carry {
					t.Fatalf("lstat in a vault by root without its class: errno %d", x0)
				}
				p.uid = p.m.user.uid
				p.survey = true
				p.missing = nil
				// What a user is answered about a vault, as measured on a Mac of its own folder's:
				// a user's program that does not hold the vault's class.
				defer func() { p.entitlements = kept }()
				for _, c := range []struct {
					call string
					args []uint64
					want uint64
				}{
					{"lstat64", []uint64{insideAddr, statAddr}, ePERM},
					{"stat64", []uint64{insideAddr, statAddr}, ePERM},
					{"access", []uint64{insideAddr, 0}, 0},
					{"access", []uint64{insideAddr, 4}, ePERM},
					{"open", []uint64{insideAddr, 0}, ePERM},
					{"statfs64", []uint64{insideAddr, statAddr}, 0},
					{"chdir", []uint64{insideAddr}, 0},
				} {
					x0, carry, _ := p.trap(number(t, c.call), c.args...)
					if c.want == 0 && carry || c.want != 0 && (!carry || x0 != c.want) || len(p.missing) != 0 {
						t.Errorf("%s %v of a vault by a user = carry:%v x0:%d missing=%d, want errno %d", c.call, c.args[1:], carry, x0, len(p.missing), c.want)
					}
				}
				p.uid = 0
				// The other call number stops as unimplemented (not mis-dispatched).
				p.survey = true
				p.missing = nil
				if x0, carry, _ := p.trap(macSys, polAddr, tc.badCall, argAddr); !carry || x0 != eNOSYS || len(p.missing) == 0 {
					t.Fatalf("Sandbox %d = carry:%v x0:%d missing=%d, want ENOSYS", tc.badCall, carry, x0, len(p.missing))
				}
			})
		})
	}
}

type memCacheFile []byte

func (b memCacheFile) Size() int64 { return int64(len(b)) }
func (b memCacheFile) Pread(off, n int64) ([]byte, error) {
	if off < 0 || off >= int64(len(b)) {
		return nil, nil
	}
	end := min(off+n, int64(len(b)))
	out := make([]byte, end-off)
	copy(out, b[off:end])
	return out, nil
}

func appendULEB128(b []byte, v uint64) []byte {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b = append(b, c)
		if v == 0 {
			return b
		}
	}
}

// syntheticSandboxCache builds a minimal dyld shared cache containing libsystem_sandbox.dylib with
// an export trie (LC_DYLD_EXPORTS_TRIE or LC_DYLD_INFO_ONLY) pointing symName at code, and
// "Sandbox\x00" placed at libBase+strOff.
func syntheticSandboxCache(t *testing.T, useDyldInfo bool, symName string, code []uint32, strOff uint64) *dyldcache.Cache {
	t.Helper()
	const (
		cacheBase  = uint64(0x180000000)
		libOff     = uint64(0x4000)
		fnOff      = uint64(0x500)
		linkeditVA = cacheBase + 0x8000
		linkeditFO = uint64(0x8000)
		trieFO     = uint64(0x8100)
		textsOff   = uint64(0x300)
		pathOff    = uint64(0x340)
		mapsOff    = uint64(0x200)
	)
	buf := make([]byte, 0xC000)
	// dyld shared cache header (arm64e, headerSize 0x188)
	copy(buf[0:], "dyld_v1  arm64e\x00")
	le.PutUint32(buf[0x10:], 0x188)
	le.PutUint64(buf[0x88:], textsOff)
	le.PutUint64(buf[0x90:], 1)
	buf[0xD8] = byte(dyldcache.IOS)
	le.PutUint32(buf[0x138:], uint32(mapsOff))
	le.PutUint32(buf[0x13C:], 2) // __TEXT + __LINKEDIT mappings
	// Mapping 0: TEXT [cacheBase, +0x8000) -> fileOff 0
	le.PutUint64(buf[mapsOff:], cacheBase)
	le.PutUint64(buf[mapsOff+8:], 0x8000)
	le.PutUint64(buf[mapsOff+16:], 0)
	// Mapping 1: LINKEDIT [linkeditVA, +0x4000) -> fileOff linkeditFO
	le.PutUint64(buf[mapsOff+56:], linkeditVA)
	le.PutUint64(buf[mapsOff+56+8:], 0x4000)
	le.PutUint64(buf[mapsOff+56+16:], linkeditFO)
	// imageText entry for libsystem_sandbox.dylib
	le.PutUint64(buf[textsOff+16:], cacheBase+libOff)
	le.PutUint32(buf[textsOff+24:], 0x4000)
	le.PutUint32(buf[textsOff+28:], uint32(pathOff))
	copy(buf[pathOff:], libSystemSandboxPath+"\x00")

	// Build a minimal export trie for symName -> fnOff
	var trie []byte
	if symName != "" {
		// Split symbol into two edges to exercise multi-level trie traversal.
		split := len(symName) / 2
		var term []byte
		term = appendULEB128(term, 0)     // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
		term = appendULEB128(term, fnOff) // symbol offset from image base

		// Node 0 -> edge1 -> Node 1 -> edge2 -> Node 2 (terminal)
		edge1, edge2 := symName[:split], symName[split:]
		node1Off := uint64(1 + 1 + len(edge1) + 1 + 1) // termSize(0), nchild(1), edge1\0, child1(1 byte uleb)
		node2Off := node1Off + uint64(1+1+len(edge2)+1+1)
		trie = append(trie, 0, 1)
		trie = append(append(trie, edge1...), 0)
		trie = appendULEB128(trie, node1Off)
		trie = append(trie, 0, 1)
		trie = append(append(trie, edge2...), 0)
		trie = appendULEB128(trie, node2Off)
		trie = appendULEB128(trie, uint64(len(term)))
		trie = append(trie, term...)
		trie = append(trie, 0) // 0 children
	} else {
		trie = []byte{0, 0}
	}
	copy(buf[trieFO:], trie)

	// Mach-O header at libOff: LC_SEGMENT_64(__LINKEDIT) + LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO_ONLY
	hdr := buf[libOff:]
	var expCmdSize uint32 = 16
	if useDyldInfo {
		expCmdSize = 48
	}
	le.PutUint32(hdr[0:], machHeader64)
	le.PutUint32(hdr[4:], cpuARM64)
	le.PutUint32(hdr[12:], 6) // MH_DYLIB
	le.PutUint32(hdr[16:], 2) // ncmds
	le.PutUint32(hdr[20:], 72+expCmdSize)
	// cmd 0: LC_SEGMENT_64 __LINKEDIT (72 bytes)
	cmd0 := hdr[32:]
	le.PutUint32(cmd0[0:], 0x19)
	le.PutUint32(cmd0[4:], 72)
	copy(cmd0[8:24], "__LINKEDIT")
	le.PutUint64(cmd0[24:], linkeditVA)
	le.PutUint64(cmd0[32:], 0x4000)
	le.PutUint64(cmd0[40:], linkeditFO)
	le.PutUint64(cmd0[48:], 0x4000)
	// cmd 1: export trie command
	cmd1 := hdr[32+72:]
	if useDyldInfo {
		le.PutUint32(cmd1[0:], 0x80000022) // LC_DYLD_INFO_ONLY
		le.PutUint32(cmd1[4:], 48)
		le.PutUint32(cmd1[40:], uint32(trieFO))
		le.PutUint32(cmd1[44:], uint32(len(trie)))
	} else {
		le.PutUint32(cmd1[0:], 0x80000033) // LC_DYLD_EXPORTS_TRIE
		le.PutUint32(cmd1[4:], 16)
		le.PutUint32(cmd1[8:], uint32(trieFO))
		le.PutUint32(cmd1[12:], uint32(len(trie)))
	}

	// Place "Sandbox\x00" and function code inside libsystem_sandbox.dylib
	copy(buf[libOff+strOff:], "Sandbox\x00")
	for i, w := range code {
		le.PutUint32(buf[libOff+fnOff+uint64(i*4):], w)
	}

	c, err := dyldcache.Open(func(suffix string) (dyldcache.File, error) {
		if suffix != "" {
			t.Fatalf("unexpected subcache %q", suffix)
		}
		return memCacheFile(buf), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCacheRootlessSetStorageClassCall(t *testing.T) {
	const (
		strOff = 0x1200 // same 4 KiB page as fnOff (0x500 -> page offset 0x4000; 0x1200 -> page offset 0x5000, delta +1 page)
		// adrp x0, #0x1000 (immlo=1, immhi=0 -> 0xB0000000); add x0, x0, #0x200 (0x91080000)
		adrpX0Plus1Page = 0xB0000000
		addX0Imm200     = 0x91080000
		movW1_256       = 0x52802001 // open flags before first BL (must be cleared by BL)
		movW1_260       = 0x52802081
		movW1_261       = 0x528020A1
		blStub          = 0x94000010
		retab           = 0xD65F0FFF
	)
	// ADR X0, #+0x10 from pc=fnOff+4 -> targets fnOff+0x14 (0x514).
	const (
		adrStrOff = 0x514
		adrX0P16  = 0x10000080 // adr x0, #16 (immhi=4 -> 16 bytes)
	)
	cases := []struct {
		name        string
		useDyldInfo bool
		sym         string
		code        []uint32
		strOff      uint64
		want        uint32
	}{
		{
			name:   "LC_DYLD_EXPORTS_TRIE 261 (iOS 16+ / macOS 13+)",
			sym:    "_rootless_convert_to_datavault",
			code:   []uint32{movW1_256, blStub, adrpX0Plus1Page, addX0Imm200, movW1_261, blStub, retab},
			strOff: strOff,
			want:   261,
		},
		{
			name:   "LC_DYLD_EXPORTS_TRIE 260 (iOS 14-15 / macOS 11-12)",
			sym:    "_rootless_convert_to_datavault",
			code:   []uint32{movW1_256, blStub, adrpX0Plus1Page, addX0Imm200, movW1_260, blStub, retab},
			strOff: strOff,
			want:   260,
		},
		{
			name:        "LC_DYLD_INFO_ONLY 260",
			useDyldInfo: true,
			sym:         "_rootless_convert_to_datavault",
			code:        []uint32{movW1_256, blStub, adrpX0Plus1Page, addX0Imm200, movW1_260, blStub, retab},
			strOff:      strOff,
			want:        260,
		},
		{
			name:   "mov w1 scheduled before adrp+add",
			sym:    "_rootless_convert_to_datavault",
			code:   []uint32{movW1_261, adrpX0Plus1Page, addX0Imm200, blStub, retab},
			strOff: strOff,
			want:   261,
		},
		{
			name:   "adr x0 direct pc-relative string",
			sym:    "_rootless_convert_to_datavault",
			code:   []uint32{movW1_261, adrX0P16, blStub, retab},
			strOff: adrStrOff,
			want:   261,
		},
		{
			name:   "missing symbol returns 0",
			sym:    "_other_symbol",
			code:   []uint32{adrpX0Plus1Page, addX0Imm200, movW1_261, blStub, retab},
			strOff: strOff,
			want:   0,
		},
	}
	for _, tc := range cases {
		c := syntheticSandboxCache(t, tc.useDyldInfo, tc.sym, tc.code, tc.strOff)
		got, err := cacheRootlessSetStorageClassCall(c)
		if err != nil || got != tc.want {
			t.Errorf("%s: got (%d, %v), want (%d, nil)", tc.name, got, err, tc.want)
		}
	}
	if got, err := cacheRootlessSetStorageClassCall(&dyldcache.Cache{}); err != nil || got != 0 {
		t.Errorf("empty cache: got (%d, %v), want (0, nil)", got, err)
	}
}

func TestSandboxSetStorageClassFromCacheWithStrippedKernel(t *testing.T) {
	const (
		strOff          = 0x1200
		adrpX0Plus1Page = 0xB0000000
		addX0Imm200     = 0x91080000
		movW1_260       = 0x52802081
		movW1_261       = 0x528020A1
		blStub          = 0x94000010
		retab           = 0xD65F0FFF
	)
	for _, tc := range []struct {
		name     string
		movW1    uint32
		wantCall uint64
		badCall  uint64
	}{
		{"stripped iOS 14-15 cache uses 260", movW1_260, 260, 261},
		{"stripped iOS 16+ cache uses 261", movW1_261, 261, 260},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProcess(t)
			// Attach a stripped kernelcache (would return 0 alone) plus a dyld cache with libsystem_sandbox.dylib.
			strippedKC := syntheticSandboxFileset([]string{"_hook_policy_syscall"})
			p.m.cfg.KernelReading = func(_ string, read func([]byte) ([]byte, error)) ([]byte, error) {
				return read(strippedKC)
			}
			p.m.cfg.Cache = syntheticSandboxCache(t, false, "_rootless_convert_to_datavault",
				[]uint32{adrpX0Plus1Page, addX0Imm200, tc.movW1, blStub, retab}, strOff)
			dir := filepath.Join(p.m.cfg.Home, "cache_folders_dir")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			guestDir := p.m.user.home + "/cache_folders_dir"

			onMain(func() {
				const macSys = 381
				p.uid = 0
				p.entitlements = "<dict><key>com.apple.rootless.storage.folders</key><true/></dict>"
				base, ok := p.alloc(0x4000, allocation{name: "sb-cache-test"})
				if !ok {
					t.Fatal("alloc failed")
				}
				polAddr := base
				pathAddr := base + 0x40
				classAddr := base + 0x100
				argAddr := base + 0x200
				p.write(polAddr, str("Sandbox"))
				p.write(pathAddr, str(guestDir))
				p.write(classAddr, str("folders"))

				fd, carry, _ := p.trap(number(t, "open"), pathAddr, 0, 0)
				if carry {
					t.Fatalf("open %s failed with errno %d", guestDir, fd)
				}
				p.write(argAddr, le64(fd, classAddr))

				if x0, carry, _ := p.trap(macSys, polAddr, tc.wantCall, argAddr); carry || x0 != 0 {
					t.Fatalf("Sandbox %d = carry:%v x0:%d, want 0", tc.wantCall, carry, x0)
				}
				if x0, carry, _ := p.trap(macSys, polAddr, 264, argAddr); carry || x0 != 0 {
					t.Fatalf("Sandbox 264 verify = carry:%v x0:%d, want 0", carry, x0)
				}
				p.survey = true
				p.missing = nil
				if x0, carry, _ := p.trap(macSys, polAddr, tc.badCall, argAddr); !carry || x0 != eNOSYS || len(p.missing) == 0 {
					t.Fatalf("Sandbox %d = carry:%v x0:%d missing=%d, want ENOSYS", tc.badCall, carry, x0, len(p.missing))
				}
			})
		})
	}
}

func TestNamedProfileEntry(t *testing.T) {
	const header, operations, nodes = 20, 16, 9
	for _, head := range []int{4, 8} {
		record := head + 2*operations
		col := collection([]string{"first", "second", "third"}, header, record, nodes)
		col[4] = operations
		le.PutUint16(col[header+record+head+4:], 6)
		pool := (header + 3*record + 7) &^ 7
		col[pool+6*nodeBytes] = 1
		kc := append(col, []byte("\x00default\x00mach-lookup\x00mach-register\x00")...)
		got, err := namedProfileEntry(kc, "second", "mach-register")
		if err != nil {
			t.Fatal(err)
		}
		if got.entry != 6 || got.count != nodes || got.b[got.nodes+got.entry*nodeBytes] != 1 || got.strings != pool+nodes*nodeBytes {
			t.Fatalf("header %d: entry %d count %d nodes %d strings %d", head, got.entry, got.count, got.nodes, got.strings)
		}
		for _, bad := range [][2]string{{"absent", "mach-register"}, {"first", "absent"}} {
			if _, err := namedProfileEntry(kc, bad[0], bad[1]); err == nil {
				t.Errorf("accepted %v", bad)
			}
		}
		col[4] = 1
		if _, err := namedProfileEntry(kc, "second", "mach-register"); err == nil {
			t.Error("accepted invalid operation table")
		}
	}
}

func TestNamedProfileImage(t *testing.T) {
	path := os.Getenv("IPSWRUN_KERNELCACHE")
	if path == "" {
		t.Skip("set IPSWRUN_KERNELCACHE to an unpacked kernelcache")
	}
	var profile string
	switch os.Getenv("IPSWRUN_KERNELCACHE_BUILD") {
	case "24B156":
		profile = "nlcd"
	case "26B131":
		profile = "com.apple.opendirectoryd"
	default:
		t.Skip("no measured mach-register entry for this build")
	}
	kc, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := namedProfileEntry(kc, profile, "mach-register")
	if err != nil {
		t.Fatal(err)
	}
	n := c.b[c.nodes+c.entry*nodeBytes:][:nodeBytes]
	if profile == "nlcd" {
		key, ok := c.text(int(le.Uint16(n[2:])))
		if n[0] != 0 || !ok || string(key) != "com.apple.security.exception.mach-register.global-name\x00" {
			t.Fatalf("nlcd mach-register test %x, key %q", n, key)
		}
	} else if n[0] != 1 || le.Uint16(n[2:]) != 0 {
		t.Fatalf("opendirectoryd mach-register terminal %x", n)
	}
}
