package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
		kcBase     = uint64(0xfffffe0007004000)
		kextOff    = 0x1000
		lcSymtab   = 0x2
		cpuARM64   = 0x0100000c
		machKext   = 0xb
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
