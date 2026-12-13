package emulator

import (
	"bytes"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// Measured with sysctlnametomib, sysctlbyname and sysctl on macOS 27.2.1.
// The reference counts below are for the guest's getfsstat, not the host's.
func TestGenericVFS(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const size, out, input = dataAddr + 64, dataAddr + 128, dataAddr + 256
		call := func(mib []uint32, dst, room, src, n uint64, want int64) {
			t.Helper()
			p.write(dataAddr, le32(mib...))
			p.write(size, le64(room))
			got := p.result(t, "sysctl", dataAddr, uint64(len(mib)), dst, size, src, n)
			if got != want {
				t.Fatalf("sysctl %v: %d, want %d", mib, got, want)
			}
		}
		check := func(want []byte) {
			t.Helper()
			if n := p.u64(size); n != uint64(len(want)) || !bytes.Equal(p.read(out, n), want) {
				t.Fatalf("got length %d, bytes %x, want %x", n, p.read(out, uint64(len(want))), want)
			}
		}
		read := func(mib ...uint32) { call(mib, out, 128, 0, 0, 0) }
		for _, tc := range []struct {
			name     string
			id, kind uint32
			format   string
			status   int64
		}{
			{"vfs.generic.maxtypenum", 1, 0x81e00002, "I", 0},
			{"vfs.generic.conf", 2, 0x80e00001, "N", -eISDIR},
		} {
			p.cache.Platform = dyldcache.MacOS
			p.write(input, str(tc.name))
			n := uint64(len(tc.name))
			call([]uint32{0, 3}, out, 128, input, n, 0)
			check(le32(3, 0, tc.id))
			read(0, 1, 3, 0, tc.id)
			check(str(tc.name))
			read(0, 4, 3, 0, tc.id)
			check(append(le32(tc.kind), str(tc.format)...))
			call([]uint32{3, 0, tc.id}, out, 128, input, 4, -ePERM)
			p.write(size, le64(128))
			if got := p.result(t, "sysctlbyname", input, n, out, size, 0, 0); got != tc.status {
				t.Fatalf("%s: %d, want %d", tc.name, got, tc.status)
			}
			if tc.id == 1 {
				check(le32(30))
			}
			p.cache.Platform = dyldcache.IOS
			call([]uint32{0, 3}, out, 128, input, n, -eNOENT)
			call([]uint32{3, 0, tc.id}, out, 128, 0, 0, -eNOENT)
			if got := p.result(t, "sysctlbyname", input, n, out, size, 0, 0); got != -eNOENT {
				t.Fatalf("%s on iOS: %d", tc.name, got)
			}
		}
		p.cache.Platform = dyldcache.MacOS
		read(3, 0, 1)
		check(le32(30))
		read(0, 1, 3, 0, 2, 26)
		check(str("vfs.generic.conf.26"))
		read(0, 1, 3, 0, 2, 0x7fffffff, 0x80000000)
		check(str("vfs.generic.conf.214748364.-21474836"))
		call([]uint32{0, 1, 3, 0, 2, 0x7fffffff}, out, 26, 0, 0, -eNOMEM)
		check([]byte("vfs.generic.conf.214748364"))
		read(0, 4, 3, 0, 2, 26)
		check(append(le32(0x80e00001), str("N")...))
		call([]uint32{3, 0, 1, 26}, out, 128, 0, 0, -eISDIR)
		call([]uint32{3, 0, 2}, out, 128, 0, 0, -eISDIR)
		call([]uint32{3, 0, 2, 26, 0}, out, 128, 0, 0, -eNOTDIR)
		for _, typ := range []uint32{0, 17, 30, ^uint32(0)} {
			call([]uint32{3, 0, 2, typ}, out, 128, 0, 0, -eNOTSUP)
		}
		mib := []uint32{3, 0, 2, 26}
		call(mib, 0, 0, 0, 0, 0)
		if n := p.u64(size); n != 40 {
			t.Fatalf("size query: %d", n)
		}
		p.write(out, le32(0xabcdef))
		call(mib, out, 39, 0, 0, -eNOMEM)
		if p.u64(size) != 0 || p.u32(out) != 0xabcdef {
			t.Fatal("partial vfsconf written")
		}
		for _, fs := range []struct {
			id, refs, flags uint32
			name            string
		}{
			{2, 0, 0, "nfs"}, {19, 1, 0x4000000, "devfs"}, {22, 0, 0x100001, "nullfs"},
			{24, 0, 0, "lifs"}, {25, 0, 0x1000, "hfs"}, {26, 3, 0x1000, "apfs"},
			{27, 0, 0, "lifs"}, {28, 0, 0, "tmpfs"}, {29, 0, 0, "autofs"},
		} {
			read(3, 0, 2, fs.id)
			want := make([]byte, 20)
			copy(want[4:], fs.name)
			check(append(want, le32(fs.id, fs.refs, fs.flags, 0, 0)...))
		}
	})
}

// Direct syscall measurements on macOS 27.2.1. libc may do the lookup
// through name2oid instead and hide differences in the kernel handlers.
func TestSysctlByNameInput(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for _, tc := range []struct {
			name string
			want int64
		}{
			{"vfs.generic.maxtypenum.\x00more", 0},
			{"vfs.generic.maxtypenum..", -eNOENT},
			{"vfs.generic.conf.", -eISDIR},
			{"vfs.generic.conf.26", -eNOENT},
			{"kern.ostype.\x00more", 0},
			{"kern.ostype..", -eNOENT},
		} {
			p.write(dataAddr, str(tc.name))
			for _, n := range []uint64{uint64(len(tc.name)), 1023, 1024} {
				want := tc.want
				if n == 1024 {
					want = -eNAMETOOLONG
				}
				if got := p.result(t, "sysctlbyname", dataAddr, n, 0, 0, 0, 0); got != want {
					t.Errorf("sysctlbyname(%q, %d): %d, want %d", tc.name, n, got, want)
				}
			}
		}
	})
}

func TestNFSClientStats(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const size, out, n = dataAddr + 64, dataAddr + 128, 1872
		p.write(dataAddr, le32(3, 2, 1, 0))
		for _, tc := range []struct {
			dst, room, count, newp uint64
			want                   int64
			length                 uint64
		}{
			{0, 0, 3, 0, 0, 0},
			{out, n - 1, 3, 0, -eNOMEM, 0},
			{out, n, 3, 0, 0, 0},
			{out, n + 1, 3, 0, 0, 0},
			{out, n, 4, 0, -eNOTDIR, n},
			{out, n, 3, out, -ePERM, n},
		} {
			p.write(size, le64(tc.room))
			want := bytes.Repeat([]byte{0xcc}, n+1)
			p.write(out, want)
			got := p.result(t, "sysctl", dataAddr, tc.count, tc.dst, size, tc.newp, 1)
			if tc.dst != 0 && tc.want == 0 {
				clear(want[:n])
			}
			if got != tc.want || p.u64(size) != tc.length || !bytes.Equal(p.read(out, n+1), want) {
				t.Errorf("%+v: result %d, length %d or unexpected copyout", tc, got, p.u64(size))
			}
		}
	})
}

// macOS 27.2.1, with no output length pointer. The bridge-time handler
// limits its own write to the available space, unlike a scalar or vfsconf.
func TestSysctlWithoutLength(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out = dataAddr + 128
		p.write(out, le32(0xabcdef))
		for _, mib := range [][]uint32{{3, 0, 1}, {3, 0, 2, 26}, {0, 1, 3, 0, 2}, {0, 4, 3, 0, 1}, {3, 2, 1}, {1, 1}} {
			p.write(dataAddr, le32(mib...))
			n := uint64(len(mib))
			if got := p.result(t, "sysctl", dataAddr, n, 0, 0, 0, 0); got != 0 {
				t.Errorf("%v without buffer: %d", mib, got)
			}
			if got := p.result(t, "sysctl", dataAddr, n, out, 0, 0, 0); got != -eNOMEM {
				t.Errorf("%v without length: %d", mib, got)
			}
		}
		for name, want := range map[string]int64{"vfs.generic.maxtypenum": -eNOMEM, "machdep.remotetime.conversion_params": 0} {
			p.write(dataAddr, str(name))
			if got := p.result(t, "sysctlbyname", dataAddr, uint64(len(name)), out, 0, 0, 0); got != want {
				t.Errorf("%s without length: %d, want %d", name, got, want)
			}
		}
		if p.u32(out) != 0xabcdef {
			t.Fatal("a zero-capacity request modified the buffer")
		}
	})
}
