package emulator

import (
	"slices"
	"strings"
	"testing"
)

func TestNfsExport(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		const (
			arg = dataAddr
			fs  = arg + 64
			sub = fs + 1024
			net = sub + 1024
		)
		p.write(net, le32(0x40))
		call := func(fsid, id, flags, count uint32, path, name string, want int64) {
			t.Helper()
			p.write(fs, []byte(path+"\x00"))
			p.write(sub, []byte(name+"\x00"))
			sp := uint64(sub)
			if name == "<nil>" {
				sp = 0
			}
			b := append(le32(fsid, id), le64(fs, sp)...)
			b = append(b, le32(flags, count)...)
			p.write(arg, append(b, le64(net)...))
			if got := p.result(t, "nfssvc", 0x200, arg); got != want {
				t.Fatalf("flags %#x, %d/%d: %d, want %d", flags, fsid, id, got, want)
			}
		}
		paths := func(want ...string) {
			t.Helper()
			var got []string
			for _, e := range p.m.nfsExports {
				got = append(got, e.path())
			}
			if !slices.Equal(got, want) {
				t.Fatalf("paths %q, want %q", got, want)
			}
		}
		const addOffline = 2 | 8
		call(1, 1, 16, 0, strings.Repeat("x", 1024), "", -eNAMETOOLONG)
		call(1, 1, 2, 1, "/offline", "a", -eNOENT)
		call(1, 1, addOffline, 0, "/offline", "a", 0)
		paths()
		call(1, 1, addOffline, 1, "/offline", "a", 0)
		call(1, 1, addOffline, 1, "/offline", "a", -eEXIST)
		call(1, 1, addOffline, 1, "/offline", "b", -eEXIST)
		call(1, 2, addOffline, 1, "/other", "b", -eEXIST)
		call(2, 1, addOffline, 1, "/other", "", 0)
		call(1, 2, addOffline, 1, "/offline", "b", 0)
		call(1, 2, addOffline|1, 1, "/offline", "b", 0)
		paths("/other", "/offline/b", "/offline/a")
		call(1, 2, 1, 1, "/offline", "b", 0)
		call(1, 2, 1, 0, "/offline", "b", -eNOENT)
		paths("/other", "/offline/a")
		call(1, 0, 1, 0, "/offline", "<nil>", 0)
		paths("/other")
		call(0, 0, 4, 0, "", "<nil>", 0)
		paths()
	})
}
