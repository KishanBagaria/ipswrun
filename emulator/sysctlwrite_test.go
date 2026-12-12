package emulator

import (
	"strings"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSysctlWritePermissions(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid, p.survey = 501, true
		for name, f := range sysctlFormats {
			if f.kind&0x40000000 == 0 {
				continue
			}
			want := int64(-ePERM)
			if _, ok := p.sysctlValue(name); !ok {
				want = -eNOENT
			}
			if got := p.sysctlWrite(name, nil); got != want {
				t.Errorf("%s: got %d, want %d", name, got, want)
			}
		}
		p.uid = 0
		if got := p.sysctlWrite("kern.ostype", nil); got != -ePERM {
			t.Errorf("root write to read-only node: %d", got)
		}
		if got := p.sysctlWrite("kern.hostid", nil); got != -eNOSYS || len(p.missing) != 1 || p.missing[0].name != "sysctl write kern.hostid" {
			t.Errorf("root write: %d, missing %v", got, p.missing)
		}
	})
}

func TestHostnameSysctl(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		p.cache.Platform = dyldcache.MacOS
		const old, size, newName = dataAddr + 64, dataAddr + 320, dataAddr + 512
		p.write(dataAddr, str("kern.hostname"))
		set := func(s string, room uint64) int64 {
			p.write(size, le64(room))
			p.write(newName, []byte(s))
			return sysSysctlbyname(p, []uint64{dataAddr, 13, old, size, newName, uint64(len(s))})
		}
		check := func(want string) {
			t.Helper()
			if got, _ := p.sysctlValue("kern.hostname"); got != want {
				t.Errorf("hostname %q, want %q", got, want)
			}
		}
		if got := set("new\x00ignored", 3); got != 0 || p.u64(size) != 3 || string(p.read(old, 3)) != "em\x00" {
			t.Errorf("truncated old name: %d", got)
		}
		check("new")
		if got := set("failed", 0); got != -eNOMEM {
			t.Errorf("zero room: %d", got)
		}
		if got := set(strings.Repeat("a", 256), 48); got != -eINVAL || p.u64(size) != 48 || string(p.read(old, 4)) != "new\x00" {
			t.Errorf("oversized write: %d", got)
		}
		check("new")
		if got := set(strings.Repeat("b", 255), 48); got != 0 {
			t.Errorf("maximum length: %d", got)
		}
		check(strings.Repeat("b", 255))
		if got := set("\x00", 256); got != 0 {
			t.Errorf("clear: %d", got)
		}
		check("")
		p.cache.Platform = dyldcache.IOS
		p.platform = false
		check("localhost")
		if got := set("hidden", 48); got != -ePERM {
			t.Errorf("ordinary app: %d", got)
		}
		p.platform = true
		check("")
		p.write(dataAddr, le32(1, 10))
		p.write(newName, str("device"))
		if got := sysSysctl(p, []uint64{dataAddr, 2, 0, 0, newName, 6}); got != 0 {
			t.Errorf("platform: %d", got)
		}
		check("device")
		p.platform = false
		check("localhost")
	})
}
