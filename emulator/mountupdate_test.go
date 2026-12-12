package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// Exercise mount_common's update validation entirely in the guest. Even a
// nonexistent type could otherwise update a real mount.
func TestMountUpdate(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			ro       = 1
			union    = 0x20
			cprotect = 0x80
			update   = 0x10000
			reload   = 0x40000
		)
		p.write(dataAddr, []byte("absentfs\x00"))
		p.system = func(path string) (SystemFile, error) {
			return SystemFile{Dir: path == "/dev"}, nil
		}
		p.survey = true
		check := func(path string, flags uint64, want int64, missing string) {
			t.Helper()
			p.write(dataAddr+64, []byte(path+"\x00"))
			p.missing = nil
			got := sysMount(p, []uint64{dataAddr, dataAddr + 64, flags, 0})
			if got != want || (missing == "" && len(p.missing) != 0) ||
				(missing != "" && (len(p.missing) != 1 || p.missing[0].name != missing)) {
				t.Errorf("mount %s flags %#x = %d (%s), want %d (%s)", path, flags, got, p.Unimplemented(), want, missing)
			}
		}
		p.cache.Platform = dyldcache.MacOS
		p.uid = 501
		check("/usr/lib", update|reload, -eINVAL, "")
		check("/dev", update|reload|ro, -eNOTSUP, "")
		check("/dev", update, -ePERM, "")
		check(dataMount, update|reload, -eNOTSUP, "")
		check(dataMount, update, -eINVAL, "")
		check(dataMount, update|cprotect, -ePERM, "")
		check("/", ro|reload, -ePERM, "")
		check("/", update|union, -eNODEV, "")
		p.uid = 0
		check("/dev", update|reload, -eNOTSUP, "")
		check(dataMount, update|cprotect, -eNOSYS, "update of an existing mount")
		check("/", 0, -eNOSYS, "update of an existing mount")

		p.cache.Platform = dyldcache.IOS
		check("/dev", union, -ePERM, "")
		check("/", 0, -ePERM, "")
		check("/", update|union|ro, -ePERM, "")
		check("/", ro|reload, -eNOSYS, "mount update with unknown current mount flags")
		check("/", ro, -eNOSYS, "mount update with unknown current mount flags")
	})
}
