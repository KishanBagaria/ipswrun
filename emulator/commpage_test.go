//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"bytes"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A virtual Mac's commpage says that the CPU has nothing for memory that is written and run in
// turn, whatever the host's says (measured on a VirtualMac2,1 of macOS 27.3).
func TestVirtualMacCommpage(t *testing.T) {
	host := hostPage(commPage, pageSize)
	for _, model := range []string{"Macmini9,1", "VirtualMac2,1"} {
		m, err := NewMachine(Config{
			Backend: requireNative(t),
			Cache:   &dyldcache.Cache{},
			Home:    t.TempDir(),
			Dyld:    le32(0xFEEDFACF, cpuARM64, 0, 0, 0, 0, 0, 0),
			OS:      map[string]string{"build": "24G90", "version": "15.6.1", "model": model},
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := m.newProcess(t.TempDir()+"/guest", []byte("not run"), GuestExe)
		if err != nil {
			m.Close()
			t.Fatal(err)
		}
		for _, r := range [][2]uint64{{0xD0, 0xE0}, {0x10D, 0x120}} {
			want := host[r[0]:r[1]]
			if model == "VirtualMac2,1" {
				want = make([]byte, r[1]-r[0])
			}
			if got := p.read(commPage+r[0], r[1]-r[0]); !bytes.Equal(got, want) {
				t.Errorf("%s: commpage+%#x is % x, want % x", model, r[0], got, want)
			}
		}
		m.Close()
	}
}
