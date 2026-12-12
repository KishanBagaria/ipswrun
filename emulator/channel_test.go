package emulator

import (
	"strings"
	"testing"
)

// Only a registered instance reaches the user-pipe port check. The controller
// can belong to another process and closing it makes the instance disappear.
func TestChannelInstanceLookup(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		owner, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		id := [16]byte{1, 2, 3, 4}
		fd := owner.newFD(&nexusController{instances: map[[16]byte]*nexusProvider{id: {}}})
		init := make([]byte, 72)
		init[0], init[12] = 1, 2
		copy(init[14:], id[:])
		p.write(dataAddr, init)
		if r := p.result(t, "__channel_open", dataAddr, 72); r != -eDOM {
			t.Fatalf("invalid user pipe port: %d", r)
		}
		p.write(dataAddr+12, le16(1))
		if _, _, stopped := p.trap(number(t, "__channel_open"), dataAddr, 72); !strings.Contains(stopped, "__channel_open on a Skywalk user pipe") {
			t.Fatalf("valid port: %q", stopped)
		}
		owner.closeFD(uint64(fd))
		if r := p.result(t, "__channel_open", dataAddr, 72); r != -eNOENT {
			t.Fatalf("after controller close: %d", r)
		}
	})
}
