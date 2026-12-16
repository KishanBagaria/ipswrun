package emulator

import "testing"

// The port a user client is given for its notifications is a send right of the kernel's, which
// the client gives up (releaseNotificationPort, ipc_port_release_send) when another replaces it.
func TestKextNotificationPortRight(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		q := &port{m: p.m, sends: 1}
		ipc := k.sendRightFor(q)
		if ipc == 0 || q.sends != 2 || k.ipcSends[ipc] != 1 {
			t.Fatalf("a right given: ipc %#x, %d sends, %d the kernel's", ipc, q.sends, k.ipcSends[ipc])
		}
		k.setX(0, ipc)
		kpiIPCPortReleaseSend(k)
		if q.sends != 1 || k.ipcSends[ipc] != 0 || q.dead {
			t.Fatalf("the right given up: %d sends, %d the kernel's, dead %v", q.sends, k.ipcSends[ipc], q.dead)
		}
	})
}
