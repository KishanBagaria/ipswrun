package emulator

import "testing"

func TestHostSpecialPortRights(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		m := p.m
		p.uid = 0
		self := p.hostSelf()
		priv := m.hostPriv.object.(kernelPort)
		var calls int
		m.cfg.HostSpecialPort = func(which uint32) (string, error) {
			calls++
			if which == 12 {
				return "test.lockd", nil
			}
			return "", nil
		}
		m.services["test.lockd"] = &service{}
		get := func(port kernelPort, slot, want uint32) uint32 {
			t.Helper()
			body := append(make([]byte, 32), le32(0, slot)...)
			r, ok := port.request(p, 412, body)
			if !ok || r.complex != (want == 0) {
				t.Fatalf("slot %d: unexpected reply %+v", slot, r)
			}
			if want != 0 {
				if got := le.Uint32(r.body[8:]); got != want {
					t.Fatalf("slot %d: error %d, want %d", slot, got, want)
				}
				return 0
			}
			return le.Uint32(r.body[4:])
		}
		ordinary := get(priv, 1, 0)
		if ordinary == self || get(priv, 2, 0) != self || get(priv, 4, 0) != 0 {
			t.Fatal("incorrect host right or reserved slot")
		}
		get(m.host.object.(kernelPort), 2, kernInvalidArg)
		get(priv, 37, kernInvalidArg)
		if calls != 0 {
			t.Fatal("consulted launchd for a kernel or invalid slot")
		}
		out := k.mallocZero(8)
		for _, slot := range []uint32{1, 2, 3, 12, 36} {
			name := get(priv, slot, 0)
			k.setX(0, kextHostPrivAddr)
			k.setX(2, uint64(slot))
			k.setX(3, out)
			kpiHostGetSpecialPort(k)
			if k.x(0) != 0 {
				t.Fatalf("slot %d: kext lookup failed", slot)
			}
			if slot == 36 {
				if name != 0 || k.u64(out) != 0 {
					t.Fatal("unregistered service returned a port")
				}
				continue
			}
			if name == 0 || k.ipcPorts[k.u64(out)] != p.names[name].port {
				t.Fatalf("slot %d: kext and user disagree", slot)
			}
			if slot == 12 && (get(priv, slot, 0) != name || p.names[name].sends != 2) {
				t.Fatal("launchd send right not coalesced")
			}
			q := p.names[name].port
			if slot == 3 {
				p.releaseSend(name)
				if q.dead || q.sends != 1 {
					t.Fatal("kernel lost the I/O main right on user deallocation")
				}
			}
			k.setX(0, k.u64(out))
			kpiIPCPortReleaseSend(k)
			if slot == 3 && !q.dead {
				t.Fatal("last kernel send right leaked")
			}
		}
		p.uid = 501
		if p.hostSelf() != ordinary {
			t.Fatal("host_self after dropping privilege")
		}
		get(priv, 2, kernInvalidArg)
		if _, ok := priv.request(p, 205, make([]byte, 24)); !ok {
			t.Fatal("ordinary host routine unavailable")
		}
	})
}
