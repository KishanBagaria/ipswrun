package emulator

import "testing"

func TestSocketAsyncSnapshot(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}
	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			home, data := t.TempDir(), t.TempDir()
			m, p := setupTestProcessBacked(t, backend, home, data, "")
			onMain(func() {
				if sysSocketpair(p, []uint64{domainLocal, socketStream, 0, dataAddr}) != 0 {
					t.Error("socketpair failed")
					return
				}
				r, w := uint64(p.u32(dataAddr)), uint64(p.u32(dataAddr+4))
				f := p.fds[r].(*socketFD)
				f.fcntlSpecial(p, 6, uint64(-p.group()))
				f.fcntlSpecial(p, 4, flagAsync)
				p.current.sigmask |= 1 << (23 - 1)
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				restored, err := snap.Instantiate(SnapshotRunConfig{Backend: backend, Unicorn: m.cfg.Unicorn,
					Cache: m.cfg.Cache, Home: home, Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}})
				if err != nil {
					t.Error(err)
					return
				}
				defer restored.Close()
				q := restored.Main()
				reader := q.fds[r].(*socketFD)
				if owner, ok := reader.fcntlSpecial(q, 5, 0); !ok || int32(owner) != -int32(q.group()) || reader.flags&flagAsync == 0 {
					t.Errorf("restored owner %d flags %#x", owner, reader.flags)
				}
				if n := q.socketSend(q.fds[w].(*socketFD), []byte("x"), 0, true); n != 1 || len(q.pending) != 1 || q.pending[0].sig != 23 {
					t.Errorf("write %d, pending %+v", n, q.pending)
				}
			})
		})
	}
}

func TestAsyncIoctlFaults(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		anon := &pipeFD{pipe: &pipe{}}
		fifo := &pipeFD{pipe: &pipe{fifo: true}}
		sock := newSocketFD(newLocalStreamSocket(&socketPair{}, false, false), 2)
		for _, tc := range []struct {
			f    fd
			want []int64
		}{
			{anon, []int64{-eFAULT, -eFAULT, 0, -eFAULT, -eFAULT, -eFAULT, -eNOTTY}},
			{fifo, []int64{-eFAULT, -eFAULT, -eOPNOTSUPP, -eFAULT, -eOPNOTSUPP, -eFAULT, -eFAULT}},
			{sock, []int64{-eFAULT, -eFAULT, 0, -eFAULT, -eOPNOTSUPP, -eFAULT, -eFAULT}},
		} {
			for i, cmd := range []uint64{ioctlAsync, ioctlSetOwner, ioctlGetOwner, ioctlSetFront, ioctlGetFront, ioctlSetSocketGroup, ioctlGetSocketGroup} {
				if got := tc.f.ioctl(p, []uint64{0, cmd, 0}); got != tc.want[i] {
					t.Errorf("%T ioctl %#x: %d, want %d", tc.f, cmd, got, tc.want[i])
				}
			}
		}
	})
}
