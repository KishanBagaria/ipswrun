package emulator

import (
	"bytes"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSnapshotThreadTimeConstraint(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	p.target = p.current
	set := func(computation uint32) migReply {
		return migThreadPolicySet(p, append(make([]byte, 32), le32(threadTimeConstraintPolicy, 4, 48000, computation, 12001, 1)...))
	}
	if got := set(2400); !bytes.Equal(got.body, migCode(0).body) {
		t.Fatalf("valid time constraint: %+v", got)
	}
	p.current.control.Class = 3
	if got := set(12002); !bytes.Equal(got.body, migCode(kernInvalidArg).body) || p.current.control.Class != 3 {
		t.Fatalf("invalid update changed QoS or did not fail: %+v", got)
	}
	p.target = nil
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	th := q.current
	if th.constraint != (threadConstraint{48000, 6000, 12001, 1}) || th.priority() != 97 || th.policy() != policyRR {
		t.Fatalf("lost scheduling mode or normalized constraint: %+v", th.constraint)
	}
	if err := q.setThreadSelf(0, 0, 4); err != 0 || th.realtime() || !th.fixed || th.priority() != 31 {
		t.Fatalf("switching to fixed priority: %d, constraint %+v", err, th.constraint)
	}
}
