package emulator

import (
	"slices"
	"testing"
)

func TestProcessorSetControl(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		host := kernelPort{kind: kindHost}
		name := p.kernelSelf(&p.m.pset, kindPsetName)
		request := func(set uint32) migReply {
			body := slices.Concat(header(bitsComplex, 40, 0, 420), le32(1), portDescriptor(set, copySend))
			r, ok := host.request(p, 420, body)
			if !ok {
				t.Fatal("unhandled host_processor_set_priv")
			}
			return r
		}
		p.uid = 501
		if r := request(name); r.complex || le.Uint32(r.body[8:]) != kernInvalidArg || p.m.psetControl != nil {
			t.Fatal("unprivileged access")
		}
		p.uid = 0
		if r := request(name); r.complex || le.Uint32(r.body[8:]) != kernInvalidArg {
			t.Fatal("ordinary host port granted processor set control")
		}
		host = kernelPort{kind: kindHostPriv}
		for _, bad := range []uint32{0, portDead, p.kernelSelf(&p.m.host, kindHost)} {
			if r := request(bad); r.complex || le.Uint32(r.body[8:]) != kernInvalidArg {
				t.Fatalf("accepted set %x", bad)
			}
		}
		if r := request(0xabcdef); r.refused != sendInvalidRight {
			t.Fatal("accepted missing send right")
		}
		r := request(name)
		if !r.complex {
			t.Fatal("no control port")
		}
		control := le.Uint32(r.body[4:])
		if control == name || p.names[control].port != p.m.psetControl {
			t.Fatal("wrong control port")
		}
		if again := request(control); !again.complex || le.Uint32(again.body[4:]) != control || p.names[control].sends != 2 {
			t.Fatal("control right not reused")
		}
		k := p.m.psetControl.object
		if r, ok := k.request(p, 4000, append(make([]byte, 32), le32(4, 4)...)); !ok || le.Uint32(r.body[8:]) != 0 {
			t.Fatal("control port cannot read set statistics")
		}
	})
}

func TestProcessorSetTaskRights(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		k := kernelPort{kind: kindPsetControl}
		body := func(flavor uint32) []byte { return append(make([]byte, 32), le32(flavor)...) }
		for flavor := uint32(0); flavor < 4; flavor++ {
			r, ok := k.request(p, 4010, body(flavor))
			if !ok || !r.complex || len(r.memory) != 1 || len(r.memory[0].data) != 8 || le.Uint32(r.body[16:]) != 2 || le.Uint32(r.body[28:]) != 2 {
				t.Fatalf("flavor %d: %+v", flavor, r)
			}
			for i, task := range []*Process{p, q} {
				name := le.Uint32(r.memory[0].data[4*i:])
				want := []*port{task.task, task.taskRead, task.taskInspect, task.taskName}[flavor]
				if want == nil || p.names[name].port != want {
					t.Fatalf("flavor %d, task %d: wrong right", flavor, i)
				}
			}
		}
		if r, ok := k.request(p, 4010, body(4)); !ok || r.complex || le.Uint32(r.body[8:]) != kernInvalidArg {
			t.Fatal("accepted unknown task flavor")
		}
		q.exited = true
		defer func() { q.exited = false }()
		r, ok := k.request(p, 4005, make([]byte, 24))
		if !ok || len(r.memory) != 1 || len(r.memory[0].data) != 4 || p.names[le.Uint32(r.memory[0].data)].port != p.task {
			t.Fatal("legacy query did not return only live task control rights")
		}
	})
}

func TestTaskPolicyUsesCallerPrivilege(t *testing.T) {
	caller, target := &Process{uid: 501}, &Process{}
	k := kernelPort{kind: kindTask, of: target, at: &target.taskRead}
	body := append(make([]byte, 32), le32(4, 16, 0)...)
	r, ok := k.request(caller, 3421, body)
	if !ok || r.none || le.Uint32(r.body[8:]) != 2 {
		t.Fatalf("unprivileged policy result: %+v", r)
	}
	caller.uid, target.uid = 0, 501
	check := func(req, eff, rawReq, rawEff uint64) {
		t.Helper()
		r, ok := k.request(caller, 3421, body)
		if !ok || r.none || len(r.body) != 84 || le.Uint32(r.body[8:]) != 0 || le.Uint32(r.body[12:]) != 16 ||
			!slices.Equal(r.body[16:80], le64(req, eff, 0, 0, 0, 0, rawReq, rawEff)) || le.Uint32(r.body[80:]) != le.Uint32(body[40:]) {
			t.Fatalf("policy state: %+v", r)
		}
	}
	const eff, rawEff = 2<<8 | 5<<28, 2<<7 | 5<<30
	check(2<<8, eff, 2<<8, rawEff)
	target.policy.base[0] = latencyTiers + 3
	target.policy.override[0] = latencyTiers + 2
	target.policy.role = 1
	check(2<<8|3<<20|1<<24|2<<40, eff|2<<16|1<<20,
		2<<8|3<<11|1<<21|2<<26, rawEff|2<<11|1<<20)
	target.plist = &Job{}
	if r, ok = k.request(caller, 3421, body); !ok || !r.none {
		t.Fatal("unmodeled job policy should stop")
	}
	body[40] = 1
	check(0, 0, 0, 0)
}

func TestPurgeableTaskInfo(t *testing.T) {
	p := &Process{mapped: map[uint64]pageSource{1: anonymousPage, 2: anonymousPage, 3: anonymousPage, 4: anonymousPage}}
	p.regions = []*region{
		{start: pageSize, end: 2 * pageSize, vmID: 1, purgeable: true, volatile: 1},
		{start: 2 * pageSize, end: 3 * pageSize, vmID: 1, purgeable: true, volatile: 1, into: pageSize},
		{start: 3 * pageSize, end: 4 * pageSize, vmID: 2, purgeable: true, volatile: 1, deny: protWrite},
		{start: 4 * pageSize, end: 5 * pageSize, vmID: 3, purgeable: true},
		{start: 5 * pageSize, end: 7 * pageSize, vmID: 4, purgeable: true, volatile: 2},
	}
	var buf [24]byte
	p.purgeableInfo(buf[:])
	if !slices.Equal(buf[:], le64(pageSize, 2*pageSize, 3*pageSize)) {
		t.Fatalf("volatile pmap, resident, virtual: %x", buf)
	}
}
