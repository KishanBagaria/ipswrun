package emulator

import (
	"bytes"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestHostMemoryInfo(t *testing.T) {
	specs := []byte{1}
	for _, key := range []string{"ipc ports", "ipc kmsgs", "fileproc", "fileglob"} {
		var name [zoneNameBytes]byte
		copy(name[:], key)
		specs = append(specs, name[:]...)
		specs = le.AppendUint64(specs, 80)
	}
	m := &Machine{clock: &clock{}, version: "Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103"}
	m.cfg.KernelReading = func(string, func([]byte) ([]byte, error)) ([]byte, error) { return specs, nil }
	a, b := &port{}, &port{}
	a.queue = []machMessage{{rights: []carried{{port: b}}}}
	b.queue = []machMessage{{reply: carried{port: a}}}
	q := &userKqueue{}
	p := &Process{m: m, uid: 501, pid: 123, names: map[uint32]*right{1: {port: a}, 2: {port: a}, 3: {port: &port{dead: true}}}, fds: map[uint64]fd{3: q, 4: q}}
	m.procs = []*Process{p}
	call := func(id uint32) (migReply, bool) {
		return (kernelPort{kind: kindHost}).request(p, id, header(0, 24, 0, id))
	}
	check := func(id uint32, counts []uint32, want []uint64) {
		t.Helper()
		reply, ok := call(id)
		if !ok || !reply.complex || len(reply.memory) != len(counts) || !bytes.HasSuffix(reply.body, le32(counts...)) {
			t.Fatalf("request %d: answered %v body %x", id, ok, reply.body)
		}
		for i, mem := range reply.memory {
			if mem.at != 28+16*i || len(mem.data) != int(counts[i])*[]int{zoneNameBytes, zoneInfoBytes, memoryInfoBytes}[i] {
				t.Fatalf("descriptor %d offset %d bytes %d", i, mem.at, len(mem.data))
			}
		}
		for i, n := range want {
			got := reply.memory[1].data[i*zoneInfoBytes : (i+1)*zoneInfoBytes]
			if !bytes.Equal(got, le64(n, 0, 0, 80, 0, 0, 0, 0)) {
				t.Errorf("zone %d: %x, want count %d with redacted sizes", i, got, n)
			}
		}
	}
	check(227, []uint32{4, 4, 3}, []uint64{2, 2, 2, 1})
	a.queue = nil
	delete(p.fds, 4)
	check(220, []uint32{4, 4}, []uint64{1, 0, 1, 1})
	specs = specs[:len(specs)-1]
	if _, ok := call(227); ok {
		t.Error("accepted a truncated zone reading")
	}
	p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
	for _, id := range []uint32{220, 227} {
		if r, ok := call(id); !ok || !bytes.Equal(r.body, migCode(kernDenied).body) {
			t.Errorf("unentitled host %d: %x", id, r.body)
		}
	}
	m.version = "Darwin Kernel Version 20.1.0: test; root:xnu-1/RELEASE_ARM64_T8103"
	if r, ok := call(227); !ok || !bytes.Equal(r.body, migCode(22).body) {
		t.Errorf("host_priv_t conversion: %x", r.body)
	}
}
