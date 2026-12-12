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
