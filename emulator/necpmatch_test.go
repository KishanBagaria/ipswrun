package emulator

import (
	"bytes"
	"testing"
)

func TestNecpMatchPolicy(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out = dataAddr + 2048
		p.platform = false
		check := func(params []byte, decision, route, skip uint32) {
			t.Helper()
			p.write(dataAddr, params)
			p.write(out, bytes.Repeat([]byte{0xa5}, 689))
			if r := p.result(t, "necp_match_policy", dataAddr, uint64(len(params)), out); r != 0 {
				t.Fatalf("match: %d", r)
			}
			want := make([]byte, 689)
			copy(want, le32(decision, 0, 0, 0, route, 1, skip))
			want[688] = 0xa5
			if got := p.read(out, 689); !bytes.Equal(got, want) {
				t.Fatalf("parameters %x: got header %x, want %x (sentinel %x)", params, got[:28], want[:28], got[688])
			}
		}
		addr := func(ip byte) []byte {
			v := make([]byte, 29)
			v[0], v[1], v[2], v[5], v[8] = 32, 16, domainInternet, ip, 1
			return v
		}
		remote := appendNecpTLV(nil, 13, addr(127))
		check([]byte{0}, 0, 0, 0)
		check(appendNecpTLV(nil, 9, []byte("lo0\x00")), 1, 1, 1)
		check(appendNecpTLV(nil, 9, []byte("lo0")), 0, 0, 0)
		check(append(remote, 13, 29, 0, 0, 0), 1, 1, 1)
		check(appendNecpTLV(remote, 13, addr(192)), 0, 0, 0)
		v6 := make([]byte, 29)
		v6[0], v6[1], v6[2], v6[24] = 128, 28, domainSix, 1
		check(appendNecpTLV(nil, 12, v6), 1, 1, 1)
		p.entitlements = "<plist><dict><key>com.apple.developer.media-device-discovery-extension</key><true/></dict></plist>"
		check(remote, 3, 0, 1)
		p.entitlements = ""
		p.m.multicastRoute = true
		p.platformID, p.sdk = 2, 14<<16
		group := appendNecpTLV(nil, 13, addr(224))
		check(group, 3, 1, 1)
		p.entitlements = "<plist><dict><key>com.apple.developer.networking.multicast</key><true/></dict></plist>"
		check(group, 0, 1, 0)
		p.newFD(&necpSession{policies: map[uint32][]byte{1: {1}}})
		if _, _, stop := p.trap(number(t, "necp_match_policy"), dataAddr, 1, out); stop == "" {
			t.Fatal("matched despite an unsupported session policy")
		}
	})
}
