package emulator

import (
	"encoding/hex"
	"testing"
)

func TestNecpSignedClientID(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const kind, buf = dataAddr + 64, dataAddr + 128
		fd := sysNecpOpen(p, []uint64{0})
		request := func(action uint64) int64 {
			return sysNecpClientAction(p, []uint64{uint64(fd), action, kind, 4, buf, 52})
		}
		p.write(kind, le32(1))
		for i := range p.uuid {
			p.uuid[i] = byte(i)
		}
		for i := range p.m.necpIDKey {
			p.m.necpIDKey[i] = byte(i)
		}
		if r := request(24); r != 0 {
			t.Fatalf("get signed ID: %d", r)
		}
		// Independent HMAC-SHA256 vector for key 00..1f, UUID 00..0f.
		if hex.EncodeToString(p.read(buf+20, 32)) != "3ea6163532ebcac8ffb7a27590873e20666a3bbbd898bf3ce739942923ca1029" {
			t.Fatal("incorrect application ID tag")
		}
		caller := [16]byte{99}
		p.uuid = caller
		p.uid = 0
		if r := request(25); r != 0 || p.networkUUID != [16]byte(p.read(buf, 16)) || p.uuid != caller {
			t.Fatalf("set signed ID: %d, attribution %x, executable %x", r, p.networkUUID, p.uuid)
		}
		before := p.networkUUID
		p.write(buf, []byte{42})
		if r := request(25); r != -80 || p.networkUUID != before {
			t.Fatalf("modified UUID: %d, attribution %x", r, p.networkUUID)
		}
		p.write(buf, before[:])
		p.m.initNecpIDKey()
		if r := request(25); r != -80 || p.networkUUID != before {
			t.Fatalf("different boot: %d, attribution %x", r, p.networkUUID)
		}
	})
}

// TestNecpParamsAreLoopback holds the remote address and endpoint parameters to the layouts XNU
// necp_client_parse_parameters reads: a prefix byte before the sockaddr for 13, none for 201.
func TestNecpParamsAreLoopback(t *testing.T) {
	sin := func(a, b, c, d byte) []byte { return []byte{16, 2, 0x1f, 0x90, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0} }
	sin6 := func(last byte) []byte {
		b := make([]byte, 28)
		b[0], b[1], b[23] = 28, 30, last
		return b
	}
	pad := func(b []byte, n int) []byte { return append(b, make([]byte, n-len(b))...) }
	for _, c := range []struct {
		name   string
		params []byte
		want   bool
	}{
		{"address 127.0.0.1", appendNecpTLV(nil, 13, pad(append([]byte{0}, sin(127, 0, 0, 1)...), 29)), true},
		{"address ::1", appendNecpTLV(nil, 13, append([]byte{128}, sin6(1)...)), true},
		{"address without its prefix", appendNecpTLV(nil, 13, pad(sin(127, 0, 0, 1), 29)), false},
		{"address too short", appendNecpTLV(nil, 13, append([]byte{0}, sin(127, 0, 0, 1)...)), false},
		{"endpoint 127.0.0.1", appendNecpTLV(nil, 201, pad(sin(127, 0, 0, 1), 28)), true},
		{"endpoint 10.0.0.1", appendNecpTLV(nil, 201, pad(sin(10, 0, 0, 1), 28)), false},
		{"endpoint by name", appendNecpTLV(nil, 201, pad([]byte{0, 0, 0x1f, 0x90, 1}, 40)), false},
		{"the last valid wins", appendNecpTLV(appendNecpTLV(nil, 201, pad(sin(127, 0, 0, 1), 28)), 13, pad(append([]byte{0}, sin(10, 0, 0, 1)...), 29)), false},
	} {
		if got := necpParamsAreLoopback(c.params); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
