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
