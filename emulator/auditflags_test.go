package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestAuditSessionFlags(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const buf = dataAddr
		p.cache.Platform = dyldcache.MacOS
		p.uid = 501
		p.auditAsid = loginSession
		p.auditMasks = [2]uint32{123, 456}
		peer := &Process{m: p.m, auditAsid: loginSession, uid: 502}
		check := func(flags uint64, want int64, after uint64) {
			t.Helper()
			p.write(buf, le64(flags))
			if got := p.result(t, "auditon", 40, buf, 8); got != want {
				t.Errorf("uid %d requesting %#x = %d, want %d", p.uid, flags, got, want)
			}
			if r := p.result(t, "auditon", 39, buf, 8); r != 0 || p.u64(buf) != after {
				t.Errorf("flags after %#x = %#x, error %d, want %#x", flags, p.u64(buf), r, after)
			}
			if got := le.Uint64(peer.auditRecord(loginSession)[40:]); got != after {
				t.Errorf("another session member sees %#x, want %#x", got, after)
			}
		}
		check(0x6030, 0, 0x6030)
		check(0x2020, -eINVAL, 0x6030) // cannot also clear graphics
		check(0x2030, 0, 0x2030)
		check(0x6030, -eINVAL, 0x2030) // cannot set authentication
		p.uid = 0
		check(0x4020, 0, 0x4020)
		check(0x6030, 0, 0x6030)
		check(0x6010, -eINVAL, 0x6030) // immutable terminal flag
		check(1<<63|0x6030, -eINVAL, 0x6030)
		if p.auditMasks != [2]uint32{123, 456} || p.m.auditInfoOf(auditSession).flags != 1 {
			t.Error("updating flags changed the caller's masks or another session")
		}
		p.cache.Platform = dyldcache.IOS
		p.write(buf, le64(0x2030))
		if got := p.result(t, "auditon", 40, buf, 8); got != -eNOSYS || p.m.auditInfoOf(loginSession).flags != 0x6030 {
			t.Errorf("iOS auditon = %d or changed session state", got)
		}
	})
}
