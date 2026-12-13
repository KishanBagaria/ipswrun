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

func TestApplicationAuditSessions(t *testing.T) {
	m := &Machine{user: user{uid: 501}}
	client := &Process{m: m, uid: 501, auditMasks: [2]uint32{7, 8}}
	job := &launchdJob{application: true, xpcService: true}
	g := Guest{client: client, Job: &Job{Agent: true, plist: job}}
	start := func() *Process {
		p := &Process{m: m, cache: &dyldcache.Cache{Platform: dyldcache.MacOS}, uid: client.uid}
		p.serviceAuditSession(g)
		return p
	}
	// An explicitly assigned session must survive automatic allocation.
	m.auditInfoOf(loginSession)
	m.auditSessions[loginSession+1] = &auditInfo{auid: 502}
	first, second := start(), start()
	if first.auditSessionOf() == second.auditSessionOf() || m.auditInfoOf(loginSession+1).auid != 502 {
		t.Fatal("reused a live session")
	}
	for _, p := range []*Process{first, second} {
		id := p.auditSessionOf()
		if got := *m.auditInfoOf(id); got != (auditInfo{auid: ^uint32(0), kind: 4}) || p.auditMasks != [2]uint32{} {
			t.Fatalf("private session %d: %+v, masks %v", id, got, p.auditMasks)
		}
		token := p.auditToken(p.uid, 20, 42, 1, id)
		if le.Uint32(token) != ^uint32(0) || le.Uint32(token[4:]) != 501 || le.Uint32(token[24:]) != id {
			t.Fatalf("private service token: %x", token)
		}
	}
	g.joins = true
	joined := start()
	m.loginAudit = second.auditSessionOf()
	if joined.auditSessionOf() != loginSession || joined.auditMasks != client.auditMasks {
		t.Fatalf("joined session %d, masks %v", joined.auditSessionOf(), joined.auditMasks)
	}
	g.joins = false
	job.ext = &extensionBundle{}
	if p := start(); p.auditAsid != 0 {
		t.Errorf("extension was assigned a private service session %d", p.auditAsid)
	}
}

func TestAuditSessionWrap(t *testing.T) {
	m := &Machine{auditNext: ^uint32(0) - 1}
	last := m.newAuditSession(auditInfo{})
	next := m.newAuditSession(auditInfo{})
	if last != ^uint32(0)-1 || next != auditSession+1 {
		t.Fatalf("assigned sessions %d then %d", last, next)
	}
}
