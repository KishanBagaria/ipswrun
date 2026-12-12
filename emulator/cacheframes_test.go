//go:build (darwin && arm64) || (linux && arm64)

package emulator

import "testing"

func TestNativeWritableCacheFrames(t *testing.T) {
	p := newNativeProcess(t)
	q, err := p.m.newProcess(p.exePath, p.exe, p.path)
	if err != nil {
		t.Fatal(err)
	}
	const va = dataAddr + 0x10000
	const vpn = va / pageSize
	for _, proc := range []*Process{p, q} {
		proc.addRegion(&region{start: va, end: va + 2*pageSize, kind: cacheRegion, deny: protAll &^ (protRead | protWrite)})
	}
	data := make([]byte, pageSize)
	copy(data, le64(0x1111))
	p.m.cachePages = map[cachePage][]byte{
		{p.cache, va, 0}:            data,
		{p.cache, va + pageSize, 0}: data,
	}
	if !q.faultPage(va+pageSize, true) || q.mapped[vpn+1] != copiedFilePage || len(p.m.cacheFrames) != 0 {
		t.Fatal("initial store should fault directly into a private page")
	}
	q.uc.memWrite(va+pageSize, le64(0x3333))
	if !p.materialize(va) || !q.materialize(va) {
		t.Fatal("cache read fault failed")
	}
	a, b := p.uc.(*vmEngine).pages[vpn], q.uc.(*vmEngine).pages[vpn]
	if !a.common || !b.common || a.ipa != b.ipa || a.prot != protRead || b.prot != protRead {
		t.Fatal("clean writable cache pages should share one read-only frame")
	}
	clean := p.cachePages(va, pageSize)
	if &clean[0] != &a.mem[0] || cap(clean) != int(pageSize) {
		t.Fatal("cached bytes should be a bounded view of the shared frame")
	}
	p.setX(0, va)
	p.setX(1, 0x2222)
	p.write(codeAddr, le32(0xF9000001)) // str x1, [x0]
	if err := p.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if a.common || !b.common || p.mapped[vpn] != copiedFilePage || q.mapped[vpn] != privateFilePage {
		t.Fatal("guest store should privatize only the writer's page")
	}
	if le.Uint64(p.cachePages(va, pageSize)) != 0x1111 {
		t.Fatal("private write changed the clean page")
	}
	if p.u64(va) != 0x2222 || q.u64(va) != 0x1111 || p.u64(va+pageSize) != 0x1111 || q.u64(va+pageSize) != 0x3333 {
		t.Fatal("private cache writes were lost or leaked to the other process")
	}
}
