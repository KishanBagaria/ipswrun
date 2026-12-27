package emulator

import "testing"

// Reuse the same virtual address for a different instruction, then map
// cache maintenance there again. A translated block or hook from the
// previous mapping must not affect the next one.
func TestUnicornCacheRemap(t *testing.T) {
	_, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		e := p.uc.(*unicornEngine)
		for _, op := range []uint32{0xd50b7c20, 0xd503201f, 0xd50b7d20} { // DC CVAP, NOP, DC CVADP
			e.memUnmap(codeAddr, pageSize)
			e.memMapData(codeAddr, pageSize, le32(op), protRead|protExec)
			p.guestFault = nil
			e.setReg(regX0, 8)
			if err := e.start(codeAddr, codeAddr+4, 0); err != nil {
				t.Fatalf("%08x: %v", op, err)
			}
			pc := e.reg(regPC)
			if op == 0xd503201f {
				if p.guestFault != nil || pc != codeAddr+4 || e.cacheHooks[codeAddr] != 0 {
					t.Fatalf("NOP after remap: pc %#x, fault %+v, hook %#x", pc, p.guestFault, e.cacheHooks[codeAddr])
				}
			} else if s := p.guestFault; s == nil || s.addr != 8 || s.esr&^3 != 0x92000144 || pc != codeAddr {
				t.Fatalf("%08x: pc %#x, fault %+v", op, pc, s)
			}
		}
	})
}
