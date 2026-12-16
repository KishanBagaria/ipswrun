package emulator

import "testing"

// SecureDTLookupEntry's globals are read through a register that holds a page: one that held a
// page and has since been loaded from is not taken for it.
func TestSecureDTLookup(t *testing.T) {
	const lookup = 0x10000
	dt, ok := secureDTLookup(lookup, []uint32{
		adrp(8, 1),
		ldrW(8, 8, 0x20), // DTInitialized
		adrp(9, 2),
		ldrX(9, 9, 0x30), // DTRootNode
		0x9A800120,       // csel x0, x9, x0, eq
		ldrX(10, 8, 0x10),
		adrp(11, 3),
		ldrX(11, 11, 0x40), // DTEnd
	})
	want := secureDT{initialized: lookup + 0x1020, root: lookup + 0x2030, end: lookup + 0x3040}
	if !ok || dt != want {
		t.Errorf("%+v, %v; want %+v", dt, ok, want)
	}
}
