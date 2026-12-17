package emulator

import "testing"

// A kext_request the kernel answers with no response passes the response as none, at address 0,
// and the log it made out of line, with how the request went.
func TestKextRequestReplyEmptyResponse(t *testing.T) {
	logged := []byte("<array ID=\"0\"></array>\x00")
	r := kextRequestReply(nil, logged, 0xdc008004)
	if len(r.memory) != 1 || r.memory[0].at != 24+4+16 || string(r.memory[0].data) != string(logged) {
		t.Fatalf("memory = %+v, want only the log, in the second descriptor", r.memory)
	}
	n := len(r.body)
	if got := le.Uint32(r.body[n-12:]); got != 0 {
		t.Errorf("response length = %d, want 0", got)
	}
	if got := le.Uint32(r.body[n-4:]); got != 0xdc008004 {
		t.Errorf("result = %#x, want 0xdc008004", got)
	}
}

func TestKextPredicate(t *testing.T) {
	q := "<dict><key>Kext Request Predicate</key><string>DaemonReady</string></dict>"
	if got := kextPredicate(q); got != "DaemonReady" {
		t.Errorf("kextPredicate = %q, want DaemonReady", got)
	}
	if got := kextPredicate("<dict></dict>"); got != "" {
		t.Errorf("kextPredicate of no predicate = %q, want none", got)
	}
}

// The call iokit_ident_no_senders makes after its cast is found on a kernel that does not name
// the cast: the call given the class's meta as its second argument is the cast, and is passed;
// meta put in x1 and then something else is not. On a kernel that names the cast, only the
// cast is passed.
func TestCallAfterIdentCast(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		k := newTestKextHost(t, p)
		const ident = 7
		code := k.mallocZero(2 * pageSize)
		code = align(code, pageSize)
		k.mapped[code/pageSize] = 1
		meta := code + 0x810
		bl := func(at, to uint64) uint32 { return 0x94000000 | uint32((to-at)/4)&0x03FFFFFF }
		build := func(metaReg, then uint32) uint64 {
			words := []uint32{
				0xAA0103E2,             // mov x2, x1
				0x52800001 | ident<<5,  // mov w1, #ident
				bl(code+8, code+0x400), // the first call
				0x90000000 | metaReg,   // adrp xd, meta's page
				0x91000000 | 0x810<<10 | metaReg<<5 | metaReg, // add xd, xd, #meta
				then,                    // what comes before the next call
				bl(code+24, code+0x500), // the cast, or the call after an inlined one
				bl(code+28, code+0x600), // the call after the cast
				0xD65F03C0,              // ret
			}
			for i, w := range words {
				k.write(code+uint64(i*4), le32(w))
			}
			return k.callAfterIdentCast(code, ident, meta)
		}
		const nop, movX1 = 0xD503201F, 0xAA1403E1 // mov x1, x20
		if got := build(1, nop); got != code+0x600 {
			t.Errorf("with the cast called: %#x, want %#x", got, code+0x600)
		}
		if got := build(8, nop); got != code+0x500 {
			t.Errorf("with the cast inlined: %#x, want %#x", got, code+0x500)
		}
		if got := build(1, movX1); got != code+0x500 {
			t.Errorf("with the cast inlined and x1 set after meta: %#x, want %#x", got, code+0x500)
		}
		k.symByName["__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass"] = code + 0x700
		if got := build(1, nop); got != code+0x500 {
			t.Errorf("with the cast named and inlined, meta left in x1: %#x, want %#x", got, code+0x500)
		}
	})
}
