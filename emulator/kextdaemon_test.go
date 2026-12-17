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
