package emulator

import "testing"

func TestHostStatistics64(t *testing.T) {
	request := make([]byte, 40)
	copy(request[32:], le32(4, 38)) // HOST_VM_INFO64, HOST_VM_INFO64_COUNT
	reply := migRoutines[219](&Process{}, request).body
	if code := le.Uint32(reply[8:]); code != 0 {
		t.Fatalf("return code %d", code)
	}
	if n := le.Uint32(reply[12:]); n != 38 {
		t.Fatalf("count %d, want 38", n)
	}
	info := reply[16:]
	free, active, inactive, wired := le.Uint32(info), le.Uint32(info[4:]), le.Uint32(info[8:]), le.Uint32(info[12:])
	if total := uint64(free + active + inactive + wired); total*pageSize != guestMemory {
		t.Errorf("pages add up to %d bytes, want hw.memsize %d", total*pageSize, guestMemory)
	}
	if external, internal := le.Uint32(info[136:]), le.Uint32(info[140:]); external+internal != active+inactive {
		t.Errorf("file-backed %d and anonymous %d pages are not the active and inactive ones", external, internal)
	}

	// On macOS 27.2.1 HOST_VM_INFO64 accepts any count >= 24 up to 104 (clamping larger counts to
	// 104), refuses counts < 24 with KERN_FAILURE, and host_statistics64 answers HOST_VM_INFO too.
	copy(request[32:], le32(4, 24))
	if n := le.Uint32(migRoutines[219](&Process{}, request).body[12:]); n != 24 {
		t.Errorf("count %d with room for 24, want 24", n)
	}
	copy(request[32:], le32(4, 30))
	if n := le.Uint32(migRoutines[219](&Process{}, request).body[12:]); n != 30 {
		t.Errorf("count %d with room for 30, want 30", n)
	}
	copy(request[32:], le32(4, 104))
	reply104 := migRoutines[219](&Process{}, request).body
	if code, n := le.Uint32(reply104[8:]), le.Uint32(reply104[12:]); code != 0 || n != 104 {
		t.Errorf("room 104: code=%d count=%d, want 0, 104", code, n)
	} else if maxMem := le.Uint64(reply104[16+392:]); maxMem*pageSize != guestMemory {
		t.Errorf("max_mem_count=%d (%d bytes), want %d", maxMem, maxMem*pageSize, guestMemory)
	}
	copy(request[32:], le32(4, 120))
	if n := le.Uint32(migRoutines[219](&Process{}, request).body[12:]); n != 104 {
		t.Errorf("count %d with room for 120, want 104", n)
	}
	copy(request[32:], le32(4, 23))
	if code := le.Uint32(migRoutines[219](&Process{}, request).body[8:]); code != kernFailure {
		t.Errorf("code %d with room for 23, want %d", code, kernFailure)
	}
	copy(request[32:], le32(4, 4))
	if code := le.Uint32(migRoutines[219](&Process{}, request).body[8:]); code != kernFailure {
		t.Errorf("code %d with room for 4", code)
	}
	copy(request[32:], le32(4, 38))
	if code := le.Uint32(migRoutines[216](&Process{}, request).body[8:]); code != kernInvalidArg {
		t.Errorf("host_statistics HOST_VM_INFO64: code %d", code)
	}
	copy(request[32:], le32(2, 15))
	if code := le.Uint32(migRoutines[219](&Process{}, request).body[8:]); code != 0 {
		t.Errorf("host_statistics64 HOST_VM_INFO: code %d", code)
	}
	if n := le.Uint32(migRoutines[216](&Process{}, request).body[12:]); n != 15 {
		t.Errorf("host_statistics HOST_VM_INFO: count %d, want 15", n)
	}
}
