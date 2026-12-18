package emulator

import "testing"

// tracker_action refuses a process not entitled to the table, root too; one entitled adds an
// entry of a whole set of TLVs, and is refused one of a part missing, too long or of nothing,
// as tracker_add has it.
func TestTrackerAction(t *testing.T) {
	p := newProcess(t)
	p.uid = 0
	tlv := func(kind byte, v []byte) []byte { return append(append([]byte{kind}, le32(uint32(len(v)))...), v...) }
	app := make([]byte, 16)
	app[0] = 1
	whole := func(skip byte, domain string, flags uint32) []byte {
		var b []byte
		for _, part := range []struct {
			kind byte
			v    []byte
		}{{1, []byte{domainInternet, 0}}, {2, sockaddrIn([4]byte{93, 184, 216, 34})}, {6, le32(flags)}, {3, app}, {4, []byte(domain)}} {
			if part.kind != skip {
				b = append(b, tlv(part.kind, part.v)...)
			}
		}
		return b
	}
	onMain(func() {
		at := uint64(dataAddr)
		add := func(b []byte) int64 {
			p.write(at, b)
			return p.trackerAdd(at, uint64(len(b)))
		}
		if r := sysTrackerAction(p, []uint64{trackerAdd, at, 8}); r != -ePERM {
			t.Errorf("not entitled, as root: %d", r)
		}
		for _, c := range []struct {
			what string
			b    []byte
			want int64
		}{
			{"whole", whole(0, "example.com", 0), 0},
			{"no family", whole(1, "example.com", 0), -eNOENT},
			{"no address", whole(2, "example.com", 0), -eNOENT},
			{"no flags", whole(6, "example.com", 0), 0},
			{"no application", whole(3, "example.com", 0), -eINVAL},
			{"no domain", whole(4, "example.com", 0), -eINVAL},
			{"a domain of nothing", whole(0, "", 0), -eINVAL},
			{"a short domain too long", whole(0, "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcd", trackerFlagsShort), -eINVAL},
			{"a tracker's with no owner", whole(0, "example.com", trackerFlagsTracker), -eINVAL},
		} {
			if r := add(c.b); r != c.want {
				t.Errorf("%s: %d, want %d", c.what, r, c.want)
			}
		}
		if r := p.trackerAdd(at, 0); r != -eINVAL {
			t.Errorf("of nothing: %d", r)
		}
		if r := p.trackerAdd(at, 300*1024); r != -eNOMEM {
			t.Errorf("of 300 KB: %d", r)
		}
	})
	if len(p.m.trackers) != 1 {
		t.Fatalf("%d entries, want 1 (one application and address)", len(p.m.trackers))
	}
	for _, e := range p.m.trackers {
		if e.domain != "example.com" {
			t.Errorf("domain %q", e.domain)
		}
	}
	if _, err := p.m.Snapshot(); err == nil {
		t.Errorf("a machine whose table has entries was snapshotted")
	}
}
