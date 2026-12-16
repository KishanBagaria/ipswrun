package emulator

import (
	"slices"
	"strings"
	"testing"
)

// imageWithCrashInfo is the header of an image linked at base whose __crash_info section is at
// section, as a library's is: in a segment of its own data.
func imageWithCrashInfo(base, section uint64) []byte {
	name := func(s string) []byte { return append([]byte(s), make([]byte, 16-len(s))...) }
	text := slices.Concat(le32(0x19, 72), name("__TEXT"), le64(base, pageSize, 0, pageSize), le32(5, 5, 0, 0))
	data := slices.Concat(le32(0x19, 152), name("__DATA"), le64(section&^(pageSize-1), pageSize, pageSize, pageSize), le32(3, 3, 1, 0),
		name("__crash_info"), name("__DATA"), le64(section, 80), make([]byte, 32))
	return slices.Concat(le32(0xFEEDFACF, cpuARM64, 0, 6, 2, uint32(len(text)+len(data)), 0, 0), text, data)
}

func TestCrashInfo(t *testing.T) {
	for _, c := range []struct {
		name   string
		signal int
		left   func(p *Process, section, strings uint64)
		want   []CrashMessage
	}{
		{"a message, a signature and a second message", sigAbort, func(p *Process, section, at uint64) {
			p.write(at, []byte("Fatal error: no value\n\x00"))
			p.write(at+64, []byte("a signature\x00"))
			p.write(at+128, []byte("first\nsecond\x00"))
			p.write(section, le64(5, at, at+64, 0, at+128))
		}, []CrashMessage{{"libgives.dylib", "Fatal error: no value"}, {"libgives.dylib", "a signature"}, {"libgives.dylib", "first\nsecond"}}},
		{"one message twice", sigTrap, func(p *Process, section, at uint64) {
			p.write(at, []byte("once\x00"))
			p.write(section, le64(5, at, 0, 0, at))
		}, []CrashMessage{{"libgives.dylib", "once"}}},
		{"a cause", sigTrap, func(p *Process, section, at uint64) {
			p.write(at, []byte("a bug\x00"))
			p.write(section, le64(5, at, 0, 0, 0, 0, 0, 96))
		}, []CrashMessage{{"libgives.dylib", "a bug"}, {"libgives.dylib", "Abort Cause 96"}}},
		{"nothing said", sigAbort, func(p *Process, section, at uint64) { p.write(section, le64(5, 0, 0, 0, 0)) }, nil},
		{"a message that is nowhere", sigAbort, func(p *Process, section, at uint64) { p.write(section, le64(5, 0x7F0000000, 0, 0, 0)) }, nil},
		{"no crash", sigKill, func(p *Process, section, at uint64) {
			p.write(at, []byte("not for this\x00"))
			p.write(section, le64(5, at, 0, 0, 0))
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newProcess(t)
			onMain(func() {
				// The image is linked at one address and loaded at another.
				at, ok := p.alloc(5*pageSize, allocation{name: "test"})
				if !ok {
					t.Fatal("no memory")
				}
				const linked = 0x180000000
				section := at + pageSize + 0x40
				p.write(at, imageWithCrashInfo(linked, linked+pageSize+0x40))
				texts, infos := at+2*pageSize, at+3*pageSize
				c.left(p, section, texts)
				p.write(infos+0x200, []byte("/usr/lib/libgives.dylib\x00"))
				// The second image's header is not in memory, and it is passed over.
				p.write(infos+0x100, le64(at, infos+0x200, 0, 0x7F0000000, infos+0x200, 0))
				p.write(infos, slices.Concat(le32(17, 2), le64(infos+0x100, 0, 0, 0)))
				p.imageInfo = [2]uint64{infos, 40}

				mapped := len(p.mapped)
				p.endBySignal(c.signal)
				if got := p.CrashInfo(); !slices.Equal(got, c.want) {
					t.Errorf("crash info %q, want %q", got, c.want)
				}
				if len(p.mapped) != mapped {
					t.Errorf("reading it brought %d pages in", len(p.mapped)-mapped)
				}
			})
		})
	}
}

func TestPeek(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		data := slices.Concat(make([]byte, pageSize-3), []byte("across\x00"), []byte(strings.Repeat("x", 100)))
		at, ok := p.alloc(3*pageSize, allocation{kind: fileRegion, data: data, name: "test"})
		if !ok {
			t.Fatal("no memory")
		}
		if s, ok := p.peekString(at+pageSize-3, 64); !ok || s != "across" {
			t.Errorf("a string across two pages: %q, %v", s, ok)
		}
		if s, ok := p.peekString(at+pageSize+4, 10); !ok || s != "xxxxxxxxxx…" {
			t.Errorf("a string longer than it may be: %q, %v", s, ok)
		}
		if b, ok := p.peek(at+2*pageSize, 8); !ok || !slices.Equal(b, make([]byte, 8)) {
			t.Errorf("past what the file has: %v, %v", b, ok)
		}
		if p.isMapped(at) || p.isMapped(at+pageSize) {
			t.Error("a page that was peeked at came in")
		}
		if _, ok := p.peek(at+4*pageSize, 8); ok {
			t.Error("memory that is not there was read")
		}
	})
}
