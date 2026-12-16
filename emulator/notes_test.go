package emulator

import (
	"fmt"
	"testing"
)

// A note kept as numbers reads as the text it would have been made into at once, and only the
// last noteKeep are kept.
func TestNotesLazy(t *testing.T) {
	var n notes
	for i := range noteKeep + 5 {
		n.add(noteEntry{kind: noteFormat, text: "  kevent on %#x: filter %#x", args: [8]uint64{uint64(i), 0xfff9}, nargs: 2, thread: -1})
	}
	n.add(noteEntry{kind: noteBSD, text: "read", args: [8]uint64{3, 0x10, 8}, nargs: 3, x0: 9, r: -9, thread: 2, label: "sh"})
	n.add(noteEntry{kind: noteMach, text: "reply_port", r: 0x103, thread: -1})
	n.add(noteEntry{kind: noteFormat, text: "  mach_msg id %d to port %#x: %d bytes queued", tail: ": said", args: [8]uint64{7, 0x203, 40}, nargs: 3, thread: -1})
	got := n.last(4)
	want := []string{
		fmt.Sprintf("  kevent on %#x: filter %#x", noteKeep+4, 0xfff9),
		"[sh] [2] read(0x3, 0x10, 0x8) = errno 9",
		"mach_reply_port() = 0x103",
		"  mach_msg id 7 to port 0x203: 40 bytes queued: said",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("notes read\n%q\nwant\n%q", got, want)
	}
	if all := n.last(1000); len(all) != noteKeep || all[0] != fmt.Sprintf("  kevent on %#x: filter %#x", 8, 0xfff9) {
		t.Errorf("kept %d notes, the first %q", len(all), all[0])
	}
}
