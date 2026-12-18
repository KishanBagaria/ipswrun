package emulator

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The bytes of the events are those IOKit's IOHIDEventCreateData gave on macOS 27.2 for the
// events IOHIDEventCreateKeyboardEvent and IOHIDEventCreateRelativePointerEvent made, with no
// time, as Virtualization calls them.
func TestHIDEventData(t *testing.T) {
	const header = "00000000 00000000 00000000 00000000 01000000 00000000 "
	for _, c := range []struct {
		what string
		got  []byte
		want string
	}{
		{"a key down", hidKeyboardEventData(4, true), header + "01000000 20000000 03000000 01000000 00000000 07000400 01000000 00000000 01000000"},
		{"a key up", hidKeyboardEventData(4, false), header + "01000000 20000000 03000000 01000000 00000000 07000400 00000000 00000000 01000000"},
		{"the pointer, a button held on", hidPointerEventData(0.5, 0.25, 1, 1), header + "01000000 20000000 11000000 01000000 00000000 00800000 00400000 00000000 01000000 00000000 00000000 00000000 00000000"},
		{"the left button pressed", hidPointerEventData(0.5, 0.25, 1, 0), header + "02000000 20000000 11000000 01000000 00000000 00800000 00400000 00000000 01000000 20000000 02000000 01000000 01000000 01000000 00000100 01010000 01000000 00000000 00000000 00000000 00000000"},
		{"the left button let go", hidPointerEventData(0.5, 0.25, 0, 1), header + "02000000 20000000 11000000 01000000 00000000 00800000 00400000 00000000 00000000 20000000 02000000 01000000 01000000 00000000 00000000 01010000 00000000 00000000 00000000 00000000 00000000"},
		{"the right button pressed with the left held", hidPointerEventData(0.5, 0.25, 3, 1), header + "02000000 20000000 11000000 01000000 00000000 00800000 00400000 00000000 03000000 20000000 02000000 01000000 01000000 03000000 00000100 01010000 01000000 00000000 00000000 00000000 00000000"},
		{"two buttons let go", hidPointerEventData(0.5, 0.25, 0, 3), header + "03000000 20000000 11000000 01000000 00000000 00800000 00400000 00000000 00000000 20000000 02000000 01000000 01000000 00000000 00000000 01010000 00000000 20000000 02000000 01000000 01000000 00000000 00000000 01010000 00000000 00000000 00000000 00000000 00000000"},
		{"the middle button pressed", hidPointerEventData(1, 0, 4, 0), header + "02000000 20000000 11000000 01000000 00000000 00000100 00000000 00000000 04000000 20000000 02000000 01000000 01000000 04000000 00000100 01010000 01000000 00000000 00000000 00000000 00000000"},
	} {
		if got := hex.EncodeToString(c.got); got != strings.ReplaceAll(c.want, " ", "") {
			t.Errorf("%s: %s, not %s", c.what, got, strings.ReplaceAll(c.want, " ", ""))
		}
	}
}

func TestParseInput(t *testing.T) {
	events, err := ParseInput("# a comment\n2 type aB\n1 move 0.5 0.25\n1.5 click\n3 key command down\n3 key 0x2c\n3.2 key command up\n4 button right down\n5 screenshot  a b.png \n")
	if err != nil {
		t.Fatal(err)
	}
	ms := time.Millisecond
	want := []InputEvent{
		{At: 1000 * ms, Pointer: true, X: 0.5, Y: 0.25},
		{At: 1500 * ms, Pointer: true, X: 0.5, Y: 0.25, Buttons: 1},
		{At: 1550 * ms, Pointer: true, X: 0.5, Y: 0.25},
		{At: 2000 * ms, Usage: 0x04, Down: true},
		{At: 2050 * ms, Usage: 0x04},
		{At: 2100 * ms, Usage: 0xe1, Down: true},
		{At: 2100 * ms, Usage: 0x05, Down: true},
		{At: 2150 * ms, Usage: 0x05},
		{At: 2150 * ms, Usage: 0xe1},
		{At: 3000 * ms, Usage: 0xe3, Down: true},
		{At: 3000 * ms, Usage: 0x2c, Down: true},
		{At: 3050 * ms, Usage: 0x2c},
		{At: 3200 * ms, Usage: 0xe3},
		{At: 4000 * ms, Pointer: true, X: 0.5, Y: 0.25, Buttons: 2},
		{At: 5000 * ms, Shot: "a b.png"},
	}
	if len(events) != len(want) {
		t.Fatalf("%d events, not %d: %+v", len(events), len(want), events)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event %d is %+v, not %+v", i, events[i], want[i])
		}
	}
	for _, bad := range []string{"move 1 2", "1 move 1", "1 jump", "1 key nokey", "1 type \x01", "1 button left", "-1 click", "1 click up", "1 still", "1 still 0", "1 still -2", "1 still a", "1 still 1e-10", "1 still 1e20", "1 still NaN", "1 still Inf", "1 end now", "1 screenshot"} {
		if _, err := ParseInput(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	events, err = ParseInput("30 still 2.5\n30 key return\n")
	if err != nil || len(events) != 3 || events[0] != (InputEvent{At: 30 * time.Second, Still: 2500 * ms}) || events[1].Usage != 0x28 {
		t.Errorf("a wait for the display and what follows it: %+v, %v", events, err)
	}
	events, err = ParseInput("40 end\n30 still 2\n")
	if err != nil || len(events) != 2 || events[1] != (InputEvent{At: 40 * time.Second, End: true}) {
		t.Errorf("the script's end: %+v, %v", events, err)
	}
	for c, usage := range map[byte]uint32{'a': 0x04, 'z': 0x1d, '1': 0x1e, '0': 0x27, '-': 0x2d, '=': 0x2e, '[': 0x2f, ']': 0x30, '\\': 0x31, ';': 0x33, '\'': 0x34, '`': 0x35, ',': 0x36, '.': 0x37, '/': 0x38, ' ': 0x2c} {
		if got, shift, ok := inputKey(c); !ok || shift || got != usage {
			t.Errorf("%q is key %#x (shift %v, %v), not %#x", c, got, shift, ok, usage)
		}
	}
	for c, usage := range map[byte]uint32{'A': 0x04, '!': 0x1e, ')': 0x27, '_': 0x2d, '?': 0x38, ':': 0x33, '~': 0x35} {
		if got, shift, ok := inputKey(c); !ok || !shift || got != usage {
			t.Errorf("%q is key %#x (shift %v, %v), not shifted %#x", c, got, shift, ok, usage)
		}
	}
}

// A service's attachment is its index, the kind, its vendor, product, usage page and usage,
// and its properties with the NUL that ends them, as the driver reads them
// (AppleVirtualPlatformHIDBridge::handleServiceAttachedEvent).
func TestHIDServiceAttachment(t *testing.T) {
	msg := avpHIDServices[avpHIDTrackpad].attachment(avpHIDTrackpad)
	if got := hex.EncodeToString(msg[:14]); got != "0101"+"ac05"+"0200"+"01000000"+"02000000" {
		t.Errorf("the trackpad's attachment begins %s", got)
	}
	if props := string(msg[14:]); !strings.HasPrefix(props, "<dict><key>Manufacturer</key>") || !strings.HasSuffix(props, "</dict>\x00") || len(msg) > 0x800 {
		t.Errorf("the trackpad's properties are %q (%d bytes in all)", props, len(msg))
	}
	if msg := avpHIDServices[avpHIDKeyboard].attachment(avpHIDKeyboard); hex.EncodeToString(msg[:14]) != "0001"+"ac05"+"0100"+"01000000"+"06000000" {
		t.Errorf("the keyboard's attachment begins %x", msg[:14])
	}
}

func TestMatchJobClass(t *testing.T) {
	for _, c := range []struct {
		matching map[string]any
		class    string
		ok       bool
	}{
		{map[string]any{"IOProviderClass": "AppleVirtualPlatformHIDInterface"}, "AppleVirtualPlatformHIDInterface", true},
		{map[string]any{"IOProviderClass": "IOMedia", "IOMatchLaunchStream": true}, "IOMedia", true},
		{map[string]any{"IOProviderClass": "IOMedia", "IOPropertyExistsMatch": "BSD Name", "IOMatchAll": true}, "IOMedia", true},
		{map[string]any{"IOProviderClass": "IOMedia", "IOPropertyExistsMatch": false}, "", false},
		{map[string]any{"IOProviderClass": "IOMedia", "IOMatchAll": false}, "IOMedia", true},
		{map[string]any{"IOProviderClass": "IOMedia", "IOMatchLaunchStream": false}, "IOMedia", true},
		{map[string]any{"IOProviderClass": "IOUSBHostDevice", "idVendor": int64(1452)}, "IOUSBHostDevice", true},
		{map[string]any{"IOMatchLaunchStream": true}, "", false},
		{nil, "", false},
	} {
		if class, ok := matchJobClass(c.matching); class != c.class || ok != c.ok {
			t.Errorf("%v: %q, %v", c.matching, class, ok)
		}
	}
}

// What the live page says was done is a pointer's place and buttons or a key, and nothing
// else is taken for input.
func TestLiveInput(t *testing.T) {
	if e, ok := liveInput("p 0.25 0.75 1"); !ok || !e.Pointer || e.X != 0.25 || e.Y != 0.75 || e.Buttons != 1 {
		t.Errorf("a pointer's line gave %+v, %v", e, ok)
	}
	if e, ok := liveInput("k 40 1"); !ok || e.Pointer || e.Usage != 0x28 || !e.Down {
		t.Errorf("a key's line gave %+v, %v", e, ok)
	}
	if e, ok := liveInput("k 231 0"); !ok || e.Usage != 0xe7 || e.Down {
		t.Errorf("the last key's line gave %+v, %v", e, ok)
	}
	for _, line := range []string{"", "p 1.5 0 0", "p -0.1 0 0", "p NaN 0 0", "p 0 0 8", "p 0 0", "k 3 1", "k 232 1", "k 40 2", "k 40", "move 0 0", "k 0x28 1"} {
		if e, ok := liveInput(line); ok {
			t.Errorf("%q was taken for %+v", line, e)
		}
	}
}

// The live page is served only at an address of this computer's own.
func TestLiveAddress(t *testing.T) {
	for _, at := range []string{"0.0.0.0:0", "192.0.2.1:0", "example.com:0", "nothing"} {
		m := &Machine{cfg: Config{Live: at}}
		if err := m.startLive(); err == nil {
			m.stopLive()
			t.Errorf("a page was served at %s", at)
		}
	}
}

// The live page is at a path made up for the run: the address alone is answered with nothing,
// and neither the display nor what is done at it is had without the path.
func TestLiveSecret(t *testing.T) {
	m := &Machine{cfg: Config{Live: "127.0.0.1:0"}}
	if err := m.startLive(); err != nil {
		t.Fatal(err)
	}
	defer m.stopLive()
	v := m.liveView
	if len(v.secret) != 34 {
		t.Fatalf("the page's path is %q", v.secret)
	}
	get := func(path string) int {
		got, err := http.Get("http://" + v.host + path)
		if err != nil {
			t.Fatal(err)
		}
		got.Body.Close()
		return got.StatusCode
	}
	for _, path := range []string{"/", "/frame", "/input", "/0123456789abcdef0123456789abcdef/"} {
		if code := get(path); code != http.StatusNotFound {
			t.Errorf("%s was answered with %d", path, code)
		}
	}
	if code := get(v.secret); code != http.StatusOK {
		t.Errorf("the page was answered with %d", code)
	}
	// All of what is sent is taken or none of it: a line that is nothing done refuses the lot.
	req, _ := http.NewRequest("POST", "http://"+v.host+v.secret+"input", strings.NewReader("k 40 1\nnothing\n"))
	req.Header.Set("X-Ipswrun-Live", "1")
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got.Body.Close()
	if got.StatusCode != http.StatusBadRequest || len(m.events) != 0 {
		t.Errorf("a line that is nothing done: %d, %d things taken", got.StatusCode, len(m.events))
	}
}

// TestDisplayStill: a picture of one colour is not taken to be shown, and a caret's few pixels
// do not stop a 1920 by 1080 picture from being still where a turn of the login's spinner, or
// a window, would (sizes as measured of macOS 27.2.1's login window).
func TestDisplayStill(t *testing.T) {
	const width, height = 1920, 1080
	plain := make([]byte, 4*width*height)
	if !oneColour(plain) {
		t.Error("a black picture is of more than one colour")
	}
	picture := slices.Clone(plain)
	picture[4*500+1] = 9
	if oneColour(picture) {
		t.Error("a picture with a pixel of its own is taken to be of one colour")
	}
	still := func(n int) bool { return n*1_000_000 <= displayStill*len(picture)/4 }
	changed := func(columns, rows int) int {
		b := slices.Clone(picture)
		for y := range rows {
			for x := range columns {
				b[4*(width*(900+y)+900+x)] = 0xff
				b[4*(width*(900+y)+900+x)+3] = 0x80 // the fourth byte is not shown
			}
		}
		return changedPixels(picture, b)
	}
	for _, caret := range []int{2, 3} {
		if n := changed(caret, 16); n != caret*16 || !still(n) {
			t.Errorf("a caret %d columns wide changes %d pixels, which is not still", caret, n)
		}
	}
	if n := 75; still(n) {
		t.Errorf("the login's spinner's turn of %d pixels is taken to be still", n)
	}
	if n := changed(200, 1); still(n) {
		t.Errorf("a window's %d pixels are taken to be still", n)
	}
}
