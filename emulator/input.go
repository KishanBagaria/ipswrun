package emulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/png"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A run's input (Run.Input) is a script of what is done at the machine's keyboard and trackpad,
// each line a time, in seconds since the run started, and what is done then:
//
//	12.5 move 0.5 0.25        the pointer goes there (see below)
//	13 button left down       a button (left, right, middle) is pressed (down) or let go (up)
//	13 click                  a button (left unless named) is pressed and let go
//	20 key a                  a key is pressed and let go; "key shift down" and "key shift up" hold one
//	21 type Hello             the keys that type the rest of the line on a US keyboard
//	25 screenshot after.png   what the display shows is written to the file, as a PNG
//	30 still 5                the script waits until the display has been still for 5 seconds
//	31 end                    the run ends, as a stop condition ends it (--stop-on-*), the script named as its trigger
//
// "still" is for what is to be done once the machine shows something and waits, as a person
// waits for a window to be up before they type into it: from its time on, the script waits
// until the display shows a picture, not of one colour, that has stayed the same for that many
// seconds of the machine's time, but for a few pixels (displayStill: a caret that blinks), and
// what comes after it in the script is done that much later than its time says.
//
// Blank lines and lines that begin with # are left out. A key is named as inputKeys names it,
// or by its usage on the keyboard's page (0x04). The machine is given each as the events
// Virtualization gives a virtual Mac's keyboard and trackpad (avp_hid.go), at the time, or
// when it can be if the guests keep the machine busy then.
//
// A pointer's place is the two numbers the host gives in its event (an absolute pointer
// event's x and y), which the guest's HID event system places on its display.

// InputEvent is one thing done at the keyboard or the trackpad, a time after the run started.
type InputEvent struct {
	At      time.Duration
	Pointer bool          // the trackpad's: the pointer is at X, Y with Buttons held
	X, Y    float64       // a pointer's place
	Buttons uint32        // the buttons held then: 1 the left, 2 the right, 4 the middle
	Usage   uint32        // a key's usage on the keyboard's page
	Down    bool          // the key is pressed, and not let go
	Still   time.Duration // nothing is done: the script waits for the display to be still this long
	End     bool          // nothing is done: the run ends
	Shot    string        // nothing is done: what the display shows is written to this file, as a PNG
}

// How long a key or a button is held by "key", "click" and "type", and what is left between
// two keys that are typed.
const (
	inputHold = 50 * time.Millisecond
	inputGap  = 50 * time.Millisecond
)

// inputKeys are the keys by name: their usages on the keyboard's page (the HID usage tables).
var inputKeys = map[string]uint32{
	"return": 0x28, "escape": 0x29, "delete": 0x2a, "tab": 0x2b, "space": 0x2c,
	"right": 0x4f, "left": 0x50, "down": 0x51, "up": 0x52,
	"control": 0xe0, "shift": 0xe1, "option": 0xe2, "command": 0xe3,
}

// The keys of a US keyboard that type a character, without shift and with it, in the order
// of their usages from 0x04 (a) and from 0x2d (the hyphen), 0x32 left out.
const (
	inputPlain   = "abcdefghijklmnopqrstuvwxyz1234567890"
	inputShifted = "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()"
	inputMarks   = "-=[]\\\x00;'`,./"
	inputMarked  = "_+{}|\x00:\"~<>?"
)

// inputKey is the key that types the character on a US keyboard, and whether with shift.
func inputKey(c byte) (usage uint32, shift, ok bool) {
	switch {
	case c == ' ':
		return 0x2c, false, true
	case c == '\t':
		return 0x2b, false, true
	case c == 0:
		return 0, false, false
	}
	if i := strings.IndexByte(inputPlain, c); i >= 0 {
		return 0x04 + uint32(i), false, true
	}
	if i := strings.IndexByte(inputShifted, c); i >= 0 {
		return 0x04 + uint32(i), true, true
	}
	if i := strings.IndexByte(inputMarks, c); i >= 0 {
		return 0x2d + uint32(i), false, true
	}
	if i := strings.IndexByte(inputMarked, c); i >= 0 {
		return 0x2d + uint32(i), true, true
	}
	return 0, false, false
}

// ParseInput is the events of a script (see above), in the order of their times.
func ParseInput(script string) ([]InputEvent, error) {
	var events []InputEvent
	var x, y float64
	var buttons uint32
	for n, line := range strings.Split(script, "\n") {
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("line %d (%s): %s", n+1, text, why) }
		when, rest, _ := strings.Cut(text, " ")
		seconds, err := strconv.ParseFloat(when, 64)
		if err != nil || seconds < 0 || math.IsInf(seconds, 0) || math.IsNaN(seconds) {
			return nil, bad("it does not begin with a time in seconds")
		}
		at := time.Duration(seconds * float64(time.Second))
		words := strings.Fields(rest)
		if len(words) == 0 {
			return nil, bad("nothing is done")
		}
		pointer := func(at time.Duration) {
			events = append(events, InputEvent{At: at, Pointer: true, X: x, Y: y, Buttons: buttons})
		}
		key := func(at time.Duration, usage uint32, down bool) {
			events = append(events, InputEvent{At: at, Usage: usage, Down: down})
		}
		button := func(name string) (uint32, bool) {
			i := slices.Index([]string{"left", "right", "middle"}, name)
			return 1 << max(i, 0), i >= 0
		}
		switch words[0] {
		case "move":
			if len(words) != 3 {
				return nil, bad("move takes two numbers")
			}
			var errX, errY error
			x, errX = strconv.ParseFloat(words[1], 64)
			y, errY = strconv.ParseFloat(words[2], 64)
			if errX != nil || errY != nil {
				return nil, bad("move takes two numbers")
			}
			pointer(at)
		case "button":
			bit, ok := button(words[min(1, len(words)-1)])
			if len(words) != 3 || !ok || words[2] != "down" && words[2] != "up" {
				return nil, bad("button takes left, right or middle, and down or up")
			}
			buttons &^= bit
			if words[2] == "down" {
				buttons |= bit
			}
			pointer(at)
		case "click":
			bit, ok := uint32(1), len(words) == 1
			if len(words) == 2 {
				bit, ok = button(words[1])
			}
			if !ok {
				return nil, bad("click takes left, right or middle, or nothing")
			}
			buttons |= bit
			pointer(at)
			buttons &^= bit
			pointer(at + inputHold)
		case "key":
			if len(words) < 2 || len(words) > 3 || len(words) == 3 && words[2] != "down" && words[2] != "up" {
				return nil, bad("key takes a key, and down or up or neither")
			}
			usage, ok := inputKeys[words[1]]
			if !ok && len(words[1]) == 1 {
				var shift bool
				usage, shift, ok = inputKey(words[1][0])
				ok = ok && !shift
			}
			if !ok {
				u, err := strconv.ParseUint(words[1], 0, 16)
				usage, ok = uint32(u), err == nil && u != 0
			}
			if !ok {
				return nil, bad("it names no key")
			}
			if len(words) == 3 {
				key(at, usage, words[2] == "down")
				break
			}
			key(at, usage, true)
			key(at+inputHold, usage, false)
		case "type":
			typed := strings.TrimPrefix(strings.TrimSpace(rest), "type")
			typed = strings.TrimPrefix(typed, " ")
			if typed == "" {
				return nil, bad("nothing is typed")
			}
			for i := 0; i < len(typed); i++ {
				usage, shift, ok := inputKey(typed[i])
				if !ok {
					return nil, bad(fmt.Sprintf("no key of a US keyboard types %q", typed[i]))
				}
				if shift {
					key(at, inputKeys["shift"], true)
				}
				key(at, usage, true)
				key(at+inputHold, usage, false)
				if shift {
					key(at+inputHold, inputKeys["shift"], false)
				}
				at += inputHold + inputGap
			}
		case "screenshot":
			file := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), "screenshot"))
			if file == "" {
				return nil, bad("screenshot takes a file")
			}
			events = append(events, InputEvent{At: at, Shot: file})
		case "still":
			seconds, err := 0.0, error(nil)
			if len(words) == 2 {
				seconds, err = strconv.ParseFloat(words[1], 64)
			}
			// At least a nanosecond, and no more than a Duration holds: a still of 0 would be a
			// key's event.
			if len(words) != 2 || err != nil || !(seconds >= 1e-9 && seconds < math.MaxInt64/float64(time.Second)) {
				return nil, bad("still takes a number of seconds")
			}
			events = append(events, InputEvent{At: at, Still: time.Duration(seconds * float64(time.Second))})
		case "end":
			if len(words) != 1 {
				return nil, bad("end takes nothing")
			}
			events = append(events, InputEvent{At: at, End: true})
		default:
			return nil, bad("it is not move, button, click, key, type, still, screenshot or end")
		}
	}
	slices.SortStableFunc(events, func(a, b InputEvent) int { return int(a.At - b.At) })
	return events, nil
}

// The kinds of IOHIDEvent the keyboard and trackpad's events are, and an event's option that
// its values are absolute (IOHIDFamily's IOHIDEventTypes.h).
const (
	hidEventButton   = 2
	hidEventKeyboard = 3
	hidEventPointer  = 17
	hidEventAbsolute = 1
	hidKeyboardPage  = 7
)

// hidEventData is an IOHIDEvent's bytes as IOHIDEventCreateData makes them (measured of
// IOKit's, macOS 27.2): the time, the sender, the options, the length of the attributes and
// the count of the events, and then each event.
func hidEventData(options uint32, events ...[]byte) []byte {
	out := make([]byte, 16, 28)
	out = binary.LittleEndian.AppendUint32(out, options)
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(events)))
	for _, e := range events {
		out = append(out, e...)
	}
	return out
}

// hidEvent is one event of an IOHIDEvent's bytes: its size, its kind, its options, how deep
// it is under the first, and its own values.
func hidEvent(kind, options uint32, depth uint8, values ...uint32) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(16+4*len(values)))
	out = binary.LittleEndian.AppendUint32(out, kind)
	out = binary.LittleEndian.AppendUint32(out, options)
	out = binary.LittleEndian.AppendUint32(out, uint32(depth))
	for _, v := range values {
		out = binary.LittleEndian.AppendUint32(out, v)
	}
	return out
}

// hidKeyboardEventData is the bytes of the event Virtualization makes of a key
// (IOHIDEventCreateKeyboardEvent with no time and no options, which marks it absolute): the
// key's page and usage, whether it is down, and a press count of one.
func hidKeyboardEventData(usage uint32, down bool) []byte {
	return hidEventData(hidEventAbsolute, hidEvent(hidEventKeyboard, hidEventAbsolute, 0, hidKeyboardPage|usage<<16, uint32(truth(down)), 0, 1))
}

// hidFixed is a value as an IOHIDEvent's bytes have it: in 16.16 fixed point.
func hidFixed(v float64) uint32 { return uint32(int32(math.Round(v * 65536))) }

// hidPointerEventData is the bytes of the event Virtualization makes of the trackpad's pointer
// (IOHIDEventCreateRelativePointerEvent with no time, the buttons held now and before, and
// the option that its values are absolute): the pointer's place and its buttons, an event
// under it for each button that changed, and sixteen bytes of zeros at the end.
func hidPointerEventData(x, y float64, buttons, before uint32) []byte {
	events := [][]byte{hidEvent(hidEventPointer, hidEventAbsolute, 0, hidFixed(x), hidFixed(y), 0, buttons)}
	for bit := uint32(1); bit != 0 && bit <= buttons|before; bit <<= 1 {
		if (buttons^before)&bit == 0 {
			continue
		}
		down := buttons&bit != 0
		events = append(events, hidEvent(hidEventButton, hidEventAbsolute, 1, buttons, hidFixed(float64(truth(down))), 0x0101, uint32(truth(down))))
	}
	return append(hidEventData(hidEventAbsolute, events...), make([]byte, 16)...)
}

// startInput gives the machine the run's input, each event at its time: the host brings it,
// as it brings what comes from beyond the machine (see post). A wait for the display to be
// still puts off what comes after it by as long as it took.
func (m *Machine) startInput() {
	events := m.cfg.Input
	if len(events) == 0 {
		return
	}
	m.ensureEvents()
	m.inputLeft = len(events)
	start := m.clock.now()
	began := start
	// IPSWRUN_INPUT_TIMES has the standard error say when, in the run's time, each event was
	// given, each change of the display while it waits for it to be still (in pixels of a
	// million), and when each wait ended and since when the display had been still: the time
	// from a typed password to a desktop that is still, for one, which is to be read past a
	// change as small as the menu bar's clock's at a new minute.
	times := os.Getenv("IPSWRUN_INPUT_TIMES") != ""
	at := func() float64 { return m.clock.now().Sub(began).Seconds() }
	go func() {
		for _, e := range events {
			if !m.waitInput(start.Add(e.At)) {
				return
			}
			if e.Still != 0 {
				var changed func(ppm int)
				if times {
					changed = func(ppm int) { fmt.Fprintf(os.Stderr, "DIAG input display changed %d ppm at %.1fs\n", ppm, at()) }
				}
				since, ok := m.waitStill(e.Still, changed)
				if !ok {
					return
				}
				start = since.Add(-e.At)
				if times {
					fmt.Fprintf(os.Stderr, "DIAG input still since %.1fs at %.1fs\n", since.Add(-e.Still).Sub(began).Seconds(), at())
				}
				m.post(func() { m.inputLeft-- })
				continue
			}
			if e.End {
				m.post(func() {
					m.inputLeft--
					m.triggerStop(fmt.Sprintf("input: end at %gs", m.clock.now().Sub(began).Seconds()))
				})
				return
			}
			if e.Shot != "" {
				if !m.shoot(e.Shot) {
					return
				}
				m.post(func() { m.inputLeft-- })
				continue
			}
			if times {
				fmt.Fprintf(os.Stderr, "DIAG input event at %.1fs\n", at())
			}
			m.post(func() { m.inputLeft--; m.input(e) })
		}
	}()
}

// waitInput waits until the machine's clock is at a time; false if the run ended first.
func (m *Machine) waitInput(at time.Time) bool {
	for {
		left := at.Sub(m.clock.now())
		if left <= 0 {
			return true
		}
		select {
		case <-m.quit:
			return false
		case <-time.After(min(left, 20*time.Millisecond)):
		}
	}
}

// displayStill is how many of a display's pixels in a million may change and it still be
// still: some sixty of a 1920 by 1080 display, more than a caret's blinking changes (32 pixels
// of a password field's, 48 where it is put between two columns, as measured of macOS 27.2.1's
// login window) and fewer than a turn of the login's progress spinner does (75 to 92), which
// is shown, and goes on turning, until the user's session is up.
const displayStill = 29

// waitStill waits until the display has shown a picture, not of one colour, that changed by
// no more than displayStill pixels in a million for a while of the machine's time, looking at
// it every half second and comparing it with the picture it was when it became still (a slow
// change adds up); it says when it had been still that long, and false if the run ended
// first. changed, if not nil, is told of each change, in pixels of a million.
func (m *Machine) waitStill(while time.Duration, changed func(ppm int)) (time.Time, bool) {
	var last []byte
	var since time.Time
	for {
		select {
		case <-m.quit:
			return time.Time{}, false
		case <-time.After(500 * time.Millisecond):
		}
		host, ok := m.display(0)
		if !ok {
			return time.Time{}, false
		}
		var pixels []byte
		if host != nil {
			_, _, pixels, _, _ = host.frame()
		}
		now := m.clock.now()
		switch {
		case pixels == nil || oneColour(pixels):
			last, since = nil, time.Time{}
			continue
		case len(last) != len(pixels) || changedPixels(last, pixels)*1_000_000 > displayStill*len(pixels)/4:
			if changed != nil && len(last) == len(pixels) {
				changed(changedPixels(last, pixels) * 1_000_000 / (len(pixels) / 4))
			}
			last, since = pixels, now
			continue
		}
		if now.Sub(since) >= while {
			return now, true
		}
	}
}

// oneColour is whether every pixel of a picture (four bytes each, the fourth not shown) is
// the same colour.
func oneColour(pixels []byte) bool {
	for i := 4; i+3 < len(pixels); i += 4 {
		if pixels[i] != pixels[0] || pixels[i+1] != pixels[1] || pixels[i+2] != pixels[2] {
			return false
		}
	}
	return true
}

// changedPixels is how many pixels of two pictures of one size differ in colour.
func changedPixels(a, b []byte) int {
	n := 0
	for i := 0; i+3 < len(a); i += 4 {
		if a[i] != b[i] || a[i+1] != b[i+1] || a[i+2] != b[i+2] {
			n++
		}
	}
	return n
}

// shoot writes what the display shows to a file, as a PNG, and says on the run's error output
// what it could not do; false if the run ended first.
func (m *Machine) shoot(file string) bool {
	host, ok := m.display(0)
	if !ok {
		return false
	}
	err := func() error {
		if host == nil {
			return fmt.Errorf("the machine has no display")
		}
		shown, frames, err := screenOf(host)
		if err != nil {
			return err
		}
		if shown == nil {
			return fmt.Errorf("the guest showed nothing on a display (%d frames)", frames)
		}
		var data bytes.Buffer
		if err := png.Encode(&data, shown); err != nil {
			return err
		}
		return os.WriteFile(file, data.Bytes(), 0o644)
	}()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipswrun: --input: screenshot %s: %v\n", file, err)
	}
	return true
}

// input is an event at the keyboard or the trackpad: the machine's device has it for the
// guest, if the kernel's driver has started on it.
func (m *Machine) input(e InputEvent) {
	before := m.inputButtons
	if e.Pointer {
		m.inputButtons = e.Buttons
	}
	if m.kext == nil || m.kext.pcie == nil || m.kext.pcie.hid == nil {
		return
	}
	hid := m.kext.pcie.hid
	if e.Pointer {
		hid.send(avpHIDTrackpad, hidPointerEventData(e.X, e.Y, e.Buttons, before))
	} else {
		hid.send(avpHIDKeyboard, hidKeyboardEventData(e.Usage, e.Down))
	}
	m.kext.hostRaised() // the driver takes the device's interrupt now, and not with the next
}
