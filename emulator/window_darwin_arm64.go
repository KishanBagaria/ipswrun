//go:build darwin && arm64

package emulator

import (
	"fmt"
	"os"
	"structs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// A run's display can have a window of the host's own (Run.Window), as a virtual Mac has:
// each frame the guest's compositor has ready is drawn into it by the host's framework, and
// what is done at the window's keyboard and pointer is done at the machine's, as the script
// of Run.Input is. The window is the host's side of the machine. AppKit has the program's
// first thread, so the run is on another (WindowLoop).
//
// limit(divergence): the window shows the display's frames without the guest's pointer, which is no part of a frame: the host's own pointer is over the window in its place; there is no scrolling and there are no gestures, and keys the host keeps to itself (Command-Tab, Mission Control's) do not reach the guest

type cgPoint struct {
	_    structs.HostLayout
	x, y float64
}

type cgRect struct {
	_          structs.HostLayout
	x, y, w, h float64
}

// windowKeys are a Mac keyboard's keys as AppKit numbers them (an event's keyCode), and their
// usages on the keyboard's page.
var windowKeys = map[uint16]uint32{
	0x00: 0x04, 0x01: 0x16, 0x02: 0x07, 0x03: 0x09, 0x04: 0x0b, 0x05: 0x0a, 0x06: 0x1d, 0x07: 0x1b,
	0x08: 0x06, 0x09: 0x19, 0x0a: 0x64, 0x0b: 0x05, 0x0c: 0x14, 0x0d: 0x1a, 0x0e: 0x08, 0x0f: 0x15,
	0x10: 0x1c, 0x11: 0x17, 0x12: 0x1e, 0x13: 0x1f, 0x14: 0x20, 0x15: 0x21, 0x16: 0x23, 0x17: 0x22,
	0x18: 0x2e, 0x19: 0x26, 0x1a: 0x24, 0x1b: 0x2d, 0x1c: 0x25, 0x1d: 0x27, 0x1e: 0x30, 0x1f: 0x12,
	0x20: 0x18, 0x21: 0x2f, 0x22: 0x0c, 0x23: 0x13, 0x24: 0x28, 0x25: 0x0f, 0x26: 0x0d, 0x27: 0x34,
	0x28: 0x0e, 0x29: 0x33, 0x2a: 0x31, 0x2b: 0x36, 0x2c: 0x38, 0x2d: 0x11, 0x2e: 0x10, 0x2f: 0x37,
	0x30: 0x2b, 0x31: 0x2c, 0x32: 0x35, 0x33: 0x2a, 0x35: 0x29,
	0x40: 0x6c, 0x41: 0x63, 0x43: 0x55, 0x45: 0x57, 0x47: 0x53, 0x4b: 0x54, 0x4c: 0x58, 0x4e: 0x56,
	0x4f: 0x6d, 0x50: 0x6e, 0x51: 0x67, 0x52: 0x62, 0x53: 0x59, 0x54: 0x5a, 0x55: 0x5b, 0x56: 0x5c,
	0x57: 0x5d, 0x58: 0x5e, 0x59: 0x5f, 0x5a: 0x6f, 0x5b: 0x60, 0x5c: 0x61,
	0x60: 0x3e, 0x61: 0x3f, 0x62: 0x40, 0x63: 0x3c, 0x64: 0x41, 0x65: 0x42, 0x67: 0x44, 0x69: 0x68,
	0x6a: 0x6b, 0x6b: 0x69, 0x6d: 0x43, 0x6f: 0x45, 0x71: 0x6a, 0x72: 0x75, 0x73: 0x4a, 0x74: 0x4b,
	0x75: 0x4c, 0x76: 0x3d, 0x77: 0x4d, 0x78: 0x3b, 0x79: 0x4e, 0x7a: 0x3a, 0x7b: 0x50, 0x7c: 0x4f,
	0x7d: 0x51, 0x7e: 0x52,
}

// windowModifiers are the keys an event of changed flags is of: each one's usage, and the bit
// of the event's flags that says that very key is held (the device's own bits, of
// IOKit/hidsystem/IOLLEvent.h, the left and the right apart).
var windowModifiers = map[uint16]struct{ usage, held uint32 }{
	0x3b: {0xe0, 0x0001}, 0x38: {0xe1, 0x0002}, 0x3a: {0xe2, 0x0020}, 0x37: {0xe3, 0x0008},
	0x3e: {0xe4, 0x2000}, 0x3c: {0xe5, 0x0004}, 0x3d: {0xe6, 0x0040}, 0x36: {0xe7, 0x0010},
}

const windowCapsLock, windowCapsLockUsage = 0x39, 0x39

// windowUsage is the key an AppKit key number is, if it is one of a keyboard's page.
func windowUsage(keyCode uint16) (uint32, bool) {
	usage, ok := windowKeys[keyCode]
	return usage, ok
}

// windowPlace is where in the display a point of the window's view is: fractions from the
// display's top left, the view's own origin being its bottom left. A point outside the view
// is none.
func windowPlace(x, y, width, height float64) (float64, float64, bool) {
	if width <= 0 || height <= 0 || x < 0 || y < 0 || x > width || y > height {
		return 0, 0, false
	}
	return x / width, 1 - y/height, true
}

// windowSizes are the sizes the window's menu offers, as QuickTime Player's does: a pixel of the
// display's to so many hundredths of one of the screen's, and 0 for as large as the screen has
// room for.
var windowSizes = []struct {
	title   string
	percent int
}{{"Half Size", 50}, {"Actual Size", 100}, {"Double Size", 200}, {"Fit to Screen", 0}}

// windowFrame is where the window is to be at a size of windowSizes: its top left corner stays
// where it is, unless the window would then reach beyond what the screen has free (visible),
// and a size the screen has no room for is the largest it has room for. scale is how many of
// the screen's pixels a point is.
func windowFrame(percent int, scale float64, old, visible cgRect) cgRect {
	width, height := pgWidth/scale*float64(percent)/100, pgHeight/scale*float64(percent)/100
	if visible.w > 0 && visible.h > 0 && (percent == 0 || width > visible.w || height > visible.h) {
		fit := min(visible.w/pgWidth, visible.h/pgHeight)
		width, height = pgWidth*fit, pgHeight*fit
	}
	to := cgRect{x: old.x, y: old.y + old.h - height, w: width, h: height}
	if visible.w > 0 && visible.h > 0 {
		to.x = max(visible.x, min(to.x, visible.x+visible.w-width))
		to.y = max(visible.y, min(to.y, visible.y+visible.h-height))
	}
	return to
}

// pgWindow is the one window, of the one display.
type pgWindow struct {
	host                  *pgHost
	m                     *Machine
	window, view, layer   objc.ID
	queue                 objc.ID // Metal's, the frames are drawn with
	events                chan windowEvent
	held                  map[uint32]bool // keys down at the window, to be let go when it is left
	encode                func(id objc.ID, sel objc.SEL, commands, texture objc.ID, region pgRegion) bool
	lastX, lastY          float64
	buttons               uint32 // the pointer's buttons as last sent
	closed                atomic.Bool
	selNext, selTexture   objc.SEL
	selBuffer, selEncode  objc.SEL
	selPresent, selCommit objc.SEL
}

// windowEvent is something done at the window, and how long after the one before it is done.
type windowEvent struct {
	e     InputEvent
	after time.Duration
}

var windowState struct {
	looping atomic.Bool // AppKit has the first thread (WindowLoop)
	once    sync.Once
	err     error
	class   objc.Class
	frame   objc.Class // the window's own class: one with no title bar that the keyboard can be at
	msgSend uintptr
	blocks  []objc.Block
	mu      sync.Mutex
	shown   *pgWindow
}

// WindowLoop gives the program's first thread to AppKit, which a window needs, and has run
// run beside it: it is to be called on that thread, and comes back only if the host has no
// AppKit to give it to. run ends the program itself.
func WindowLoop(run func()) error {
	if err := windowLoad(); err != nil {
		return err
	}
	sel := objc.RegisterName
	app := objc.ID(objc.GetClass("NSApplication")).Send(sel("sharedApplication"))
	if app == 0 {
		return fmt.Errorf("the host has no application to have a window")
	}
	app.Send(sel("setActivationPolicy:"), 1) // an accessory until the display has a window
	windowState.looping.Store(true)
	go run()
	app.Send(sel("run"))
	return fmt.Errorf("the host's application stopped running")
}

func windowLoad() error {
	windowState.once.Do(func() {
		if err := pgLoad(); err != nil {
			windowState.err = err
			return
		}
		windowState.msgSend = pgLib.msgSend
		for _, path := range []string{
			"/System/Library/Frameworks/AppKit.framework/AppKit",
			"/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
		} {
			if _, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
				windowState.err = fmt.Errorf("load %s: %w", path, err)
				return
			}
		}
		sel := objc.RegisterName
		each := func(fn func(w *pgWindow, event objc.ID)) func(objc.ID, objc.SEL, objc.ID) {
			return func(_ objc.ID, _ objc.SEL, event objc.ID) {
				if w := windowShown(); w != nil {
					fn(w, event)
				}
			}
		}
		pointer := each((*pgWindow).pointer)
		methods := []objc.MethodDef{
			{Cmd: sel("acceptsFirstResponder"), Fn: func(objc.ID, objc.SEL) bool { return true }},
			{Cmd: sel("keyDown:"), Fn: each(func(w *pgWindow, event objc.ID) { w.key(event, true) })},
			{Cmd: sel("keyUp:"), Fn: each(func(w *pgWindow, event objc.ID) { w.key(event, false) })},
			{Cmd: sel("flagsChanged:"), Fn: each((*pgWindow).flags)},
			{Cmd: sel("performKeyEquivalent:"), Fn: func(_ objc.ID, _ objc.SEL, event objc.ID) bool {
				// A key with Command held is the guest's, and no shortcut of this program's:
				// AppKit gives no event of its being let go, so it is let go at once.
				if w := windowShown(); w != nil && objc.Send[uint64](event, sel("type")) == 10 && !objc.Send[bool](event, sel("isARepeat")) { // NSEventTypeKeyDown
					if usage, ok := windowUsage(objc.Send[uint16](event, sel("keyCode"))); ok && !w.held[usage] {
						w.press(usage, true, 0)
						w.press(usage, false, inputHold)
					}
				}
				return true
			}},
			{Cmd: sel("windowDidResignKey:"), Fn: each(func(w *pgWindow, _ objc.ID) { w.letGo() })},
			{Cmd: sel("windowWillClose:"), Fn: each(func(w *pgWindow, _ objc.ID) { w.close("the display's window was closed") })},
			{Cmd: sel("applicationShouldTerminate:"), Fn: func(objc.ID, objc.SEL, objc.ID) uint64 {
				if w := windowShown(); w != nil {
					w.close("the program was asked to quit")
				}
				return 0 // NSTerminateCancel: the run ends itself, and the program with it
			}},
		}
		for _, name := range []string{"mouseMoved:", "mouseDragged:", "rightMouseDragged:", "otherMouseDragged:",
			"mouseUp:", "rightMouseDown:", "rightMouseUp:", "otherMouseDown:", "otherMouseUp:"} {
			methods = append(methods, objc.MethodDef{Cmd: sel(name), Fn: pointer})
		}
		methods = append(methods,
			// The window has no title bar to be moved by: a drag with Control and Command held
			// moves it, and is none of the guest's.
			objc.MethodDef{Cmd: sel("mouseDown:"), Fn: each(func(w *pgWindow, event objc.ID) {
				const control, command = 1 << 18, 1 << 20
				if objc.Send[uint64](event, sel("modifierFlags"))&(control|command) == control|command {
					w.window.Send(sel("performWindowDragWithEvent:"), event)
					return
				}
				w.pointer(event)
			})},
			objc.MethodDef{Cmd: sel("displaySize:"), Fn: each(func(w *pgWindow, item objc.ID) { w.resize(int(objc.Send[int64](item, sel("tag")))) })},
			objc.MethodDef{Cmd: sel("displayClose:"), Fn: each(func(w *pgWindow, _ objc.ID) { w.window.Send(sel("close")) })})
		if windowState.class, windowState.err = objc.RegisterClass("IpswrunDisplayView", objc.GetClass("NSView"), nil, nil, methods); windowState.err != nil {
			return
		}
		yes := func(objc.ID, objc.SEL) bool { return true }
		windowState.frame, windowState.err = objc.RegisterClass("IpswrunDisplayWindow", objc.GetClass("NSWindow"), nil, nil,
			[]objc.MethodDef{{Cmd: sel("canBecomeKeyWindow"), Fn: yes}, {Cmd: sel("canBecomeMainWindow"), Fn: yes}})
	})
	return windowState.err
}

func windowShown() *pgWindow {
	windowState.mu.Lock()
	defer windowState.mu.Unlock()
	return windowState.shown
}

// onMainThread has AppKit's thread do something, in its turn.
func onMainThread(fn func()) {
	block := objc.NewBlock(func(objc.Block) { fn() })
	windowState.mu.Lock()
	windowState.blocks = append(windowState.blocks, block)
	windowState.mu.Unlock()
	objc.ID(objc.GetClass("NSOperationQueue")).Send(objc.RegisterName("mainQueue")).Send(objc.RegisterName("addOperationWithBlock:"), block)
}

// openWindow gives the display its window. It is asked for as the display is made, and the
// window is there when AppKit's thread has made it.
func (h *pgHost) openWindow(m *Machine, title string) error {
	if !windowState.looping.Load() {
		return fmt.Errorf("a window needs the program's first thread, which the run has (WindowLoop gives it to the host's AppKit)")
	}
	if err := windowLoad(); err != nil {
		return err
	}
	if windowShown() != nil {
		return fmt.Errorf("the one window is another display's")
	}
	sel := objc.RegisterName
	w := &pgWindow{host: h, m: m, events: make(chan windowEvent, 4096), held: map[uint32]bool{},
		selNext: sel("nextDrawable"), selTexture: sel("texture"), selBuffer: sel("commandBuffer"),
		selEncode: sel("encodeCurrentFrameToCommandBuffer:texture:region:"), selPresent: sel("presentDrawable:"), selCommit: sel("commit")}
	purego.RegisterFunc(&w.encode, windowState.msgSend)
	if w.queue = h.metal.Send(sel("newCommandQueue")); w.queue == 0 {
		return fmt.Errorf("the host's Metal device made no queue to draw the window with")
	}
	go w.forward()
	onMainThread(func() {
		app := objc.ID(objc.GetClass("NSApplication")).Send(sel("sharedApplication"))
		scale := 1.0
		if screen := objc.ID(objc.GetClass("NSScreen")).Send(sel("mainScreen")); screen != 0 {
			if s := objc.Send[float64](screen, sel("backingScaleFactor")); s >= 1 {
				scale = s
			}
		}
		content := cgRect{w: pgWidth / scale, h: pgHeight / scale} // a pixel of the display's to one of the screen's
		var initWindow func(id objc.ID, sel objc.SEL, content cgRect, style uint64, backing uint64, deferred bool) objc.ID
		purego.RegisterFunc(&initWindow, windowState.msgSend)
		// As QuickTime Player's: no title bar, the display to the window's rounded edge, and a
		// thin border about it. It is resized at its edges, moved by a drag with Control and
		// Command held, and closed, minimized and sized from the menu bar.
		const closable, miniaturizable, resizable = 2, 4, 8
		w.window = initWindow(objc.ID(windowState.frame).Send(sel("alloc")), sel("initWithContentRect:styleMask:backing:defer:"), content, closable|miniaturizable|resizable, 2, false)
		var initView func(id objc.ID, sel objc.SEL, frame cgRect) objc.ID
		purego.RegisterFunc(&initView, windowState.msgSend)
		w.view = initView(objc.ID(windowState.class).Send(sel("alloc")), sel("initWithFrame:"), content)
		w.layer = objc.ID(objc.GetClass("CAMetalLayer")).Send(sel("layer"))
		if w.window == 0 || w.view == 0 || w.layer == 0 {
			fmt.Fprintln(os.Stderr, "ipswrun: the host made no window for the display")
			return
		}
		var setSize func(id objc.ID, sel objc.SEL, size cgPoint)
		purego.RegisterFunc(&setSize, windowState.msgSend)
		w.layer.Send(sel("setDevice:"), h.metal)
		w.layer.Send(sel("setPixelFormat:"), 80) // MTLPixelFormatBGRA8Unorm, as the display's frames are taken
		w.layer.Send(sel("setFramebufferOnly:"), false)
		setSize(w.layer, sel("setDrawableSize:"), cgPoint{x: pgWidth, y: pgHeight})
		w.view.Send(sel("setLayer:"), w.layer)
		w.view.Send(sel("setWantsLayer:"), true)
		name := objc.ID(objc.GetClass("NSString")).Send(sel("stringWithUTF8String:"), title+"\x00")
		w.window.Send(sel("setTitle:"), name)
		w.window.Send(sel("setReleasedWhenClosed:"), false)
		setSize(w.window, sel("setContentAspectRatio:"), cgPoint{x: pgWidth, y: pgHeight})
		within := initView(objc.ID(objc.GetClass("NSView")).Send(sel("alloc")), sel("initWithFrame:"), content)
		within.Send(sel("setWantsLayer:"), true)
		if edge := within.Send(sel("layer")); edge != 0 {
			var setNumber func(id objc.ID, sel objc.SEL, to float64)
			purego.RegisterFunc(&setNumber, windowState.msgSend)
			var grey func(id objc.ID, sel objc.SEL, white, alpha float64) objc.ID
			purego.RegisterFunc(&grey, windowState.msgSend)
			setNumber(edge, sel("setCornerRadius:"), 10)
			setNumber(edge, sel("setBorderWidth:"), 1)
			edge.Send(sel("setBorderColor:"), grey(objc.ID(objc.GetClass("NSColor")), sel("colorWithWhite:alpha:"), 0.5, 0.6).Send(sel("CGColor")))
			edge.Send(sel("setMasksToBounds:"), true)
		}
		w.view.Send(sel("setAutoresizingMask:"), 2|16) // as wide and as high as what it is within
		within.Send(sel("addSubview:"), w.view)
		w.window.Send(sel("setOpaque:"), false)
		w.window.Send(sel("setBackgroundColor:"), objc.ID(objc.GetClass("NSColor")).Send(sel("clearColor")))
		w.window.Send(sel("setHasShadow:"), true)
		w.window.Send(sel("setContentView:"), within)
		app.Send(sel("setMainMenu:"), w.menus(app))
		w.window.Send(sel("setAcceptsMouseMovedEvents:"), true)
		w.window.Send(sel("setDelegate:"), w.view)
		app.Send(sel("setDelegate:"), w.view)
		w.window.Send(sel("center"))
		app.Send(sel("setActivationPolicy:"), 0) // a program with a window, in the Dock
		// It is shown and not made the one the keyboard is at: what is typed at this Mac goes
		// on going where it went, until the window is clicked.
		w.window.Send(sel("setInitialFirstResponder:"), w.view)
		w.window.Send(sel("makeFirstResponder:"), w.view)
		w.window.Send(sel("orderFrontRegardless"))
		windowState.mu.Lock()
		windowState.shown = w
		windowState.mu.Unlock()
		h.window.Store(w)
		w.draw() // what the display shows already
	})
	return nil
}

// menus is the program's menu bar: to quit, the sizes of windowSizes, and the window's own
// items, a window with no title bar having no buttons for them. None has a key of its own:
// every key typed at the window is the guest's.
func (w *pgWindow) menus(app objc.ID) objc.ID {
	sel := objc.RegisterName
	text := func(of string) objc.ID {
		return objc.ID(objc.GetClass("NSString")).Send(sel("stringWithUTF8String:"), of+"\x00")
	}
	menu := func(title string) objc.ID {
		return objc.ID(objc.GetClass("NSMenu")).Send(sel("alloc")).Send(sel("initWithTitle:"), text(title))
	}
	item := func(in objc.ID, title, action string, target objc.ID, tag int) objc.ID {
		var does objc.SEL
		if action != "" {
			does = sel(action)
		}
		it := objc.ID(objc.GetClass("NSMenuItem")).Send(sel("alloc")).Send(sel("initWithTitle:action:keyEquivalent:"), text(title), does, text(""))
		it.Send(sel("setTarget:"), target)
		it.Send(sel("setTag:"), tag)
		in.Send(sel("addItem:"), it)
		return it
	}
	bar := menu("")
	under := func(title string) objc.ID {
		sub := menu(title)
		item(bar, title, "", 0, 0).Send(sel("setSubmenu:"), sub)
		return sub
	}
	own := under("ipswrun")
	item(own, "Quit ipswrun", "terminate:", app, 0)
	view := under("View")
	for _, size := range windowSizes {
		item(view, size.title, "displaySize:", w.view, size.percent)
	}
	window := under("Window")
	item(window, "Minimize", "miniaturize:", w.window, 0)
	item(window, "Center", "center", w.window, 0)
	item(window, "Close", "displayClose:", w.view, 0)
	window.Send(sel("addItem:"), objc.ID(objc.GetClass("NSMenuItem")).Send(sel("separatorItem")))
	item(window, "Drag with Control-Command to Move", "", 0, 0)
	return bar
}

// resize has the window be of a size of windowSizes (see windowFrame).
func (w *pgWindow) resize(percent int) {
	sel := objc.RegisterName
	var visible cgRect
	if screen := w.window.Send(sel("screen")); screen != 0 {
		visible = objc.Send[cgRect](screen, sel("visibleFrame"))
	}
	scale := objc.Send[float64](w.window, sel("backingScaleFactor"))
	if scale < 1 {
		scale = 1
	}
	var setFrame func(id objc.ID, sel objc.SEL, frame cgRect, display, animate bool)
	purego.RegisterFunc(&setFrame, windowState.msgSend)
	setFrame(w.window, sel("setFrame:display:animate:"), windowFrame(percent, scale, objc.Send[cgRect](w.window, sel("frame")), visible), true, true)
}

// draw has the host's framework draw the display's frame into the window. It is called as
// each frame is ready, on the display's own queue.
func (w *pgWindow) draw() {
	if w.closed.Load() || w.host.frames.Load() == 0 {
		return
	}
	drawable := w.layer.Send(w.selNext)
	if drawable == 0 {
		return
	}
	commands := w.queue.Send(w.selBuffer)
	if texture := drawable.Send(w.selTexture); commands == 0 || texture == 0 ||
		!w.encode(w.host.display, w.selEncode, commands, texture, pgRegion{width: pgWidth, height: pgHeight, deep: 1}) {
		return
	}
	commands.Send(w.selPresent, drawable)
	commands.Send(w.selCommit)
}

// send has the machine take something done at the window, in the order things were done.
func (w *pgWindow) send(e InputEvent, after time.Duration) {
	select {
	case w.events <- windowEvent{e, after}:
	default: // the machine is not taking them: what is done now is lost, as at a machine that is stuck
	}
}

func (w *pgWindow) forward() {
	for {
		select {
		case ev := <-w.events:
			if ev.after > 0 {
				time.Sleep(ev.after)
			}
			w.m.post(func() { w.m.input(ev.e) })
		case <-w.m.quit:
			return
		}
	}
}

// pointer is the pointer moved or a button of it pressed or let go: where it is in the view,
// and which buttons are held now.
func (w *pgWindow) pointer(event objc.ID) {
	sel := objc.RegisterName
	var convert func(id objc.ID, sel objc.SEL, point cgPoint, from objc.ID) cgPoint
	purego.RegisterFunc(&convert, windowState.msgSend)
	at := convert(w.view, sel("convertPoint:fromView:"), objc.Send[cgPoint](event, sel("locationInWindow")), 0)
	bounds := objc.Send[cgRect](w.view, sel("bounds"))
	buttons := uint32(objc.Send[uint64](objc.ID(objc.GetClass("NSEvent")), sel("pressedMouseButtons"))) & 7
	if x, y, in := windowPlace(at.x-bounds.x, at.y-bounds.y, bounds.w, bounds.h); in {
		w.lastX, w.lastY = x, y
	} else if buttons == w.buttons {
		return // moved outside the display with nothing changed of its buttons
	}
	w.buttons = buttons
	w.send(InputEvent{Pointer: true, X: w.lastX, Y: w.lastY, Buttons: buttons}, 0)
}

// key is a key pressed or let go. One held down is pressed once: the guest repeats it.
func (w *pgWindow) key(event objc.ID, down bool) {
	sel := objc.RegisterName
	usage, ok := windowUsage(objc.Send[uint16](event, sel("keyCode")))
	if !ok || down && objc.Send[bool](event, sel("isARepeat")) {
		return
	}
	w.press(usage, down, 0)
}

func (w *pgWindow) press(usage uint32, down bool, after time.Duration) {
	if down == w.held[usage] {
		return
	}
	if w.held[usage] = down; !down {
		delete(w.held, usage)
	}
	w.send(InputEvent{Usage: usage, Down: down}, after)
}

// flags is a modifier key pressed or let go: which, the event's key says, and whether it is
// held now, its own bit of the event's flags. Caps Lock is pressed and let go each time its
// state changes, there being no saying which the change was.
func (w *pgWindow) flags(event objc.ID) {
	sel := objc.RegisterName
	keyCode := objc.Send[uint16](event, sel("keyCode"))
	if keyCode == windowCapsLock {
		w.press(windowCapsLockUsage, true, 0)
		w.press(windowCapsLockUsage, false, inputHold)
		return
	}
	if key, ok := windowModifiers[keyCode]; ok {
		w.press(key.usage, uint32(objc.Send[uint64](event, sel("modifierFlags")))&key.held != 0, 0)
	}
}

// letGo lets go every key held at the window, which is no longer where keys are typed.
func (w *pgWindow) letGo() {
	for usage := range w.held {
		w.send(InputEvent{Usage: usage}, 0)
	}
	clear(w.held)
}

// close ends the run, the display's window being gone: as a stop of the run's own.
func (w *pgWindow) close(why string) {
	if w.closed.Swap(true) {
		return
	}
	w.host.window.Store(nil)
	go w.m.post(func() { w.m.triggerStop("window (" + why + ")") })
}

// windowAvailable says why a run cannot have a window, if it cannot.
func windowAvailable() error {
	if !windowState.looping.Load() {
		return fmt.Errorf("a window needs the program's first thread, which the run has (WindowLoop gives it to the host's AppKit)")
	}
	return windowLoad()
}
