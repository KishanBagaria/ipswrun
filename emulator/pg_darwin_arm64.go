//go:build darwin && arm64

package emulator

import (
	"fmt"
	"runtime"
	"structs"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The host's side of the paravirtualized graphics devices, which is Apple's own
// (ParavirtualizedGraphics.framework, as Virtualization uses it): the GPU a guest's
// AppleParavirtGPU drives and the device its AppleParavirtIOSurface maps surfaces through. Each
// is registers the guest reads and writes, an interrupt the device raises, and the guest's
// physical memory, which the framework reads and writes where the host keeps it. The framework
// is told of that memory once, as it is made (PGMemoryMapDescriptor, which macOS 27 has in
// place of the callbacks its headers declare and no longer calls).

// pgRange is PGGuestPhysicalRange_s: guest physical memory and where the host has it.
type pgRange struct {
	_      structs.HostLayout
	phys   uint64
	length uint64
	host   unsafe.Pointer
}

type pgHost struct {
	gpu, surfaces objc.ID
	blocks        []objc.Block // kept for as long as the devices are

	gpuRead   func(id objc.ID, sel objc.SEL, off uint64) uint32
	gpuWrite  func(id objc.ID, sel objc.SEL, off uint64, v uint32)
	surfRead  func(id objc.ID, sel objc.SEL, off uint64) uint64
	surfWrite func(id objc.ID, sel objc.SEL, off uint64, v uint64)
	selRead   objc.SEL
	selWrite  objc.SEL

	// The display the guest is given, and what it has shown on it.
	metal, display objc.ID
	frames         atomic.Uint64 // frames the guest's compositor has had ready
	mode           atomic.Uint64 // the mode it draws in: width, height (16 bits each) and pixel format (32)
	onFrameMu      sync.Mutex
	onFrame        func(uint64)
	window         atomic.Pointer[pgWindow] // the display's window, if it has one (window_darwin_arm64.go)
	frameMu        sync.Mutex
	frameQueue     objc.ID // the command queue frames are read with (frame)
}

// pgCoord is PGDisplayCoord_t.
type pgCoord struct {
	_    structs.HostLayout
	x, y uint16
}

// pgRegion is MTLRegion.
type pgRegion struct {
	_                            structs.HostLayout
	x, y, z, width, height, deep uint64
}

// The one display's mode: what Virtualization gives a Mac guest's display by default.
// limit(unmeasured): the display a guest is given is 1920 by 1080 pixels at 60 Hz, which is what Apple's Virtualization framework documents as a Mac guest's default; the size in millimetres and the name are left as the host's framework has them
const pgWidth, pgHeight, pgRefresh = 1920, 1080, 60

var pgLib struct {
	once         sync.Once
	err          error
	msgSend      uintptr
	metalDefault func() objc.ID
	createDevice func(descriptor objc.ID) objc.ID
	poolPush     func() uintptr // objc_autoreleasePoolPush
	poolPop      func(pool uintptr)
}

func pgLoad() error {
	pgLib.once.Do(func() {
		for _, path := range []string{
			"/System/Library/Frameworks/Metal.framework/Metal",
			"/System/Library/Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics",
		} {
			lib, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_GLOBAL)
			if err != nil {
				pgLib.err = fmt.Errorf("load %s: %w", path, err)
				return
			}
			switch {
			case pgLib.metalDefault == nil:
				purego.RegisterLibFunc(&pgLib.metalDefault, lib, "MTLCreateSystemDefaultDevice")
			default:
				if _, err := purego.Dlsym(lib, "PGCreateDeviceWithDescriptor"); err != nil {
					pgLib.err = fmt.Errorf("the host's ParavirtualizedGraphics has no PGCreateDeviceWithDescriptor (macOS 15.2 has it first): %w", err)
					return
				}
				purego.RegisterLibFunc(&pgLib.createDevice, lib, "PGCreateDeviceWithDescriptor")
			}
		}
		lib, err := purego.Dlopen("/usr/lib/libobjc.A.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err == nil {
			pgLib.msgSend, err = purego.Dlsym(lib, "objc_msgSend")
		}
		for _, name := range []string{"objc_autoreleasePoolPush", "objc_autoreleasePoolPop"} {
			if err == nil {
				_, err = purego.Dlsym(lib, name)
			}
		}
		if err != nil {
			pgLib.err = fmt.Errorf("the Objective-C runtime: %w", err)
			return
		}
		purego.RegisterLibFunc(&pgLib.poolPush, lib, "objc_autoreleasePoolPush")
		purego.RegisterLibFunc(&pgLib.poolPop, lib, "objc_autoreleasePoolPop")
	})
	return pgLib.err
}

// newPGHost makes the two devices over the guest's physical memory from base on, which memory
// is: the framework reads and writes it there, and gives it to the process it has draw for
// each of the guest's, once, so that what is to be seen must be in it and not put over it.
// interrupt is called, on a thread of the framework's, when a device raises its interrupt:
// surfaces says which device.
func newPGHost(base uint64, guest []byte, interrupt func(surfaces bool, vector uint32)) (*pgHost, error) {
	if err := pgLoad(); err != nil {
		return nil, err
	}
	for _, class := range []string{"PGDeviceDescriptor", "PGMemoryMapDescriptor", "PGIOSurfaceHostDeviceDescriptor", "PGIOSurfaceHostDevice"} {
		if objc.GetClass(class) == 0 {
			return nil, fmt.Errorf("the host's ParavirtualizedGraphics has no %s", class)
		}
	}
	sel := objc.RegisterName
	responds := func(id objc.ID, name string) error {
		if !objc.Send[bool](id, sel("respondsToSelector:"), sel(name)) {
			return fmt.Errorf("the host's ParavirtualizedGraphics does not answer %s", name)
		}
		return nil
	}
	h := &pgHost{selRead: sel("mmioReadAtOffset:"), selWrite: sel("mmioWriteAtOffset:value:")}
	purego.RegisterFunc(&h.gpuRead, pgLib.msgSend)
	purego.RegisterFunc(&h.gpuWrite, pgLib.msgSend)
	purego.RegisterFunc(&h.surfRead, pgLib.msgSend)
	purego.RegisterFunc(&h.surfWrite, pgLib.msgSend)

	memory := objc.ID(objc.GetClass("PGMemoryMapDescriptor")).Send(sel("new"))
	if err := responds(memory, "addRange:"); err != nil {
		return nil, err
	}
	var addRange func(id objc.ID, sel objc.SEL, r pgRange)
	purego.RegisterFunc(&addRange, pgLib.msgSend)
	addRange(memory, sel("addRange:"), pgRange{phys: base, length: uint64(len(guest)), host: unsafe.Pointer(unsafe.SliceData(guest))})

	metal := pgLib.metalDefault()
	if metal == 0 {
		return nil, fmt.Errorf("the host has no Metal device")
	}
	d := objc.ID(objc.GetClass("PGDeviceDescriptor")).Send(sel("new"))
	for _, name := range []string{"setMemoryMapDescriptor:", "setUsingIOSurfaceMapper:", "setRaiseInterrupt:", "setDevice:"} {
		if err := responds(d, name); err != nil {
			return nil, err
		}
	}
	d.Send(sel("setDevice:"), metal)
	d.Send(sel("setMemoryMapDescriptor:"), memory)
	d.Send(sel("setUsingIOSurfaceMapper:"), true)
	gpuBlock := objc.NewBlock(func(_ objc.Block, vector uint32) { interrupt(false, vector) })
	d.Send(sel("setRaiseInterrupt:"), gpuBlock)
	h.gpu = pgLib.createDevice(d)
	if h.gpu == 0 {
		return nil, fmt.Errorf("the host's ParavirtualizedGraphics made no device")
	}

	sd := objc.ID(objc.GetClass("PGIOSurfaceHostDeviceDescriptor")).Send(sel("new"))
	for _, name := range []string{"setMemoryMapDescriptor:", "setRaiseInterrupt:"} {
		if err := responds(sd, name); err != nil {
			return nil, err
		}
	}
	sd.Send(sel("setMemoryMapDescriptor:"), memory)
	surfBlock := objc.NewBlock(func(_ objc.Block, vector uint32) { interrupt(true, vector) })
	sd.Send(sel("setRaiseInterrupt:"), surfBlock)
	h.surfaces = objc.ID(objc.GetClass("PGIOSurfaceHostDevice")).Send(sel("alloc")).Send(sel("initWithDescriptor:"), sd)
	if h.surfaces == 0 {
		return nil, fmt.Errorf("the host's ParavirtualizedGraphics made no IOSurface device")
	}
	h.blocks = []objc.Block{gpuBlock, surfBlock}
	h.metal = metal
	if err := h.plug(); err != nil {
		return nil, err
	}
	return h, nil
}

// plug gives the guest a display on the GPU's first port: the guest's driver sees it plugged
// in once it has a list of modes. The framework says when the guest's compositor has a frame
// ready and in which mode it draws.
func (h *pgHost) plug() error {
	sel := objc.RegisterName
	for _, class := range []string{"PGDisplayDescriptor", "PGDisplayMode"} {
		if objc.GetClass(class) == 0 {
			return fmt.Errorf("the host's ParavirtualizedGraphics has no %s", class)
		}
	}
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return fmt.Errorf("the host's libSystem: %w", err)
	}
	var queueCreate func(label string, attr uintptr) objc.ID
	purego.RegisterLibFunc(&queueCreate, lib, "dispatch_queue_create")
	dd := objc.ID(objc.GetClass("PGDisplayDescriptor")).Send(sel("new"))
	dd.Send(sel("setQueue:"), queueCreate("ipswrun.display", 0))
	frame := objc.NewBlock(func(_ objc.Block) {
		n := h.frames.Add(1)
		h.onFrameMu.Lock()
		fn := h.onFrame
		h.onFrameMu.Unlock()
		if fn != nil {
			fn(n)
		}
		if w := h.window.Load(); w != nil {
			w.draw()
		}
	})
	mode := objc.NewBlock(func(_ objc.Block, size pgCoord, format uint32) {
		// The framework also says a size that is no mode of the display's (128 by 128, as
		// the guest's pointer becomes another picture): the display stays in the one mode
		// it was given, and its frame is asked for in that.
		// limit(unmeasured): what the host's framework means by a mode change to a size that is not in the display's list is not documented; it is taken to be of the pointer's picture, which is what a frame asked for at that size held.
		if size.x != pgWidth || size.y != pgHeight {
			return
		}
		h.mode.Store(uint64(size.x) | uint64(size.y)<<16 | uint64(format)<<32)
	})
	dd.Send(sel("setNewFrameEventHandler:"), frame)
	dd.Send(sel("setModeChangeHandler:"), mode)
	h.blocks = append(h.blocks, frame, mode)
	// The guest's pointer is the host's to draw where it is told of it, as a Mac that runs a
	// virtual one is: a display that is not told has the pointer's picture put into what it
	// shows, which here came as frames of the pointer alone. Nothing draws it here: whoever
	// looks at the display has a pointer of their own over it.
	shown := objc.NewBlock(func(_ objc.Block, show bool) {})
	moved := objc.NewBlock(func(_ objc.Block) {})
	for name, block := range map[string]objc.Block{"setCursorShowHandler:": shown, "setCursorMoveHandler:": moved} {
		if !objc.Send[bool](dd, sel("respondsToSelector:"), sel(name)) {
			return fmt.Errorf("the host's ParavirtualizedGraphics does not answer %s", name)
		}
		dd.Send(sel(name), block)
	}
	h.blocks = append(h.blocks, shown, moved)
	// The pointer's picture, where this Mac's framework has a way to give it: what it is
	// given with is not read, the picture not being drawn.
	if name := "setCursorGlyphHandler2:"; objc.Send[bool](dd, sel("respondsToSelector:"), sel(name)) {
		glyph := objc.NewBlock(func(_ objc.Block) {})
		dd.Send(sel(name), glyph)
		h.blocks = append(h.blocks, glyph)
	}
	var newDisplay func(id objc.ID, sel objc.SEL, descriptor objc.ID, port uint64, serial uint32) objc.ID
	purego.RegisterFunc(&newDisplay, pgLib.msgSend)
	if h.display = newDisplay(h.gpu, sel("newDisplayWithDescriptor:port:serialNum:"), dd, 0, 1); h.display == 0 {
		return fmt.Errorf("the host's ParavirtualizedGraphics made no display")
	}
	var initMode func(id objc.ID, sel objc.SEL, size pgCoord, hz float64) objc.ID
	purego.RegisterFunc(&initMode, pgLib.msgSend)
	one := initMode(objc.ID(objc.GetClass("PGDisplayMode")).Send(sel("alloc")), sel("initWithSizeInPixels:refreshRateInHz:"), pgCoord{x: pgWidth, y: pgHeight}, pgRefresh)
	if one == 0 {
		return fmt.Errorf("the host's ParavirtualizedGraphics made no display mode")
	}
	list := objc.ID(objc.GetClass("NSArray")).Send(sel("arrayWithObject:"), one)
	h.display.Send(sel("setModeList:"), list)
	return nil
}

// frame is what the guest's compositor last showed on the display: its size, and its pixels
// as four bytes each (blue, green, red, alpha), row after row; and how many frames it has had
// ready. Before the first there is none.
func (h *pgHost) frame() (width, height int, pixels []byte, frames uint64, err error) {
	frames = h.frames.Load()
	mode := h.mode.Load()
	width, height = int(mode&0xffff), int(mode>>16&0xffff)
	if frames == 0 || width == 0 || height == 0 {
		return 0, 0, nil, frames, nil
	}
	// What Metal hands out for the length of a call (the command buffer, and what it keeps
	// hold of) is let go when a pool of the thread's is: a goroutine has none, and without
	// one every frame read kept its buffers, until the Mac would make no more.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer pgLib.poolPop(pgLib.poolPush())
	sel := objc.RegisterName
	const bgra8 = 80        // MTLPixelFormatBGRA8Unorm
	const storageShared = 0 // MTLStorageModeShared
	var describe func(id objc.ID, sel objc.SEL, format, width, height uint64, mipmapped bool) objc.ID
	purego.RegisterFunc(&describe, pgLib.msgSend)
	td := describe(objc.ID(objc.GetClass("MTLTextureDescriptor")), sel("texture2DDescriptorWithPixelFormat:width:height:mipmapped:"), bgra8, uint64(width), uint64(height), false)
	td.Send(sel("setStorageMode:"), storageShared)
	td.Send(sel("setUsage:"), objc.Send[uint64](h.display, sel("minimumTextureUsage")))
	texture := h.metal.Send(sel("newTextureWithDescriptor:"), td)
	// One queue for every frame read: a Mac lets a process have only so many.
	h.frameMu.Lock()
	if h.frameQueue == 0 {
		h.frameQueue = h.metal.Send(sel("newCommandQueue"))
	}
	queue := h.frameQueue
	h.frameMu.Unlock()
	if texture == 0 || queue == 0 {
		if texture != 0 {
			texture.Send(sel("release"))
		}
		return 0, 0, nil, frames, fmt.Errorf("the host's Metal device made no texture, or no queue, to take the frame with")
	}
	defer texture.Send(sel("release"))
	commands := queue.Send(sel("commandBuffer"))
	region := pgRegion{width: uint64(width), height: uint64(height), deep: 1}
	var encode func(id objc.ID, sel objc.SEL, commands, texture objc.ID, region pgRegion) bool
	purego.RegisterFunc(&encode, pgLib.msgSend)
	if !encode(h.display, sel("encodeCurrentFrameToCommandBuffer:texture:region:"), commands, texture, region) {
		return 0, 0, nil, frames, fmt.Errorf("the host's display gave no frame")
	}
	commands.Send(sel("commit"))
	commands.Send(sel("waitUntilCompleted"))
	pixels = make([]byte, 4*width*height)
	var getBytes func(id objc.ID, sel objc.SEL, to unsafe.Pointer, perRow uint64, region pgRegion, level uint64)
	purego.RegisterFunc(&getBytes, pgLib.msgSend)
	getBytes(texture, sel("getBytes:bytesPerRow:fromRegion:mipmapLevel:"), unsafe.Pointer(unsafe.SliceData(pixels)), uint64(4*width), region, 0)
	return width, height, pixels, frames, nil
}

func (h *pgHost) readGPU(off uint64) uint32      { return h.gpuRead(h.gpu, h.selRead, off) }
func (h *pgHost) writeGPU(off uint64, v uint32)  { h.gpuWrite(h.gpu, h.selWrite, off, v) }
func (h *pgHost) readSurfaces(off uint64) uint64 { return h.surfRead(h.surfaces, h.selRead, off) }
func (h *pgHost) writeSurfaces(off uint64, v uint64) {
	h.surfWrite(h.surfaces, h.selWrite, off, v)
}

func (h *pgHost) frameCount() uint64 { return h.frames.Load() }

func (h *pgHost) setOnFrame(fn func(uint64)) {
	h.onFrameMu.Lock()
	h.onFrame = fn
	h.onFrameMu.Unlock()
}

// newGfxHost makes the host's devices over the guest's physical memory from base on.
func newGfxHost(base uint64, memory []byte, interrupt func(surfaces bool, vector uint32)) (gfxHost, error) {
	return newPGHost(base, memory, interrupt)
}
