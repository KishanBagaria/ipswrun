package emulator

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// dtTestNode is a node of a device tree to flatten: its properties in order, each a name and a
// value, with "!" before the name of one the boot loader is to fill in.
type dtTestNode struct {
	properties []string
	children   []dtTestNode
}

func (n dtTestNode) flatten() []byte {
	out := le32(uint32(len(n.properties)/2), uint32(len(n.children)))
	for i := 0; i < len(n.properties); i += 2 {
		name, value := n.properties[i], n.properties[i+1]
		length := uint32(len(value))
		if name[0] == '!' {
			name, length = name[1:], length|1<<31
		}
		out = append(append(out, append([]byte(name), make([]byte, 32-len(name))...)...), le32(length)...)
		out = xpcPadded(append(out, value...))
	}
	for _, child := range n.children {
		out = append(out, child.flatten()...)
	}
	return out
}

var testDeviceTree = dtTestNode{
	properties: []string{"name", "device-tree\x00", "compatible", "J1AP\x00Test1,1\x00", "model", "Test1,1\x00",
		"!serial-number", "syscfg/SrNm\x00", "clock-frequency", "\x00\x00\x00\x00"},
	children: []dtTestNode{
		{properties: []string{"name", "chosen\x00", "chip-id", "\x00\x00\x00\x00"},
			children: []dtTestNode{{properties: []string{"name", "memory-map\x00", "!DeviceTree", "\x00\x00\x00\x00", "zero-entry", "\x00\x00\x00\x00", "kernel-only", "true\x00", "base", "\x01"}}}},
		{properties: []string{"name", "product\x00", "product-name", "Test Machine\x00", "empty", "", "zero", "\x00\x00\x00\x00"},
			children: []dtTestNode{
				{properties: []string{"name", "camera\x00", "reg", "\x00\xf0\x10\x00\x02\x00\x00\x00"}},
				{properties: []string{"name", "audio\x00", "model", "A1\x00"}},
				{properties: []string{"name", "pci-bridge0\x00", "AAPL,unit-string", "00000000\x00", "reg", "\x01\x00\x00\x00"}},
			}},
		{properties: []string{"name", "options\x00"}},
	},
}

// What the registry answers is what a Mac's kernel answered the same requests with (macOS
// 27.2.1 on a Mac15,9), in the messages IOKit.framework sends.
func TestRegistry(t *testing.T) {
	p := newProcess(t)
	reads := 0
	p.m.cfg.DeviceTree = func() ([]byte, error) {
		reads++
		return testDeviceTree.flatten(), nil
	}
	onMain(func() {
		const out, msg, in_, buf = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000, dataAddr + 0x6000
		p.trap(-16, 0x203, rightReceive, out)
		answers := p.u32(out)
		// ask sends a request to a port of the kernel's and returns the answer without its header.
		ask := func(to, id uint32, body []byte) []byte {
			t.Helper()
			request := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}
		text := ioText
		with := func(parts ...[]byte) []byte { return bytes.Join(append([][]byte{ndr}, parts...), nil) }
		port := func(answer []byte) uint32 { return le.Uint32(answer[4:]) }
		main := port(ask(uint32(machHostSelf(p, nil)), 205, nil))
		entry := func(path string) uint32 { return port(ask(main, 2809, with(text(path)))) }
		name := func(of uint32) string {
			answer := ask(of, 2810, nil)
			return string(answer[20 : 20+le.Uint32(answer[16:])-1])
		}
		// names are the entries an iterator hands out, to its end.
		names := func(iterator uint32) (all []string) {
			for {
				next := port(ask(iterator, 2802, nil))
				if next == 0 {
					return all
				}
				all = append(all, name(next))
			}
		}
		same := func(got []string, want ...string) bool { return slices.Equal(got, want) }

		// Paths: a plane and the names from its root. The plane of services has the device
		// and nothing under it.
		product := entry("IODeviceTree:/product")
		if product == 0 || entry("IODeviceTree:/product") != product || reads != 1 {
			t.Fatalf("the product entry is %#x, then %#x; the tree was read %d times", product, entry("IODeviceTree:/product"), reads)
		}
		for _, none := range []string{"IODeviceTree:/nonesuch", "IODeviceTree:product", "/product", "IODeviceTree:/product/", "Nonplane:/product", "IOService:/product"} {
			if got := entry(none); got != 0 {
				t.Errorf("an entry at %s: %#x", none, got)
			}
		}
		device := entry("IODeviceTree:/")
		if device == 0 || entry("IOService:/") != device || name(device) != "J1AP" || name(product) != "product" {
			t.Errorf("the device is %#x in its tree and %#x among the services, named %q; the product is named %q", device, entry("IOService:/"), name(device), name(product))
		}
		if answer := ask(device, 2843, with(text(dtPlane))); string(answer[20:31]) != "device-tree" {
			t.Errorf("the device's name in the tree: % x", answer)
		}
		if answer := ask(device, 2843, with(text(servicePlane))); string(answer[20:20+le.Uint32(answer[16:])-1]) != "J1AP" {
			t.Errorf("the device's name in IOService: % x", answer)
		}
		if answer := ask(device, 2843, with(text(""))); string(answer[20:20+le.Uint32(answer[16:])-1]) != "J1AP" {
			t.Errorf("the device's name in empty plane: % x", answer)
		}
		if answer := ask(product, 2843, with(text(servicePlane))); string(answer[20:20+le.Uint32(answer[16:])-1]) != "product" {
			t.Errorf("product name in IOService: % x", answer)
		}
		root := port(ask(main, 2827, nil))
		if root == 0 || name(root) != "Root" {
			t.Errorf("the root is %#x, named %q", root, name(root))
		}
		if in := ask(product, 2829, with(text("Nonplane"))); le.Uint32(in[8:]) != 0 || le.Uint32(in[12:]) != 1 {
			t.Errorf("in a plane there is not: % x", in)
		}
		if in := ask(root, 2829, with(text(dtPlane))); le.Uint32(in[8:]) != 0 || le.Uint32(in[12:]) != 0 {
			t.Errorf("Root in IODeviceTree: % x", in)
		}
		if in := ask(device, 2829, with(text(servicePlane))); le.Uint32(in[8:]) != 0 || le.Uint32(in[12:]) != 1 {
			t.Errorf("device in IOService: % x", in)
		}
		if in := ask(product, 2829, with(text(servicePlane))); le.Uint32(in[8:]) != 0 || le.Uint32(in[12:]) != 0 {
			t.Errorf("product in IOService: % x", in)
		}

		// A property comes serialized, into the caller's buffer if it fits there and into
		// memory of its own if not. What the boot loader fills in is not there to read.
		property := func(of uint32, name string, options uint32, room uint64) (code uint32, value []byte) {
			answer := ask(of, 2889, with(text(dtPlane), text(name), le32(options), le64(buf, room)))
			if len(answer) == 12 {
				return le.Uint32(answer[8:]), nil
			}
			data := p.read(buf, le.Uint64(answer[28:]))
			if n := le.Uint32(answer[36:]); n != 0 {
				data = p.read(le.Uint64(answer[4:]), uint64(n))
			}
			if le.Uint32(data) != ioSerializeMagic || le.Uint32(data[4:])>>24 != ioLast>>24|ioSerializeData {
				t.Errorf("the property %s is serialized as % x", name, data)
			}
			return 0, data[8 : 8+le.Uint32(data[4:])&0xFFFFFF]
		}
		for _, room := range []uint64{4096, 8} {
			if code, value := property(product, "product-name", 0, room); code != 0 || string(value) != "Test Machine\x00" {
				t.Errorf("product-name with room for %d: %#x %q", room, code, value)
			}
		}
		if code, value := property(product, "empty", 0, 4096); code != 0 || len(value) != 0 {
			t.Errorf("a property that is empty: %#x %q", code, value)
		}
		for of, name := range map[uint32]string{product: "zero", device: "serial-number", entry("IODeviceTree:/chosen"): "chip-id", entry("IODeviceTree:/options"): "boot-args"} {
			if code, _ := property(of, name, 0, 4096); code != ioReturnNotFound {
				t.Errorf("the property %s, which the image does not say: %#x", name, code)
			}
		}
		// A search goes on from an entry to those below it, or above.
		audio := entry("IODeviceTree:/product/audio")
		if code, value := property(product, "model", ioRegistryRecursively, 4096); code != 0 || string(value) != "A1\x00" {
			t.Errorf("model below the product: %#x %q", code, value)
		}
		if code, value := property(entry("IODeviceTree:/product/camera"), "model", ioRegistryRecursively|ioRegistryParents, 4096); code != 0 || string(value) != "Test1,1\x00" {
			t.Errorf("model above the camera: %#x %q", code, value)
		}
		if code, _ := property(audio, "product-name", ioRegistryRecursively, 4096); code != ioReturnNotFound {
			t.Errorf("product-name below the audio entry: %#x", code)
		}
		all := ask(audio, 2888, with(le64(buf, 4096)))
		want := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|2, ioSymbolType<<24|5)
		want = append(append(want, "name\x00\x00\x00\x00"...), le32(ioSerializeData<<24|6)...)
		want = append(append(want, "audio\x00\x00\x00"...), le32(ioSymbolType<<24|6)...)
		want = append(append(want, "model\x00\x00\x00"...), le32(ioLast|ioSerializeData<<24|3)...)
		want = append(want, "A1\x00\x00"...)
		if got := p.read(buf, le.Uint64(all[28:])); !bytes.Equal(got, want) {
			t.Errorf("the audio entry's properties:\n% x, not\n% x", got, want)
		}

		// Iterators: the entries next to one, and walks of a plane.
		iterator := func(of, id uint32, plane string, options ...uint32) uint32 {
			return port(ask(of, id, with(text(plane), le32(options...))))
		}
		if got := names(iterator(product, 2813, dtPlane)); !same(got, "camera", "audio", "pci-bridge0") {
			t.Errorf("the product's children: %v", got)
		}
		if got := names(iterator(product, 2814, dtPlane)); !same(got, "J1AP") {
			t.Errorf("the product's parents: %v", got)
		}
		if got := names(iterator(device, 2813, servicePlane)); got != nil {
			t.Errorf("the device's children in IOService: %v", got)
		}
		if got := names(iterator(device, 2814, servicePlane)); !same(got, "Root") {
			t.Errorf("the device's parents in IOService: %v", got)
		}
		if leaf, above := iterator(audio, 2813, dtPlane), iterator(root, 2814, dtPlane); leaf == 0 || above == 0 || names(leaf) != nil || names(above) != nil {
			t.Errorf("the children of a leaf are %#x and the parents of the root %#x: iterators with nothing in them", leaf, above)
		}
		if got := iterator(product, 2813, "Nonplane"); got != 0 {
			t.Errorf("children in a plane there is not: %#x", got)
		}
		if got := names(iterator(main, 2806, dtPlane, 0)); !same(got, "J1AP") {
			t.Errorf("the tree's plane from its root: %v", got)
		}
		walk := iterator(main, 2806, dtPlane, ioRegistryRecursively)
		if got := names(walk); !same(got, "J1AP", "chosen", "memory-map", "product", "camera", "audio", "pci-bridge0", "options") {
			t.Errorf("a walk of the tree's plane: %v", got)
		}
		if valid := ask(walk, 2834, nil); le.Uint32(valid[12:]) != 1 {
			t.Errorf("the walk is valid: % x", valid)
		}
		ask(walk, 2803, nil)
		if got := names(walk); len(got) != 8 {
			t.Errorf("the walk again after a reset: %v", got)
		}
		if got := names(iterator(audio, 2833, dtPlane, ioRegistryRecursively|ioRegistryParents)); !same(got, "product", "J1AP", "Root") {
			t.Errorf("a walk up from the audio entry: %v", got)
		}
		if got := names(iterator(root, 2833, servicePlane, ioRegistryRecursively)); !same(got, "J1AP") {
			t.Errorf("a walk of the services: %v", got)
		}
		if bad := ask(main, 2806, with(text("Nonplane"), le32(0))); le.Uint32(bad[8:]) != ioReturnBadArgument {
			t.Errorf("an iterator over a plane there is not: % x", bad)
		}
		// Told to, an iterator goes into the entry it handed out last, and back out of it.
		// Entering before the first next or after draining pushes an empty level (measured on macOS 27.2.1).
		// A child or parent iterator wraps an ordinary OSIterator. Only
		// registry walks can change levels (measured on macOS 27.2.1).
		for _, flat := range []uint32{iterator(product, 2813, dtPlane), iterator(product, 2814, dtPlane)} {
			for _, id := range []uint32{2808, 2807, 2802, 2807, 2808} {
				got := ask(flat, id, nil)
				if id != 2802 && le.Uint32(got[8:]) != ioReturnBadArgument {
					t.Errorf("flat iterator request %d: % x", id, got)
				}
			}
		}
		steps := iterator(main, 2806, dtPlane, 0)
		if enterEmpty := ask(steps, 2807, nil); le.Uint32(enterEmpty[8:]) != 0 {
			t.Errorf("enter before first next: % x", enterEmpty)
		}
		if nextEmpty := port(ask(steps, 2802, nil)); nextEmpty != 0 {
			t.Errorf("next inside empty entered level: %#x", nextEmpty)
		}
		if exitEmpty, topEmpty := ask(steps, 2808, nil), ask(steps, 2808, nil); le.Uint32(exitEmpty[8:]) != 0 || le.Uint32(topEmpty[8:]) != ioReturnNoDevice {
			t.Errorf("exit empty level: % x, then top: % x", exitEmpty, topEmpty)
		}
		port(ask(steps, 2802, nil))
		if code := ask(steps, 2807, nil); le.Uint32(code[8:]) != 0 {
			t.Errorf("into the device: % x", code)
		}
		if got := names(steps); !same(got, "chosen", "product", "options") {
			t.Errorf("the device's entries, once in it: %v", got)
		}
		// Enter after draining pushes an empty level too.
		if enterDrained := ask(steps, 2807, nil); le.Uint32(enterDrained[8:]) != 0 {
			t.Errorf("enter after drain: % x", enterDrained)
		}
		if nextDrained := port(ask(steps, 2802, nil)); nextDrained != 0 {
			t.Errorf("next in empty drained level: %#x", nextDrained)
		}
		if exitDrained := ask(steps, 2808, nil); le.Uint32(exitDrained[8:]) != 0 {
			t.Errorf("exit empty drained level: % x", exitDrained)
		}
		if out, top := ask(steps, 2808, nil), ask(steps, 2808, nil); le.Uint32(out[8:]) != 0 || le.Uint32(top[8:]) != ioReturnNoDevice {
			t.Errorf("out of the device: % x, and out of the top: % x", out, top)
		}

		// The device is the one service the kernel makes with no driver: a search for its
		// class finds it, and it says what class it is.
		search := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
		search = append(append(search, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|uint32(len(deviceClass)))...)
		search = xpcPadded(append(search, deviceClass...))
		if found := port(ask(main, 2880, with(le32(uint32(len(search))), search))); found != device {
			t.Errorf("a search for %s found %#x, and the device is %#x", deviceClass, found, device)
		}
		if class := ask(device, 2800, nil); string(class[20:20+len(deviceClass)]) != deviceClass {
			t.Errorf("the device's class: % x", class)
		}
		for class, want := range map[string]uint32{deviceClass: 1, "IOService": 1, "IOPlatformDevice": 0} {
			if conforms := ask(device, 2801, with(text(class))); le.Uint32(conforms[12:]) != want {
				t.Errorf("the device is a %s: % x", class, conforms)
			}
		}

		// To be told of services arriving is to be handed those there already: none.
		notification := append(le32(1), portDescriptor(answers, makeSend)...)
		notification = append(notification, with(text("IOServiceFirstMatch"), le32(8), le32(ioSerializeMagic, ioLast|ioDictionaryType<<24), le32(0))...)
		request := append(header(bitsComplex|copySend|makeSendOnce<<8, uint32(24+len(notification)), answers, 2884), notification...)
		le.PutUint32(request[8:], main)
		p.write(msg, request)
		p.trap(-31, msg, machSendMsg, uint64(len(request)))
		p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0)
		if arrivals := p.u32(in_ + 28); p.u32(in_+20) != 2984 || arrivals == 0 || port(ask(arrivals, 2802, nil)) != 0 {
			t.Errorf("a notification of services arriving: id %d, iterator %#x", p.u32(in_+20), arrivals)
		}

		// Non-device DT entries are allocated by XNU's IODeviceTreeAlloc as IOService instances
		// with state 0 (!registered, !matched, active), matching macOS 27.2.1.
		if class := ask(product, 2800, nil); string(class[20:20+len(serviceClass)]) != serviceClass {
			t.Errorf("product class: % x", class)
		}
		for class, want := range map[string]uint32{"IOService": 1, "IORegistryEntry": 1, "OSObject": 1, "IOPlatformExpertDevice": 0} {
			if conforms := ask(product, 2801, with(text(class))); le.Uint32(conforms[12:]) != want {
				t.Errorf("product conforms to %s: % x", class, conforms)
			}
		}
		if st := ask(product, 2856, nil); le.Uint32(st[8:]) != 0 || le.Uint64(st[12:]) != 0 || le.Uint32(st[20:]) != 0 || le.Uint64(st[24:]) != 0 {
			t.Errorf("IOServiceGetState(product): % x", st)
		}

		// Location in plane (2854), registry entry ID (2871), kernel retain count (2830),
		// registry path (2826), and superclass lookup (2860).
		loc := func(of uint32, plane string) (uint32, string) {
			ans := ask(of, 2854, with(text(plane)))
			if code := le.Uint32(ans[8:]); code != 0 {
				return code, ""
			}
			return 0, string(ans[20 : 20+le.Uint32(ans[16:])-1])
		}
		camera := entry("IODeviceTree:/product/camera")
		bridge := entry("IODeviceTree:/product/pci-bridge0")
		for _, path := range []string{
			"IODeviceTree:/product/camera@10F000",
			"IODeviceTree:/product/camera@10f000",
			"IODeviceTree:/product/camera@0010F000",
			"IODeviceTree:/product/camera@0x10F000",
			"IODeviceTree:/product/camera@0X10f000",
			"IODeviceTree:/product/camera@10F000,0",
			"IODeviceTree:/product/camera@10F000:0",
			"IODeviceTree:/product/camera@10f000,0x0",
			"IODeviceTree:/product/camera@+0x10F000",
			"IODeviceTree:/product/camera@ 10F000",
			"IODeviceTree:/product/@10F000",
			"IODeviceTree:/product/@10f000",
			"IODeviceTree:/product/@0x10F000",
		} {
			if got := entry(path); got != camera {
				t.Errorf("fromPath(%q) = %#x, want camera %#x", path, got, camera)
			}
		}
		for _, path := range []string{
			"IODeviceTree:/product/pci-bridge0@00000000",
			"IODeviceTree:/product/pci-bridge0@0",
			"IODeviceTree:/product/pci-bridge0@0x0",
			"IODeviceTree:/product/pci-bridge0@0,0",
			"IODeviceTree:/product/pci-bridge0@0:0",
			"IODeviceTree:/product/pci-bridge0@-0",
		} {
			if got := entry(path); got != bridge {
				t.Errorf("fromPath(%q) = %#x, want bridge %#x", path, got, bridge)
			}
		}
		for _, none := range []string{
			"IODeviceTree:/chosen@",
			"IODeviceTree:/chosen@0",
			"IODeviceTree:/product/audio@",
			"IODeviceTree:/product/audio@0",
			"IODeviceTree:/product/@999999",
			"IODeviceTree:/product/nonesuch@0",
			"IODeviceTree:/product/camera@10F000,1",
			"IODeviceTree:/product/camera@10F000 ",
			"IODeviceTree:/product/camera@10F000z",
			"IODeviceTree:/product/camera@-10F000",
			"IODeviceTree:/product/camera@-",
			"IODeviceTree:/product/pci-bridge0@0x",
		} {
			if got := entry(none); got != 0 {
				t.Errorf("fromPath(%q) = %#x, want 0", none, got)
			}
		}
		// AAPL,unit-string is removed from the property table (XNU MakeReferenceTable) while setting location.
		if code, _ := property(bridge, "AAPL,unit-string", 0, 4096); code != ioReturnNotFound {
			t.Errorf("AAPL,unit-string still present in bridge properties: %#x", code)
		}
		if code, s := loc(root, dtPlane); code != ioReturnNotFound || s != "" {
			t.Errorf("Root location: %#x %q", code, s)
		}
		if code, s := loc(device, dtPlane); code != ioReturnNotFound || s != "" {
			t.Errorf("device location: %#x %q", code, s)
		}
		if code, s := loc(product, dtPlane); code != ioReturnNotFound || s != "" {
			t.Errorf("product location: %#x %q", code, s)
		}
		if code, s := loc(camera, dtPlane); code != 0 || s != "10F000" {
			t.Errorf("camera location in IODeviceTree: %#x %q", code, s)
		}
		if code, s := loc(camera, servicePlane); code != 0 || s != "10F000" {
			t.Errorf("camera location in IOService: %#x %q", code, s)
		}
		if code, s := loc(bridge, dtPlane); code != 0 || s != "00000000" {
			t.Errorf("pci-bridge0 location: %#x %q", code, s)
		}
		if code, _ := loc(walk, dtPlane); code != ioReturnBadArgument {
			t.Errorf("iterator location: %#x, want ioReturnBadArgument", code)
		}

		// Registry entry IDs (2871): Root is 0x100000100, DT descendants are assigned in DFS
		// pre-order (chosen = 0x100000101), and device-tree gets its ID after all descendants
		// (matching XNU IODeviceTreeAlloc + IOPlatformExpertDevice::init, measured on macOS 27.2.1).
		entryID := func(of uint32) (uint32, uint64) {
			ans := ask(of, 2871, nil)
			if code := le.Uint32(ans[8:]); code != 0 {
				return code, 0
			}
			return 0, le.Uint64(ans[12:])
		}
		if code, id := entryID(root); code != 0 || id != ioRegistryRootID {
			t.Errorf("Root entry ID: %#x %#x", code, id)
		}
		chosen := entry("IODeviceTree:/chosen")
		options := entry("IODeviceTree:/options")
		_, chosenID := entryID(chosen)
		_, prodID := entryID(product)
		_, optID := entryID(options)
		_, devID := entryID(device)
		if chosenID != ioRegistryRootID+1 || prodID <= chosenID || optID <= prodID || devID != optID+1 {
			t.Errorf("entry ID order mismatch: chosen=%#x prod=%#x opt=%#x dev=%#x", chosenID, prodID, optID, devID)
		}
		if code, _ := entryID(walk); code != ioReturnBadArgument {
			t.Errorf("iterator entry ID: %#x, want ioReturnBadArgument", code)
		}

		// Kernel retain count (2830): derived from modeled registry links + Mach port + in-flight
		// MIG lookup + live iterators (matches native macOS 27.2.1: leaf=3 alone, leaf=4 with child iter).
		if rc := ask(options, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 3 {
			t.Errorf("options leaf retain count: % x, want 3", rc)
		}
		devChildrenIter := iterator(device, 2813, dtPlane)
		if rc := ask(options, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 4 {
			t.Errorf("options leaf retain count with child iter: % x, want 4", rc)
		}
		p.trap(-18, 0x203, uint64(devChildrenIter))
		if rc := ask(options, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 3 {
			t.Errorf("options leaf retain count after releasing child iter: % x, want 3", rc)
		}
		if rc := ask(walk, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 2 {
			t.Errorf("iterator retain count: % x", rc)
		}
		if cls := ask(walk, 2800, nil); string(cls[20:20+le.Uint32(cls[16:])-1]) != "IOUserIterator" {
			t.Errorf("iterator class: % x", cls)
		}
		if conf := ask(walk, 2801, with(text("OSIterator"))); le.Uint32(conf[12:]) != 1 {
			t.Errorf("iterator conforms to OSIterator: % x", conf)
		}
		// Non-IORegistryEntry queries on IOUserIterator return kIOReturnBadArgument (measured on macOS 27.2.1).
		for _, id := range []uint32{2810, 2856, 2871} {
			if ans := ask(walk, id, nil); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("iterator routine %d: % x, want ioReturnBadArgument", id, ans)
			}
		}
		for _, id := range []uint32{2813, 2814, 2826, 2829, 2843, 2854} {
			if ans := ask(walk, id, with(text(dtPlane))); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("iterator routine %d: % x, want ioReturnBadArgument", id, ans)
			}
		}

		// Registry path (2826).
		getPath := func(of uint32, plane string) (uint32, string) {
			ans := ask(of, 2826, with(text(plane)))
			if code := le.Uint32(ans[8:]); code != 0 {
				return code, ""
			}
			return 0, string(ans[20 : 20+le.Uint32(ans[16:])-1])
		}
		if code, _ := getPath(root, dtPlane); code != ioReturnBadArgument {
			t.Errorf("Root path: %#x, want ioReturnBadArgument", code)
		}
		if code, s := getPath(device, dtPlane); code != 0 || s != "IODeviceTree:/" {
			t.Errorf("device DT path: %#x %q", code, s)
		}
		if code, s := getPath(device, servicePlane); code != 0 || s != "IOService:/" {
			t.Errorf("device IOService path: %#x %q", code, s)
		}
		if code, s := getPath(camera, dtPlane); code != 0 || s != "IODeviceTree:/product/camera@10F000" {
			t.Errorf("camera DT path: %#x %q", code, s)
		}
		if code, _ := getPath(camera, servicePlane); code != ioReturnBadArgument {
			t.Errorf("camera IOService path: %#x, want ioReturnBadArgument", code)
		}
		if code, _ := getPath(walk, dtPlane); code != ioReturnBadArgument {
			t.Errorf("iterator path: %#x, want ioReturnBadArgument", code)
		}
		// MIG c_string bounds: io_name_t rejects >128B, cnt=0, or missing NUL; io_string_t allows up to 512B.
		if ans := ask(device, 2801, with(text(strings.Repeat("a", ioNameMax)))); le.Uint32(ans[8:]) != migBadArguments {
			t.Errorf("2801 oversized io_name_t: % x, want migBadArguments", ans)
		}
		if ans := ask(device, 2801, with(le32(0, 0))); le.Uint32(ans[8:]) != migBadArguments {
			t.Errorf("2801 cnt=0: % x, want migBadArguments", ans)
		}
		if ans := ask(device, 2801, with(le32(0, 4), []byte("abcd"))); le.Uint32(ans[8:]) != migBadArguments {
			t.Errorf("2801 missing NUL: % x, want migBadArguments", ans)
		}
		if ans := ask(main, 2809, with(text("IODeviceTree:/"+strings.Repeat("x", ioStringMax-15)))); le.Uint32(ans[8:]) != 0 || port(ans) != 0 {
			t.Errorf("2809 512B io_string_t: % x, want success/0 port", ans)
		}
		if ans := ask(main, 2809, with(text("IODeviceTree:/"+strings.Repeat("x", ioStringMax)))); le.Uint32(ans[8:]) != migBadArguments {
			t.Errorf("2809 oversized io_string_t: % x, want migBadArguments", ans)
		}

		// Overlong path (>= 512 bytes for io_string_t) fails with ioReturnBadArgument;
		// paths between 128 and 511 bytes are preserved in full via migString.
		deep := &ioEntry{name: "Root", root: true}
		cur := &ioEntry{name: "device-tree", parent: deep}
		for range 8 {
			child := &ioEntry{name: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", parent: cur}
			cur = child
		}
		if pth, ok := cur.pathInPlane(dtPlane); !ok || len(pth) <= ioNameMax || len(pth) >= ioStringMax {
			t.Fatalf("medium deep pathInPlane = (%q, %v), want len in (%d,%d)", pth, ok, ioNameMax, ioStringMax)
		} else {
			reply, handled := cur.request(p, 2826, append(make([]byte, 32), text(dtPlane)...))
			if !handled || le.Uint32(reply.body[8:]) != 0 || le.Uint32(reply.body[16:]) != uint32(len(pth)+1) {
				t.Errorf("2826 medium deep path truncated: handled=%v body=% x want cnt=%d", handled, reply.body, len(pth)+1)
			}
		}
		for range 12 {
			child := &ioEntry{name: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", parent: cur}
			cur = child
		}
		if pth, ok := cur.pathInPlane(dtPlane); ok || pth != "" {
			t.Errorf("overlong pathInPlane = (%q, %v), want (\"\", false)", pth, ok)
		}

		// Superclass lookup (2860).
		super := func(class string) (uint32, string) {
			ans := ask(main, 2860, with(text(class)))
			if code := le.Uint32(ans[8:]); code != 0 {
				return code, ""
			}
			return 0, string(ans[20 : 20+le.Uint32(ans[16:])-1])
		}
		for class, want := range map[string]string{
			"IOPlatformExpertDevice": "IOService",
			"IOPMrootDomain":         "IOService",
			"IOSurfaceRoot":          "IOService",
			"IOService":              "IORegistryEntry",
			"IORegistryEntry":        "OSObject",
		} {
			if code, got := super(class); code != 0 || got != want {
				t.Errorf("superclass(%s) = (%#x, %q), want (0, %q)", class, code, got, want)
			}
		}
		if code, _ := super("OSObject"); code != ioReturnNotFound {
			t.Errorf("superclass(OSObject) = %#x, want ioReturnNotFound", code)
		}
		// Unknown / unmodeled classes stop rather than guessing kIOReturnNotFound.
		for _, unknown := range []string{"IOPlatformDevice", "OSDictionary", "IOUserClient", "IOCoreSurfaceRoot", "NoSuchClass"} {
			reqBody := with(text(unknown))
			req := append(header(copySend|makeSendOnce<<8, uint32(24+len(reqBody)), answers, 2860), reqBody...)
			le.PutUint32(req[8:], main)
			p.write(msg, req)
			if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(req))); stopped == "" {
				t.Errorf("superclass(%s) did not stop", unknown)
			}
		}

		// 2888 on Root returns known boot-time properties (OS Build Version + IORegistryPlanes without kernelcache).
		if rootProps := ask(root, 2888, with(le64(buf, 4096))); len(rootProps) <= 12 {
			t.Errorf("Root 2888 failed: % x", rootProps)
		} else {
			got := p.read(buf, le.Uint64(rootProps[28:]))
			if le.Uint32(got) != ioSerializeMagic || le.Uint32(got[4:]) != (ioLast|ioDictionaryType<<24|2) {
				t.Errorf("Root 2888 without kernelcache: % x", got)
			}
		}
		// kernel-only entries (/chosen/memory-map) serialize every property (including placeholders
		// filled by the boot loader) as 0-byte OSData on both 2888/2889 and 2812.
		mm := entry("IODeviceTree:/chosen/memory-map")
		for _, k := range []string{"name", "DeviceTree", "zero-entry", "kernel-only", "base"} {
			if code, value := property(mm, k, 0, 4096); code != 0 || len(value) != 0 {
				t.Errorf("memory-map %s: %#x %q", k, code, value)
			}
		}
		if code, _ := property(mm, "nonesuch", 0, 4096); code != ioReturnNotFound {
			t.Errorf("memory-map missing property: %#x", code)
		}
		if mmAll := ask(mm, 2888, with(le64(buf, 4096))); len(mmAll) <= 12 {
			t.Errorf("memory-map 2888 failed: % x", mmAll)
		}
		// Recursive search from device walks past memory-map and finds product-name under /product.
		if code, value := property(device, "product-name", ioRegistryRecursively, 4096); code != 0 || string(value) != "Test Machine\x00" {
			t.Errorf("recursive search past memory-map: %#x %q", code, value)
		}

		// Root class, conformance, service state, and boot-time properties.
		if class := ask(root, 2800, nil); string(class[20:20+len(rootClass)]) != rootClass {
			t.Errorf("Root class: % x", class)
		}
		for class, want := range map[string]uint32{"IORegistryEntry": 1, "OSObject": 1, "IOService": 0} {
			if conforms := ask(root, 2801, with(text(class))); le.Uint32(conforms[12:]) != want {
				t.Errorf("Root conforms to %s: % x", class, conforms)
			}
		}
		if st := ask(root, 2856, nil); le.Uint32(st[8:]) != ioReturnBadArgument {
			t.Errorf("IOServiceGetState(Root): % x", st)
		}
		if st := ask(device, 2856, nil); le.Uint32(st[8:]) != 0 || le.Uint64(st[12:]) != ioServiceStateReady || le.Uint32(st[20:]) != 0 || le.Uint64(st[24:]) != 0 {
			t.Errorf("IOServiceGetState(device): % x", st)
		}
		// Without a kernelcache, OSKernelCPUType stops rather than inventing a value.
		reqBody := with(text(servicePlane), text("OSKernelCPUType"), le32(0), le64(buf, 4096))
		request = append(header(copySend|makeSendOnce<<8, uint32(24+len(reqBody)), answers, 2889), reqBody...)
		le.PutUint32(request[8:], root)
		p.write(msg, request)
		if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); stopped == "" {
			t.Errorf("OSKernelCPUType without kernelcache did not stop")
		}
		// Seed kernel CPU/version and OS build to test Root properties via 2889 and 2812.
		p.m.cpuType = cpuARM64
		p.m.cpuSubtype = 0xc0000002
		p.m.cpuRead = true
		p.m.cfg.KernelReading = func(string, func([]byte) ([]byte, error)) ([]byte, error) { return nil, nil }
		p.m.version = "Darwin Kernel Version 27.2.0: test"
		p.os["build"] = "26B131"

		rootRaw := func(name string) (uint32, []byte) {
			answer := ask(root, 2889, with(text(servicePlane), text(name), le32(0), le64(buf, 4096)))
			if len(answer) == 12 {
				return le.Uint32(answer[8:]), nil
			}
			return 0, p.read(buf, le.Uint64(answer[28:]))
		}
		if code, data := rootRaw("OSKernelCPUType"); code != 0 || le.Uint32(data[4:]) != (ioLast|ioNumberType<<24|32) || le.Uint64(data[8:]) != cpuARM64 {
			t.Errorf("Root OSKernelCPUType: %#x % x", code, data)
		}
		if code, data := rootRaw("OSKernelCPUSubtype"); code != 0 || le.Uint32(data[4:]) != (ioLast|ioNumberType<<24|32) || le.Uint64(data[8:]) != 0xffffffffc0000002 {
			t.Errorf("Root OSKernelCPUSubtype: %#x % x", code, data)
		}
		if code, data := rootRaw("OS Build Version"); code != 0 || string(data[8:14]) != "26B131" {
			t.Errorf("Root OS Build Version: %#x % x", code, data)
		}
		if code, data := rootRaw("IOKitBuildVersion"); code != 0 || string(data[8:8+len(p.m.version)]) != p.m.version {
			t.Errorf("Root IOKitBuildVersion: %#x % x", code, data)
		}
		if code, data := rootRaw("IORegistryPlanes"); code != 0 || le.Uint32(data[4:]) != (ioLast|ioDictionaryType<<24|3) {
			t.Errorf("Root IORegistryPlanes: %#x % x", code, data)
		}
		for _, absent := range []string{"IOConsoleUsers", "IOConsoleLocked", "IOClassNameOverride", "IOUserClasses"} {
			if code, _ := rootRaw(absent); code != ioReturnNotFound {
				t.Errorf("Root %s: %#x, want ioReturnNotFound", absent, code)
			}
		}
		if rootProps := ask(root, 2888, with(le64(buf, 4096))); len(rootProps) <= 12 {
			t.Errorf("Root 2888 with seeded kernel info failed: % x", rootProps)
		} else {
			got := p.read(buf, le.Uint64(rootProps[28:]))
			if le.Uint32(got) != ioSerializeMagic || le.Uint32(got[4:]) != (ioLast|ioDictionaryType<<24|5) {
				t.Errorf("Root 2888 with seeded kernel info: % x", got)
			}
		}
		// Direct query for unmodeled Root property stops.
		reqBody = with(text(servicePlane), text("IOKitDiagnostics"), le32(0), le64(buf, 4096))
		request = append(header(copySend|makeSendOnce<<8, uint32(24+len(reqBody)), answers, 2889), reqBody...)
		le.PutUint32(request[8:], root)
		p.write(msg, request)
		if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); stopped == "" {
			t.Errorf("unknown Root property IOKitDiagnostics did not stop")
		}

		// Routine 2812 (io_registry_entry_get_property_bytes) on DT entries, memory-map, Root, and powerRoot.
		propBytes := func(of uint32, prop string, room uint32) (uint32, []byte) {
			ans := ask(of, 2812, with(text(prop), le32(room)))
			code := le.Uint32(ans[8:])
			if code != 0 {
				return code, nil
			}
			n := le.Uint32(ans[12:])
			return 0, ans[16 : 16+n]
		}
		if code, raw := propBytes(product, "product-name", 256); code != 0 || string(raw) != "Test Machine\x00" {
			t.Errorf("2812 product-name: %#x %q", code, raw)
		}
		if code, _ := propBytes(product, "product-name", 3); code != ioReturnIPCError {
			t.Errorf("2812 short buffer: %#x, want ioReturnIPCError", code)
		}
		if code, _ := propBytes(product, "nonesuch", 256); code != ioReturnNoResources {
			t.Errorf("2812 missing: %#x, want ioReturnNoResources", code)
		}
		for _, k := range []string{"name", "DeviceTree", "zero-entry", "kernel-only"} {
			if code, raw := propBytes(mm, k, 256); code != 0 || len(raw) != 0 {
				t.Errorf("2812 memory-map %s: %#x %q", k, code, raw)
			}
		}
		if code, raw := propBytes(root, "OS Build Version", 256); code != 0 || string(raw) != "26B131\x00" {
			t.Errorf("2812 Root OS Build Version: %#x %q", code, raw)
		}
		if code, raw := propBytes(root, "OSKernelCPUType", 256); code != 0 || len(raw) != 4 || le.Uint32(raw) != cpuARM64 {
			t.Errorf("2812 Root OSKernelCPUType: %#x % x", code, raw)
		}
		if code, _ := propBytes(root, "IORegistryPlanes", 256); code != ioReturnBadArgument {
			t.Errorf("2812 Root dict: %#x, want ioReturnBadArgument", code)
		}
		if code, _ := propBytes(root, "IOConsoleLocked", 256); code != ioReturnNoResources {
			t.Errorf("2812 Root absent: %#x, want ioReturnNoResources", code)
		}
		pwr := entry(powerPath)
		if st := ask(pwr, 2856, nil); le.Uint32(st[8:]) != 0 || le.Uint64(st[12:]) != ioServiceStateReady {
			t.Errorf("IOServiceGetState(powerRoot): % x", st)
		}
		if code, _ := loc(pwr, powerPlane); code != ioReturnNotFound {
			t.Errorf("powerRoot location: %#x, want ioReturnNotFound", code)
		}
		if code, pid := entryID(pwr); code != 0 || pid <= devID {
			t.Errorf("powerRoot entry ID: %#x %#x", code, pid)
		}
		if rc := ask(pwr, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 4 {
			t.Errorf("powerRoot retain count: % x, want 4", rc)
		}
		// powerRoot 2826 and 2829 handle non-matching, empty, and unknown planes without stopping.
		if code, s := getPath(pwr, servicePlane); code != 0 || s != powerServicePath {
			t.Errorf("powerRoot IOService path: %#x %q", code, s)
		}
		if code, s := getPath(pwr, powerPlane); code != 0 || s != powerPath {
			t.Errorf("powerRoot IOPower path: %#x %q", code, s)
		}
		for _, plane := range []string{dtPlane, "", "Nonplane"} {
			if code, _ := getPath(pwr, plane); code != ioReturnBadArgument {
				t.Errorf("powerRoot getPath(%q) = %#x, want ioReturnBadArgument", plane, code)
			}
		}
		for plane, want := range map[string]uint32{servicePlane: 1, powerPlane: 1, dtPlane: 0, "": 1, "Nonplane": 1} {
			if in := ask(pwr, 2829, with(text(plane))); le.Uint32(in[8:]) != 0 || le.Uint32(in[12:]) != want {
				t.Errorf("powerRoot inPlane(%q): % x, want %d", plane, in, want)
			}
		}
		// powerConnection rejects io_object_t-only introspection routines with kIOReturnBadArgument.
		openBody := append(le32(2), portDescriptor(0x203, copySend)...)
		openBody = append(append(openBody, make([]byte, 11)...), 1, 0, 0, 0, 0)
		openBody = append(append(append(openBody, ndr...), le32(0)...), append(bytes.Clone(ndr), le32(0)...)...)
		openReq := append(header(bitsComplex|copySend|makeSendOnce<<8, uint32(24+len(openBody)), answers, 2862), openBody...)
		le.PutUint32(openReq[8:], pwr)
		p.write(msg, openReq)
		if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(openReq))); x0 != 0 || stopped != "" {
			t.Fatalf("open powerRoot: %#x %s", x0, stopped)
		}
		p.write(in_, make([]byte, 8192))
		p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0)
		pwrConn := p.u32(in_ + 28)
		if pwrConn == 0 {
			t.Fatalf("open powerRoot returned 0 connection")
		}
		if rc := ask(pwr, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 5 {
			t.Errorf("powerRoot retain count with open conn: % x, want 5", rc)
		}
		for _, id := range []uint32{2800, 2810, 2830, 2856, 2871} {
			if ans := ask(pwrConn, id, nil); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("powerConnection routine %d: % x, want ioReturnBadArgument", id, ans)
			}
		}
		for _, id := range []uint32{2801, 2813, 2814, 2826, 2829, 2843, 2854} {
			if ans := ask(pwrConn, id, with(text(powerPlane))); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("powerConnection routine %d: % x, want ioReturnBadArgument", id, ans)
			}
		}
		ask(pwrConn, 2816, nil)
		if rc := ask(pwr, 2830, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 4 {
			t.Errorf("powerRoot retain count after close: % x, want 4", rc)
		}
		if code, raw := propBytes(pwr, "IOSleepSupported", 256); code != 0 || string(raw) != "Yes\x00" {
			t.Errorf("2812 powerRoot bool true: %#x %q", code, raw)
		}
		// What powerd sets of a shutdown is acted on and not kept: a Mac's power root has none.
		if code, _ := propBytes(pwr, "System Shutdown", 256); code != ioReturnNoResources {
			t.Errorf("2812 powerRoot System Shutdown: %#x, want not there", code)
		}
		// Searching up from product through Root finds Root properties and returns not-found for unknown DT keys.
		if code, data := func() (uint32, []byte) {
			ans := ask(product, 2889, with(text(dtPlane), text("OS Build Version"), le32(ioRegistryRecursively|ioRegistryParents), le64(buf, 4096)))
			if len(ans) == 12 {
				return le.Uint32(ans[8:]), nil
			}
			return 0, p.read(buf, le.Uint64(ans[28:]))
		}(); code != 0 || string(data[8:14]) != "26B131" {
			t.Errorf("search up to Root OS Build Version: %#x % x", code, data)
		}
		if code, _ := property(product, "com.example.missing", ioRegistryRecursively|ioRegistryParents, 4096); code != ioReturnNotFound {
			t.Errorf("search up through Root missing key: %#x", code)
		}
		// Recursive search for runtime Root stats still stops.
		reqBody = with(text(servicePlane), text("IOKitDiagnostics"), le32(ioRegistryRecursively), le64(buf, 4096))
		request = append(header(copySend|makeSendOnce<<8, uint32(24+len(reqBody)), answers, 2889), reqBody...)
		le.PutUint32(request[8:], root)
		p.write(msg, request)
		if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); stopped == "" {
			t.Errorf("recursive search for IOKitDiagnostics on Root did not stop")
		}
		// Under --missing (survey), powerRoot 2889 unknown property returns ioReturnNotFound cleanly (no fallthrough).
		p.survey = true
		before := len(p.missing)
		if ans := ask(pwr, 2889, with(text(powerPlane), text("UnknownPowerProp"), le32(0), le64(buf, 4096))); len(ans) != 12 || le.Uint32(ans[8:]) != ioReturnNotFound {
			t.Errorf("powerRoot 2889 unknown under survey: % x", ans)
		}
		if len(p.missing) != before+1 {
			t.Errorf("powerRoot 2889 under survey recorded %d missing entries, want 1", len(p.missing)-before)
		}
		p.survey = false
	})
}

func TestParseDeviceTree(t *testing.T) {
	flat := testDeviceTree.flatten()
	tree, err := parseDeviceTree(flat, nil, nil)
	if err != nil || tree.name != "device-tree" || len(tree.children) != 3 || len(tree.properties) != 3 {
		t.Fatalf("read %+v, %v", tree, err)
	}
	if chosen := tree.children[0]; chosen.parent != tree || !chosen.children[0].kernelOnly || len(chosen.properties) != 1 {
		t.Errorf("chosen: %+v", chosen)
	}
	for _, cut := range []int{4, 40, len(flat) - 3} {
		if tree, err := parseDeviceTree(flat[:cut], nil, nil); err == nil {
			t.Errorf("a tree cut short at %d was read as %+v", cut, tree)
		}
	}
}

func TestParseDeviceTreePlatformName(t *testing.T) {
	// Zeroed 32-byte platform-name placeholder on /device-tree is filled from /arm-io's
	// compatible string ("arm-io,t8120"), NUL-padded to the placeholder's length.
	dt := dtTestNode{
		properties: []string{"name", "device-tree\x00", "platform-name", string(make([]byte, 32))},
		children: []dtTestNode{
			{properties: []string{"name", "arm-io\x00", "compatible", "arm-io,t8120\x00"}},
		},
	}
	tree, err := parseDeviceTree(dt.flatten(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := property(tree.properties, "platform-name")
	want := make([]byte, 32)
	copy(want, "t8120")
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("platform-name = %q (ok=%v), want %q", got, ok, want)
	}

	// Without a platform-name placeholder, none is synthesized.
	noPlaceholder := dtTestNode{
		properties: []string{"name", "device-tree\x00"},
		children:   []dtTestNode{{properties: []string{"name", "arm-io\x00", "compatible", "arm-io,t8120\x00"}}},
	}
	tree2, err := parseDeviceTree(noPlaceholder.flatten(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := property(tree2.properties, "platform-name"); ok {
		t.Errorf("synthesized platform-name without placeholder")
	}
}

func TestMatchPathLocation(t *testing.T) {
	cases := []struct {
		entry, want string
		match       bool
	}{
		{"10F00000", "10F00000", true},
		{"10F00000", "10f00000", true},
		{"10F00000", "0x10F00000", true},
		{"10F00000", "0X10f00000", true},
		{"10F00000", "10F00000,0", true},
		{"10F00000", "10F00000:0", true},
		{"10F00000", "10F00000,0x0", true},
		{"10F00000", "10F00000,0,0", true},
		{"10F00000", "10F00000:0,0", true},
		{"10F00000", "10F00000,", true},
		{"10F00000", "10F00000:", true},
		{"10F00000", "10F00000::", true},
		{"10F00000", " 10F00000", true},
		{"10F00000", "+10F00000", true},
		{"10F00000", "+0x10F00000", true},
		{"10F00000", "10F00000, +0", true},
		{"00000000", "0", true},
		{"00000000", "0x0", true},
		{"00000000", "0,0", true},
		{"00000000", "0:0", true},
		{"0", "-0", true},
		{"0", ",0", true},
		{"0", ",", true},
		{"FFFFFFFFFFFFFFFF", "-1", true},
		{"1,2", "0x1,0x2,0", true},
		{"1:2", "0x1:0x2:0", true},
		{"10F00000", "10F00000,1", false},
		{"10F00000", "10F00000:1", false},
		{"10F00000", "10F00000,0,1", false},
		{"10F00000", "10F00000 ", false},
		{"10F00000", "10F00000z", false},
		{"10F00000", "10F00000:foo", false},
		{"10F00000", "-10F00000", false},
		{"0", "-", false},
		{"0", "+", false},
		{"0", " ", false},
		{"0", "0x", false},
		{"1,2", "1:2", false},
		{"1:2", "1,2", false},
		{"1,2", "1,3", false},
		{"foo", "foo", false},
		{"foo", "FOO", false},
		{"xyz", "xyz", false},
		{"", "0", false},
		{"0", "", false},
	}
	for _, tc := range cases {
		if got := matchPathLocation(tc.entry, tc.want); got != tc.match {
			t.Errorf("matchPathLocation(%q, %q) = %v, want %v", tc.entry, tc.want, got, tc.match)
		}
	}
}

func TestRegistryAliasesPlaceholdersAndUnitString(t *testing.T) {
	dt := dtTestNode{
		properties: []string{"name", "device-tree\x00", "compatible", "J1AP\x00"},
		children: []dtTestNode{
			{properties: []string{"name", "aliases\x00", "dcp0", "/arm-io/dcp\x00", "dcp0-long", "/arm-io/dcp\x00", "arm", "/arm-io\x00"}},
			{properties: []string{"name", "chosen\x00"}},
			{properties: []string{"name", "cpus\x00"},
				children: []dtTestNode{
					{properties: []string{"name", "cpu0\x00", "reg", "\x00\x00\x00\x00"}},
					{properties: []string{"name", "cpu1\x00", "reg", "\x01\x00\x00\x00"}},
				}},
			{properties: []string{"name", "arm-io\x00", "reg", "\x00\x00\xf0\x10\x00\x00\x00\x00"},
				children: []dtTestNode{
					{properties: []string{"name", "dcp\x00", "reg", "\x00\x00\xc0\x31\x00\x00\x00\x00"},
						children: []dtTestNode{
							{properties: []string{"name", "nub\x00"}},
						}},
					{properties: []string{"name", "uart0\x00"}},
					{properties: []string{"name", "secret\x00", "kernel-only", "true\x00", "reg", "\x34\x12\x00\x00"}},
					{properties: []string{"name", "longunit\x00", "AAPL,unit-string", strings.Repeat("A", 40) + "\x00"}},
				}},
		},
	}
	p := newProcess(t)
	p.m.cfg.DeviceTree = func() ([]byte, error) { return dt.flatten(), nil }
	onMain(func() {
		const out, msg, in_ = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000
		p.trap(-16, 0x203, rightReceive, out)
		answers := p.u32(out)
		ask := func(to, id uint32, body []byte) []byte {
			t.Helper()
			request := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}
		with := func(parts ...[]byte) []byte { return bytes.Join(append([][]byte{ndr}, parts...), nil) }
		port := func(answer []byte) uint32 { return le.Uint32(answer[4:]) }
		main := port(ask(uint32(machHostSelf(p, nil)), 205, nil))
		entry := func(path string) uint32 { return port(ask(main, 2809, with(ioText(path)))) }
		getPath := func(of uint32, plane string) string {
			ans := ask(of, 2826, with(ioText(plane)))
			if code := le.Uint32(ans[8:]); code != 0 {
				t.Fatalf("2826(%#x, %q) failed: %#x", of, plane, code)
			}
			return string(ans[20 : 20+le.Uint32(ans[16:])-1])
		}
		loc := func(of uint32) string {
			ans := ask(of, 2854, with(ioText(dtPlane)))
			if code := le.Uint32(ans[8:]); code != 0 {
				t.Fatalf("2854(%#x) failed: %#x", of, code)
			}
			return string(ans[20 : 20+le.Uint32(ans[16:])-1])
		}

		// Alias resolution (fromPath) and shortest-alias shortening (getPath), including ancestor aliases.
		dcp := entry("IODeviceTree:/arm-io/dcp")
		nub := entry("IODeviceTree:/arm-io/dcp/nub")
		uart := entry("IODeviceTree:/arm-io@10F00000:0/uart0")
		if dcp == 0 || nub == 0 || uart == 0 {
			t.Fatalf("expected non-zero dcp=%#x nub=%#x uart=%#x", dcp, nub, uart)
		}
		if got := entry("IODeviceTree:dcp0"); got != dcp {
			t.Errorf("fromPath(IODeviceTree:dcp0) = %#x, want %#x", got, dcp)
		}
		if got := entry("IODeviceTree:dcp0-long"); got != dcp {
			t.Errorf("fromPath(IODeviceTree:dcp0-long) = %#x, want %#x", got, dcp)
		}
		if got := entry("IODeviceTree:dcp0/nub"); got != nub {
			t.Errorf("fromPath(IODeviceTree:dcp0/nub) = %#x, want %#x", got, nub)
		}
		if got := entry("IODeviceTree:arm/uart0"); got != uart {
			t.Errorf("fromPath(IODeviceTree:arm/uart0) = %#x, want %#x", got, uart)
		}
		for _, none := range []string{"IODeviceTree:dcp0/", "IODeviceTree:nonesuch", "IODeviceTree:aliases", "IODeviceTree:/chosen@0", "IODeviceTree:/aliases@0"} {
			if got := entry(none); got != 0 {
				t.Errorf("fromPath(%q) = %#x, want 0", none, got)
			}
		}
		if got := getPath(dcp, dtPlane); got != "IODeviceTree:dcp0" {
			t.Errorf("getPath(dcp) = %q, want IODeviceTree:dcp0", got)
		}
		if got := getPath(nub, dtPlane); got != "IODeviceTree:dcp0/nub" {
			t.Errorf("getPath(nub) = %q, want IODeviceTree:dcp0/nub", got)
		}
		if got := getPath(uart, dtPlane); got != "IODeviceTree:arm/uart0" {
			t.Errorf("getPath(uart) = %q, want IODeviceTree:arm/uart0", got)
		}

		// Placeholder reg stops for both named (cpu0@0) and empty-base (/@0) lookups, while cpu1@1 matches.
		if cpu1 := entry("IODeviceTree:/cpus/@1"); cpu1 == 0 {
			t.Errorf("fromPath(/cpus/@1) = 0, want cpu1")
		}
		for _, stopPath := range []string{"IODeviceTree:/cpus/cpu0@0", "IODeviceTree:/cpus/@0"} {
			body := with(ioText(stopPath))
			req := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, 2809), body...)
			le.PutUint32(req[8:], main)
			p.write(msg, req)
			if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(req))); stopped == "" {
				t.Errorf("fromPath(%q) with placeholder reg did not stop", stopPath)
			}
		}

		// Kernel-only node keeps location from raw reg bytes; AAPL,unit-string is capped at 31 chars.
		secret := entry("IODeviceTree:/arm-io/secret")
		if got := loc(secret); got != "1234" {
			t.Errorf("kernel-only node location = %q, want 1234", got)
		}
		longUnit := entry("IODeviceTree:/arm-io/longunit")
		if got := loc(longUnit); got != strings.Repeat("A", 31) {
			t.Errorf("long AAPL,unit-string location = %q (len %d), want 31 A's", got, len(got))
		}
	})
}

func TestIOReaderBoundsAndMIGText(t *testing.T) {
	// ioReader.name (128B max) and ioReader.ioString (512B max).
	r := ioReader{data: ioText(strings.Repeat("a", ioNameMax-1))}
	if got := r.name(); r.failed || len(got) != ioNameMax-1 {
		t.Errorf("name(127): got len=%d failed=%v", len(got), r.failed)
	}
	for label, raw := range map[string][]byte{
		"cnt=0":       le32(0, 0),
		"cnt=129":     ioText(strings.Repeat("a", ioNameMax)),
		"missing NUL": append(le32(0, 4), []byte("abcd")...),
		"truncated":   append(le32(0, 8), []byte("abc\x00")...),
	} {
		r := ioReader{data: raw}
		if got := r.name(); !r.failed || got != "" {
			t.Errorf("name(%s): got %q failed=%v, want failed", label, got, r.failed)
		}
	}
	// Embedded NUL within [0:cnt) is accepted and stops at first NUL.
	r = ioReader{data: append(le32(0, 6), []byte("ab\x00cd\x00\x00\x00")...)}
	if got := r.name(); r.failed || got != "ab" {
		t.Errorf("name(embedded NUL): got %q failed=%v, want \"ab\"", got, r.failed)
	}
	// ioString accepts up to 511 chars + NUL and rejects 512 chars + NUL.
	r = ioReader{data: ioText(strings.Repeat("b", ioStringMax-1))}
	if got := r.ioString(); r.failed || len(got) != ioStringMax-1 {
		t.Errorf("ioString(511): got len=%d failed=%v", len(got), r.failed)
	}
	r = ioReader{data: ioText(strings.Repeat("b", ioStringMax))}
	if got := r.ioString(); !r.failed || got != "" {
		t.Errorf("ioString(512): got len=%d failed=%v, want failed", len(got), r.failed)
	}

	// migName clamps to 127 bytes + NUL and stops at embedded NUL; migString clamps to 511 + NUL.
	nm := migName(strings.Repeat("x", 200))
	if cnt := le.Uint32(nm.body[16:]); cnt != ioNameMax || nm.body[20+ioNameMax-1] != 0 {
		t.Errorf("migName clamp: cnt=%d last=%d, want %d/0", cnt, nm.body[20+ioNameMax-1], ioNameMax)
	}
	nmNul := migName("abc\x00def")
	if cnt := le.Uint32(nmNul.body[16:]); cnt != 4 || string(nmNul.body[20:23]) != "abc" {
		t.Errorf("migName embedded NUL: cnt=%d data=%q", cnt, nmNul.body[20:24])
	}
	ms := migString(strings.Repeat("y", 600))
	if cnt := le.Uint32(ms.body[16:]); cnt != ioStringMax || ms.body[20+ioStringMax-1] != 0 {
		t.Errorf("migString clamp: cnt=%d last=%d, want %d/0", cnt, ms.body[20+ioStringMax-1], ioStringMax)
	}

	// parseDeviceTree cuts e.name and AAPL,unit-string at the first NUL.
	dt := dtTestNode{
		properties: []string{"name", "device-tree\x00trailing\x00"},
		children: []dtTestNode{
			{properties: []string{"name", "dev\x00junk\x00", "AAPL,unit-string", "12\x0034\x00"}},
		},
	}
	tree, err := parseDeviceTree(dt.flatten(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tree.name != "device-tree" || tree.children[0].name != "dev" || tree.children[0].location != "12" {
		t.Errorf("embedded NUL in DT: root=%q child=%q loc=%q", tree.name, tree.children[0].name, tree.children[0].location)
	}
}

func TestParseDeviceTreeChosen(t *testing.T) {
	// /chosen's zeroed placeholders take the boot loader's values of the same length; one of
	// another length, or a value that is not a placeholder, is left as the tree has it.
	dt := dtTestNode{
		properties: []string{"name", "device-tree\x00"},
		children: []dtTestNode{{properties: []string{"name", "chosen\x00",
			"chip-id", string(make([]byte, 4)), "board-id", string(make([]byte, 4)), "unique-chip-id", string(make([]byte, 8)), "chip-revision", "\x11\x00\x00\x00"}}},
	}
	tree, err := parseDeviceTree(dt.flatten(), map[string][]byte{
		"chip-id": {0x20, 0x81, 0, 0}, "board-id": {0x0c, 0, 0}, "chip-revision": {0x12, 0, 0, 0}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	chosen := tree.children[0]
	if v, ok := property(chosen.properties, "chip-id"); !ok || !bytes.Equal(v, []byte{0x20, 0x81, 0, 0}) {
		t.Errorf("chip-id = %x (ok=%v)", v, ok)
	}
	for _, name := range []string{"board-id", "unique-chip-id"} {
		if v, ok := property(chosen.properties, name); ok {
			t.Errorf("%s = %x, want none", name, v)
		}
	}
	if v, _ := property(chosen.properties, "chip-revision"); !bytes.Equal(v, []byte{0x11, 0, 0, 0}) {
		t.Errorf("chip-revision = %x", v)
	}
}

// A placeholder's directive to the boot loader names the size of what fills it; zeros name none.
func TestDirectiveSize(t *testing.T) {
	for text, want := range map[string]int{
		"macaddr/wifiaddr,syscfg/WMac/6\x00": 6,
		"syscfg/SBVr/0x10,zeroes/0x10\x00":   16,
		"syscfg/rpcp\x00":                    -1,
		"macaddr/wifiaddr\x00":               -1,
		"syscfg/A/6,zeroes/8\x00":            -1,
		"\x00\x00\x00\x00":                   -1,
	} {
		if got := directiveSize([]byte(text)); got != want {
			t.Errorf("directiveSize(%q) = %d, want %d", text, got, want)
		}
	}
}
