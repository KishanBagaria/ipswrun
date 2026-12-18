package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
)

// The I/O Registry is the kernel's tree of the machine's hardware, which a process reads over the
// same port it searches for drivers on. What is here of it is what the restore image says of the
// device: its device tree, the tree the boot loader hands the kernel and the kernel shows as the
// plane IODeviceTree. Nothing a driver would add is here, as no driver is.
//
// The tree is as the image has it and not as the boot loader leaves it, so what the boot loader
// fills in is left out and not invented: a value the image marks as one to be filled, and a value
// that is all zeros, which is how the image holds the place of most of the others (limits.md has
// what that rule was measured against). Left out with them is everything
// only a running device has: its serial number, what is in its NVRAM, and the driver-replaced
// classes, locations and services that platform-expert or device kexts would attach.

const (
	dtPlane      = "IODeviceTree"
	servicePlane = "IOService"

	ioSerializeData = 0x0A

	ioRegistryRecursively = 1
	ioRegistryParents     = 2

	ioNameMax   = 128 // sizeof(io_name_t)
	ioStringMax = 512 // sizeof(io_string_t)

	ioReturnNoDevice = 0xE00002C0

	// kIORegistryIDReserved = (1ULL << 32) + 255 in XNU IORegistryEntry.cpp; Root is assigned
	// the first ID after it (0x100000100, measured on macOS 27.2.1).
	ioRegistryRootID = 1<<32 + 256

	// deviceClass is the class of the entry the device tree hangs from, which the kernel
	// itself makes of the tree, whatever the device. All other device-tree nodes are
	// allocated by XNU's IODeviceTreeAlloc as IOService instances (unregistered, unmatched)
	// until a platform-expert driver replaces them (measured on macOS 27.2.1 for chosen,
	// aliases, and memory).
	deviceClass  = "IOPlatformExpertDevice"
	serviceClass = "IOService"
	rootClass    = "IORegistryEntry"
)

var (
	deviceClasses  = []string{deviceClass, serviceClass, rootClass, "OSObject"}
	serviceClasses = []string{serviceClass, rootClass, "OSObject"}
	rootClasses    = []string{rootClass, "OSObject"}
	// The registry root is an IORegistryEntry. IOService's memory and
	// interrupt properties belong to devices below it (see regroot.c).
	// Session and DriverKit properties require their respective providers.
	rootAbsent = []string{
		"IOClassNameOverride", "IOConsoleUsers", "IOConsoleLocked", "IOUserClasses",
		"IODeviceMemory", "IOInterruptControllers", "IOInterruptSpecifiers",
	}
)

type (
	ioNumber32 int32
	ioProp     struct {
		name string
		val  any
	}
	ioDict []ioProp
)

// ioEntry is an entry of the registry: its root, or a node of the device tree.
type ioEntry struct {
	id                  uint64 // unique 64-bit registry entry ID (0x100000100 for Root)
	name                string // as the device tree names it
	location            string // unit address from AAPL,unit-string or reg (IODeviceTreeSupport.cpp)
	placeholderLocation bool   // true if AAPL,unit-string or reg was omitted as a boot-loader placeholder
	properties          []ioProperty
	loaded              []ioProperty // what the boot loader hands the kernel: placeholders filled or left out
	children            []*ioEntry
	parent              *ioEntry
	root                bool  // the registry's root, which the device tree hangs from
	kernelOnly          bool  // the kernel keeps what it holds from processes
	port                *port // what processes hold it by, once one has
	iterRefs            int   // live iterators currently holding a reference to this entry
}

type ioProperty struct {
	name  string
	value []byte
	text  bool // a string the kernel made (OSString), not data the tree has (OSData)
}

// any is a property as the kernel holds it: a string, or data.
func (p ioProperty) any() any {
	if p.text {
		return string(p.value)
	}
	return p.value
}

// propertyValue is a property of e as the kernel holds it.
func (e *ioEntry) propertyValue(name string) (any, bool) {
	for _, property := range e.properties {
		if property.name == name {
			return property.any(), true
		}
	}
	return nil, false
}

func (*ioEntry) released() {}

// parseDeviceTree reads a flattened device tree: for each node its properties, each a name of 32
// bytes, a length and the value, and then its children. A placeholder of /chosen that chosen has
// a value of the same length for is given that value, as the boot loader would, and one of the
// device's own that device has a value for is given it, whatever its length: the boot loader
// fills those from the device's system configuration (a serial number's 29 bytes of the tree are
// 32 on a Mac).
func parseDeviceTree(data []byte, chosen, device map[string][]byte) (*ioEntry, error) {
	bad := errors.New("the device tree is cut short")
	at := 0
	var platformNameLen int
	var node func(depth int) (*ioEntry, error)
	node = func(depth int) (*ioEntry, error) {
		if at+8 > len(data) || depth > 64 {
			return nil, bad
		}
		properties, children := le.Uint32(data[at:]), le.Uint32(data[at+4:])
		at += 8
		e := &ioEntry{}
		type rawProp struct {
			name        string
			value       []byte
			placeholder bool
		}
		rawProps := make([]rawProp, 0, properties)
		for range properties {
			if at+36 > len(data) {
				return nil, bad
			}
			name, _, _ := strings.Cut(string(data[at:at+32]), "\x00")
			word := le.Uint32(data[at+32:])
			length := int(word & 0x7FFFFFFF)
			at += 36
			if length > len(data)-at {
				return nil, bad
			}
			value := data[at : at+length]
			at += int(align(uint64(length), 4))
			switch {
			case name == "name":
				e.name, _, _ = strings.Cut(string(value), "\x00")
			case name == "kernel-only":
				e.kernelOnly = true
			}
			// To be filled in by the boot loader, or holding the place of what it fills in.
			placeholder := word>>31 != 0 || len(value) > 0 && !slices.ContainsFunc(value, func(b byte) bool { return b != 0 })
			if placeholder && depth == 0 && name == "platform-name" && word>>31 == 0 {
				platformNameLen = length
			}
			rawProps = append(rawProps, rawProp{name, value, placeholder})
		}
		if depth == 0 {
			for i, rp := range rawProps {
				if v, ok := device[rp.name]; ok && rp.placeholder {
					rawProps[i] = rawProp{rp.name, v, false}
				}
			}
		}
		if depth == 1 && e.name == "chosen" {
			for i, rp := range rawProps {
				switch v, ok := chosen[rp.name]; {
				case ok && rp.placeholder && v == nil: // zeros that the boot loader leaves as they are
					rawProps[i].placeholder = false
				case ok && rp.placeholder && (len(v) == len(rp.value) || len(v) == directiveSize(rp.value)):
					rawProps[i] = rawProp{rp.name, v, false}
				}
			}
		}
		// A processor's number (reg, and cpu-id with it) is the tree's own, the first's zero
		// (cpu0@0, measured on a Mac and in a virtual machine), and is not the boot loader's to fill.
		if slices.ContainsFunc(rawProps, func(rp rawProp) bool { return rp.name == "device_type" && string(rp.value) == "cpu\x00" }) {
			for i, rp := range rawProps {
				if (rp.name == "reg" || rp.name == "cpu-id") && rp.placeholder && !slices.ContainsFunc(rp.value, func(b byte) bool { return b != 0 }) {
					rawProps[i].placeholder = false
				}
			}
		}
		// Derive the device-tree location from raw bytes before kernel-only masking, matching XNU
		// IODeviceTreeSupport.cpp MakeReferenceTable: AAPL,unit-string (capped at 31 chars, and
		// removed from the property table) takes precedence over the first 32-bit LE cell of reg
		// formatted in uppercase hex. Track placeholderLocation when the location property itself
		// was omitted as a boot-loader placeholder so fromPath only stops for those nodes.
		hasUnit := false
		for _, rp := range rawProps {
			if rp.name == "AAPL,unit-string" {
				hasUnit = true
				e.placeholderLocation = rp.placeholder
				if !rp.placeholder {
					raw := rp.value
					if len(raw) > 31 {
						raw = raw[:31]
					}
					e.location, _, _ = strings.Cut(string(raw), "\x00")
				} else {
					e.location = ""
				}
				if !rp.placeholder {
					e.loaded = append(e.loaded, ioProperty{name: rp.name, value: rp.value})
				}
				continue
			}
			if !hasUnit && rp.name == "reg" && len(rp.value) >= 4 {
				if rp.placeholder {
					e.placeholderLocation = true
					e.location = ""
				} else {
					e.placeholderLocation = false
					e.location = fmt.Sprintf("%X", le.Uint32(rp.value))
				}
			}
			if !rp.placeholder {
				e.loaded = append(e.loaded, ioProperty{name: rp.name, value: rp.value})
			}
			if e.kernelOnly {
				// On a release kernel, IODeviceTreeSupport marks every OSData of a kernel-only node
				// non-serializable, so userland sees 0-byte OSData for every property (including
				// placeholders filled by the boot loader) on both 2888/2889 and 2812 (measured on macOS 27.2.1).
				e.properties = append(e.properties, ioProperty{name: rp.name})
			} else if !rp.placeholder {
				e.properties = append(e.properties, ioProperty{name: rp.name, value: rp.value})
			}
		}
		for range children {
			child, err := node(depth + 1)
			if err != nil {
				return nil, err
			}
			child.parent = e
			e.children = append(e.children, child)
		}
		return e, nil
	}
	tree, err := node(0)
	if err != nil {
		return nil, err
	}
	if at > len(data) {
		return nil, bad
	}
	// The boot loader fills /device-tree's platform-name (32 NUL-padded bytes, e.g. "t6031\0..."
	// measured on Mac15,9) from the SoC, which the device tree itself names in /arm-io's compatible
	// string ("arm-io,t6031", "arm-io,t8120", "arm-io,t8103").
	if platformNameLen > 0 {
		if _, exists := property(tree.properties, "platform-name"); !exists {
			if i := slices.IndexFunc(tree.children, func(c *ioEntry) bool { return c.name == "arm-io" }); i >= 0 {
				if compat, ok := property(tree.children[i].properties, "compatible"); ok {
					first, _, _ := strings.Cut(string(compat), "\x00")
					if plat, ok := strings.CutPrefix(first, "arm-io,"); ok && plat != "" && len(plat) < platformNameLen {
						buf := make([]byte, platformNameLen)
						copy(buf, plat)
						tree.properties = append(tree.properties, ioProperty{name: "platform-name", value: buf})
						tree.loaded = append(tree.loaded, ioProperty{name: "platform-name", value: buf})
					}
				}
			}
		}
	}
	return tree, nil
}

// flatten is the device tree as the boot loader hands it to the kernel, in the form
// parseDeviceTree reads: each node's properties as loaded, then its children.
func (e *ioEntry) flatten() []byte {
	var out []byte
	var node func(*ioEntry)
	node = func(e *ioEntry) {
		out = append(out, le32(uint32(len(e.loaded)), uint32(len(e.children)))...)
		for _, p := range e.loaded {
			var name [32]byte
			copy(name[:31], p.name)
			out = append(out, name[:]...)
			out = append(out, le32(uint32(len(p.value)))...)
			out = append(out, p.value...)
			out = append(out, make([]byte, align(uint64(len(p.value)), 4)-uint64(len(p.value)))...)
		}
		for _, c := range e.children {
			node(c)
		}
	}
	node(e)
	return out
}

// directiveSize is the size of the value a placeholder's directive to the boot loader names: of
// its sources, the ones that name a size (syscfg/WMac/6 of macaddr/wifiaddr,syscfg/WMac/6, a
// network address of 6 bytes) all name the same. It is -1 if the placeholder holds none.
func directiveSize(value []byte) int {
	text, ok := strings.CutSuffix(string(value), "\x00")
	if !ok || !strings.Contains(text, "/") {
		return -1
	}
	size := -1
	for _, source := range strings.Split(text, ",") {
		n, err := strconv.ParseUint(source[strings.LastIndex(source, "/")+1:], 0, 16)
		if err != nil {
			continue // names no size (macaddr/wifiaddr)
		}
		if size >= 0 && int(n) != size {
			return -1
		}
		size = int(n)
	}
	return size
}

// bootValues are what the boot loader puts in /chosen that the emulator knows: the chip and board
// the restore image's manifest names for the device, as 32-bit little-endian words (a Mac15,9's
// chip-id <31600000> and board-id <46000000>, measured on macOS 27.2.1, are its manifest's
// ApChipID and ApBoardID). A device's ECID is its own and is known to no restore image; an
// iOS-family device, whose FairPlay will not answer adid without one, is given a made-up one.
func (m *Machine) bootValues() map[string][]byte {
	values := map[string][]byte{}
	if m.cfg.ChipBoard != nil {
		chip, board, err := m.cfg.ChipBoard()
		if err != nil {
			stopf("the device tree's chip and board are the restore image's: %v", err)
		}
		if chip != 0 {
			values["chip-id"] = le32(chip)
		}
		if board != 0 {
			values["board-id"] = le32(board)
		}
	}
	embedded := m.cfg.Cache != nil && m.cfg.Cache.Platform.Embedded()
	if id := m.cfg.Identity; id != nil {
		values["unique-chip-id"] = le64(id.ECID)
		maps.Copy(values, id.MACs) // each where the device's tree holds a place for it
	} else if embedded {
		values["unique-chip-id"] = le64(madeUpECID)
	}
	if !embedded {
		// Which system was started when it is not the usual one (the recovery system's name):
		// the image's zeros on a Mac started as usual, as measured on a Mac and in a virtual
		// machine (macOS 27.2). Not measured on an iPhone, where it stays left out.
		values["osenvironment"] = nil
	} else {
		// What AMFI asks as it starts, and panics without: whether nothing but Apple's code may run.
		// limit(unmeasured): amfi-only-platform-code is the image's zeros, as a Mac's amfi- values are on 27.3; an iPhone with it set would run no app of anyone else's.
		values["amfi-only-platform-code"] = nil
	}
	if nv, ok := m.nvramBanks(); ok {
		values["nvram-bank-size"] = le32(nv.size)
		values["nvram-bank-count"] = le32(nv.count)
	}
	return values
}

// madeUpECID is no device's.
const madeUpECID = 0x001e2a3c4d5e0f00

// nextRegistryID allocates the next 64-bit IORegistryEntry ID after Root's 0x100000100.
func (m *Machine) nextRegistryID() uint64 {
	if m.ioLastID == 0 {
		m.ioLastID = ioRegistryRootID
	}
	m.ioLastID++
	return m.ioLastID
}

func (m *Machine) powerRegistryID() uint64 {
	if m.ioPowerID == 0 {
		m.ioPowerID = m.nextRegistryID()
	}
	return m.ioPowerID
}

func (m *Machine) kextRegistryID(class string) uint64 {
	if m.ioKextIDs == nil {
		m.ioKextIDs = map[string]uint64{}
	}
	if id := m.ioKextIDs[class]; id != 0 {
		return id
	}
	id := m.nextRegistryID()
	m.ioKextIDs[class] = id
	return id
}

func (m *Machine) driverRegistryID(index int) uint64 {
	if index < 0 || index >= len(m.cfg.Drivers) {
		return m.nextRegistryID()
	}
	if len(m.ioDriverIDs) < len(m.cfg.Drivers) {
		m.ioDriverIDs = slices.Grow(m.ioDriverIDs, len(m.cfg.Drivers)-len(m.ioDriverIDs))
		m.ioDriverIDs = m.ioDriverIDs[:len(m.cfg.Drivers)]
	}
	if m.ioDriverIDs[index] == 0 {
		m.ioDriverIDs[index] = m.nextRegistryID()
	}
	return m.ioDriverIDs[index]
}

// registry is the root of the I/O Registry, with the device tree under it; nil on a machine that
// was given no device tree. A tree that cannot be read stops the run.
func (m *Machine) registry() *ioEntry {
	if m.ioRoot != nil || m.cfg.DeviceTree == nil {
		return m.ioRoot
	}
	data, err := m.cfg.DeviceTree()
	if err != nil {
		stopf("the I/O Registry is the device's tree, which could not be read: %v", err)
	}
	tree, err := parseDeviceTree(data, m.bootValues(), m.identityValues())
	if err != nil {
		stopf("the I/O Registry is the device's tree: %v", err)
	}
	m.chooseIdentity(tree)
	m.handNVRAM(tree)
	m.markBootProcessor(tree)
	m.nameVirtualChip(tree)
	tree.properties = append(tree.properties, platformProperties(tree)...)
	m.ioRoot = &ioEntry{id: ioRegistryRootID, name: "Root", root: true, children: []*ioEntry{tree}}
	tree.parent = m.ioRoot
	// XNU hands out entry IDs at the first attachToParent: IODeviceTreeAlloc attaches every DT
	// child in DFS pre-order first (so /chosen gets 0x100000101), while dtTop is not attached
	// until IOPlatformExpertDevice::init(old, plane) runs after the tree is built (measured on
	// macOS 27.2.1).
	var assignIDs func(*ioEntry)
	assignIDs = func(e *ioEntry) {
		e.id = m.nextRegistryID()
		for _, child := range e.children {
			assignIDs(child)
		}
	}
	for _, child := range tree.children {
		assignIDs(child)
	}
	tree.id = m.nextRegistryID()
	return m.ioRoot
}

// nameVirtualChip gives a virtual Mac's /product the name of its chip, product-soc-name, which the
// restore image's tree does not hold and the virtual machine's host gives it: the host's own chip
// as the host's kernel names it, and "(Virtual)" (a virtual machine on an Apple M3 Max says "Apple
// M3 Max (Virtual)", measured on macOS 27.2). The kernel takes machdep.cpu.brand_string from it
// (bsd/dev/arm64/sysctl.c), which About This Mac shows as the chip. A host that does not name its
// chip gives none.
// limit(unmeasured): a virtual Mac's chip name is measured on one host, an M3 Max.
func (m *Machine) nameVirtualChip(device *ioEntry) {
	product := device.child("product")
	if product == nil || !strings.HasPrefix(m.cfg.OS["model"], "VirtualMac") {
		return
	}
	if _, ok := property(product.loaded, "product-soc-name"); ok {
		return
	}
	name := virtualChipName(hostChipName())
	if name == "" {
		return
	}
	value := []byte(name + "\x00")
	product.loaded = append(product.loaded, ioProperty{name: "product-soc-name", value: value})
	product.properties = append(product.properties, ioProperty{name: "product-soc-name", value: value})
}

// virtualChipName is the chip a virtual Mac on a host of the given chip says it has, or "" for
// none. A host that is itself a virtual Mac ("Apple M3 Max (Virtual)") gives none: a virtual Mac
// cannot run a virtual Mac (kern.hv_support is 0 in one, macOS 27.2, measured), so no real one
// says what it would be.
func virtualChipName(host string) string {
	if host == "" || strings.HasSuffix(host, " (Virtual)") {
		return ""
	}
	return host + " (Virtual)"
}

// bootProcessor is the index in /cpus of the processor a device's boot loader starts the kernel
// on, measured on each (macOS 27.3).
var bootProcessor = map[string]int{"Mac15,9": 4}

// markBootProcessor says in the tree which processor the kernel starts on, as the boot loader
// does: its state is running, and the rest are as the image has them, waiting.
// limit(unmeasured): a device not in bootProcessor is taken to start on its first processor, which only the kernel is told.
func (m *Machine) markBootProcessor(device *ioEntry) {
	cpus := device.child("cpus")
	if cpus == nil {
		return
	}
	for _, cpu := range cpus.children {
		if state, _ := property(cpu.loaded, "state"); string(state) == "running\x00" {
			return
		}
	}
	index, measured := bootProcessor[m.cfg.OS["model"]]
	if index >= len(cpus.children) {
		return
	}
	cpus.children[index].setBootProperty("state", []byte("running\x00"), measured)
}

// device is the entry the device tree hangs from: the device itself. Nil with no registry.
func (m *Machine) device() *ioEntry {
	if root := m.registry(); root != nil {
		return root.children[0]
	}
	return nil
}

// isDevice says whether e is the device itself.
func (e *ioEntry) isDevice() bool { return e.parent != nil && e.parent.root }

// found is a reply that hands over a right to an entry, the same port each time: two rights to
// one entry are one name in a process.
func (e *ioEntry) found(p *Process) migReply {
	if e.port == nil || e.port.dead {
		e.port = &port{m: p.m, object: e}
	}
	return migPort(p.sendRight(e.port))
}

// migEntry is a reply that hands over a right to an entry, or no port for none.
func (p *Process) migEntry(e *ioEntry) migReply {
	if e == nil {
		return migPort(0)
	}
	return e.found(p)
}

// property is the value of the one of some properties that has a name.
func property(properties []ioProperty, name string) ([]byte, bool) {
	for _, property := range properties {
		if property.name == name {
			return property.value, true
		}
	}
	return nil, false
}

// inPlane are the entries next to e in a plane: its children, or its parents. The device tree's
// plane is all of it. In the plane of services there is the root and the device itself, and no
// service under it, as no driver is here; no other plane exists.
func (e *ioEntry) inPlane(plane string, parents bool) []*ioEntry {
	if plane != dtPlane && (plane != servicePlane || !e.root && !e.isDevice()) {
		return nil
	}
	if parents {
		if e.parent == nil {
			return nil
		}
		return []*ioEntry{e.parent}
	}
	if plane == servicePlane && !e.root {
		return nil
	}
	return e.children
}

// isPlane says whether there is a plane of that name: the device tree's, and that of services.
func isPlane(plane string) bool { return plane == dtPlane || plane == servicePlane }

// knownPlane says whether what the registry holds of a plane is the same as a device's: of the device
// tree's it is, and of any other it is for the root and the device, which have no more here than
// each other.
func (p *Process) knownPlane(e *ioEntry, plane, what string) bool {
	if plane == dtPlane || e.root || (e.isDevice() && plane == servicePlane) {
		return true
	}
	return !p.unimplemented("I/O Registry "+what+" in the plane "+plane, nil)
}

// strtouqHex parses a leading base-16 unsigned 64-bit integer the way XNU/BSD strtouq(..., 16)
// does: skips ASCII whitespace, takes an optional '+' or '-' (negating mod 2^64), optional 0x/0X
// prefix when followed by at least one hex digit, and saturates to MaxUint64 on overflow. Returns
// (value, bytesConsumed); if no hex digits were found, bytesConsumed is 0.
func strtouqHex(s string) (uint64, int) {
	hexDigit := func(b byte) (uint64, bool) {
		switch {
		case b >= '0' && b <= '9':
			return uint64(b - '0'), true
		case b >= 'a' && b <= 'f':
			return uint64(b-'a') + 10, true
		case b >= 'A' && b <= 'F':
			return uint64(b-'A') + 10, true
		default:
			return 0, false
		}
	}
	i := 0
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\n', '\v', '\f', '\r':
			i++
		default:
			goto sign
		}
	}
sign:
	neg := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	if i+2 < len(s) && s[i] == '0' && (s[i+1] == 'x' || s[i+1] == 'X') {
		if _, ok := hexDigit(s[i+2]); ok {
			i += 2
		}
	}
	var acc uint64
	any := 0
	for i < len(s) {
		d, ok := hexDigit(s[i])
		if !ok {
			break
		}
		i++
		if any < 0 {
			continue
		}
		if acc > (math.MaxUint64-d)/16 {
			any = -1
			acc = math.MaxUint64
		} else {
			any = 1
			acc = acc*16 + d
		}
	}
	if any == 0 {
		return 0, 0
	}
	if any < 0 {
		return math.MaxUint64, i
	}
	if neg {
		acc = -acc
	}
	return acc, i
}

// matchPathLocation ports XNU's IORegistryEntry::matchPathLocation (iokit/Kernel/IORegistryEntry.cpp):
// parses comma- or colon-separated hex cells via strtouq(..., 16) with implicit trailing 0 cells,
// breaking on separator mismatches or trailing non-separator characters.
func matchPathLocation(entryLoc, want string) bool {
	if entryLoc == "" || want == "" {
		return false
	}
	cmp, loc := want, entryLoc
	lastPathChar, lastLocChar := cmp[0], loc[0]
	for {
		var num1, num2 uint64
		if lastPathChar != 0 {
			var n int
			num1, n = strtouqHex(cmp)
			if n < len(cmp) {
				lastPathChar = cmp[n]
				cmp = cmp[n+1:]
			} else {
				lastPathChar = 0
				cmp = ""
			}
		}
		if lastLocChar != 0 {
			var n int
			num2, n = strtouqHex(loc)
			if n < len(loc) {
				lastLocChar = loc[n]
				loc = loc[n+1:]
			} else {
				lastLocChar = 0
				loc = ""
			}
		}
		if num1 != num2 {
			return false
		}
		if lastPathChar == 0 && lastLocChar == 0 {
			return true
		}
		if lastPathChar != ',' && lastPathChar != ':' {
			// In XNU, matchPathLocation returns cmp-1 and fromPath rejects any remaining byte
			// other than '\0', '/', or ':'. Since fromPath splits on '/' and ':' is handled above,
			// any other nonzero character here fails the match.
			if lastPathChar != 0 {
				return false
			}
		}
		if lastPathChar != 0 && lastLocChar != 0 && lastPathChar != lastLocChar {
			return false
		}
	}
}

// rootEntry walks up to the registry root from any entry.
func (e *ioEntry) rootEntry() *ioEntry {
	cur := e
	for cur != nil && !cur.root {
		cur = cur.parent
	}
	return cur
}

// resolvePath resolves rest inside plane starting from root. When p != nil, a missing @location
// on a candidate entry whose reg/AAPL,unit-string was omitted as a boot-loader placeholder stops
// via p.unimplemented; when p == nil (internal alias lookups), it returns nil without stopping.
func resolvePath(p *Process, root *ioEntry, plane, rest, fullPath string, depth int) *ioEntry {
	if root == nil || len(root.children) == 0 || !isPlane(plane) || rest == "" || depth > 8 {
		return nil
	}
	var e *ioEntry
	var tail string
	if strings.HasPrefix(rest, "/") {
		e = root.children[0]
		if rest == "/" {
			return e
		}
		tail = rest[1:]
	} else {
		// XNU IORegistryEntry::dealiasPath: look up leading alias token (up to '/' or ':') in /aliases.
		end := strings.IndexAny(rest, "/:")
		aliasName := rest
		after := ""
		if end >= 0 {
			aliasName = rest[:end]
			after = rest[end:]
		}
		aliases := resolvePath(nil, root, plane, "/aliases", "", depth+1)
		if aliases == nil {
			return nil
		}
		val, ok := property(aliases.properties, aliasName)
		if !ok {
			return nil
		}
		target, _, _ := strings.Cut(string(val), "\x00")
		e = resolvePath(p, root, plane, target, fullPath, depth+1)
		if e == nil {
			return nil
		}
		if after == "" {
			return e
		}
		if !strings.HasPrefix(after, "/") {
			return nil
		}
		tail = after[1:]
	}
	for _, name := range strings.Split(tail, "/") {
		if name == "" {
			return nil
		}
		below := e.inPlane(plane, false)
		var at int
		if base, loc, hasLoc := strings.Cut(name, "@"); hasLoc {
			if loc == "" {
				return nil
			}
			at = slices.IndexFunc(below, func(c *ioEntry) bool {
				return (base == "" || c.name == base) && matchPathLocation(c.location, loc)
			})
			if at < 0 && p != nil && slices.ContainsFunc(below, func(c *ioEntry) bool {
				return (base == "" || c.name == base) && c.placeholderLocation
			}) {
				// A candidate node's reg / AAPL,unit-string was omitted as a boot-loader placeholder.
				p.unimplemented("I/O Registry path with a location, "+fullPath, nil)
				return nil
			}
		} else {
			at = slices.IndexFunc(below, func(c *ioEntry) bool { return c.name == name })
		}
		if at < 0 {
			return nil
		}
		e = below[at]
	}
	return e
}

// fromPath is the entry a path names: a plane, a colon, and either a slash-rooted path or an
// alias from /aliases in that plane. Nil if there is none.
func (p *Process) fromPath(root *ioEntry, path string) *ioEntry {
	plane, rest, ok := strings.Cut(path, ":")
	if !ok || !isPlane(plane) {
		return nil
	}
	return resolvePath(p, root, plane, rest, path, 0)
}

// hasAlias returns the shortest /aliases key in plane that resolves to e, matching XNU's
// IORegistryEntry::hasAlias (iokit/Kernel/IORegistryEntry.cpp).
func (e *ioEntry) hasAlias(plane string) string {
	root := e.rootEntry()
	if root == nil {
		return ""
	}
	aliases := resolvePath(nil, root, plane, "/aliases", "", 0)
	if aliases == nil {
		return ""
	}
	best := ""
	for _, prop := range aliases.properties {
		target, _, _ := strings.Cut(string(prop.value), "\x00")
		if resolvePath(nil, root, plane, target, "", 1) == e {
			if best == "" || len(prop.name) < len(best) {
				best = prop.name
			}
		}
	}
	return best
}

// registryRequest answers what is asked of the registry as a whole, over the port searches are
// sent to; false for a request that is not one of these, or on a machine with no device tree.
func (p *Process) registryRequest(id uint32, body []byte) (migReply, bool) {
	if id != 2809 && id != 2827 && id != 2806 {
		return migReply{}, false
	}
	root := p.m.registry() // read only now that it is asked for
	if root == nil {
		return migReply{}, false
	}
	r := ioReader{data: body, at: 32}
	switch id {
	case 2809: // io_registry_entry_from_path
		path := r.ioString()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if path == powerPath || path == powerServicePath { // the kernel's own service for power (power.go)
			p.note("  I/O Registry entry at %s: found true", path)
			return powerRoot{}.found(p), true
		}
		if path == powerPlaneRootPath { // the root of the plane of power (kext_identity.go)
			p.note("  I/O Registry entry at %s: found true", path)
			return powerPlaneRoot{}.found(p), true
		}
		e := p.fromPath(root, path)
		if e == nil && p.m.kext != nil {
			if s, ok := p.m.kext.serviceAtPath(p, path); ok {
				p.note("  I/O Registry entry at %s: the kexts' %s", path, s.class)
				return s.found(p), true
			}
		}
		p.note("  I/O Registry entry at %s: found %t", path, e != nil)
		return p.migEntry(e), true
	case 2827: // io_registry_get_root_entry
		return p.migEntry(root), true
	case 2806: // io_registry_create_iterator
		plane := r.name()
		options := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return p.registryIterator(root, plane, options), true
	}
	return migReply{}, false
}

// registryIterator is a reply with an iterator over a plane from an entry.
func (p *Process) registryIterator(from *ioEntry, plane string, options uint32) migReply {
	if !isPlane(plane) {
		return migCode(ioReturnBadArgument)
	}
	return p.migObject(newWalk(from, plane, options))
}

// deviceName is the board name XNU gives IOPlatformExpertDevice outside IODeviceTree:
// the first string of its compatible property.
func (e *ioEntry) deviceName() string {
	compatible, _ := property(e.properties, "compatible")
	name, _, _ := strings.Cut(string(compatible), "\x00")
	return name
}

// pathInPlane builds the registry path of e in plane (matching XNU IORegistryEntry::getPath,
// including /aliases shortening on the entry itself or any ancestor, measured on macOS 27.2.1).
func (e *ioEntry) pathInPlane(plane string) (string, bool) {
	if e.root || !isPlane(plane) {
		return "", false
	}
	if plane == servicePlane {
		if e.isDevice() {
			return servicePlane + ":/", true
		}
		return "", false
	}
	if alias := e.hasAlias(plane); alias != "" {
		path := plane + ":" + alias
		if len(path) >= ioStringMax {
			return "", false
		}
		return path, true
	}
	if e.isDevice() {
		return dtPlane + ":/", true
	}
	var chain []*ioEntry
	for cur := e; cur != nil && !cur.isDevice() && !cur.root; cur = cur.parent {
		chain = append(chain, cur)
	}
	slices.Reverse(chain)
	path := plane + ":"
	for _, cur := range chain {
		if alias := cur.hasAlias(plane); alias != "" {
			path = plane + ":" + alias
			continue
		}
		path += "/" + cur.name
		if cur.location != "" {
			path += "@" + cur.location
		}
	}
	if len(path) >= ioStringMax { // io_string_t is 512 bytes (511 chars + NUL); matches XNU is_io_registry_entry_get_path
		return "", false
	}
	return path, true
}

// retainCount returns e's kernel retain count derived from modeled XNU references:
// parent child-set link(s), children's parent-set links, the Mach object port (+1),
// the in-flight iokit_lookup_object_port reference (+1), and live iterators referencing e.
func (e *ioEntry) retainCount() uint32 {
	var n int
	switch {
	case e.root:
		// gRegistryRoot static ref (1) + device-tree attached in IODeviceTree and IOService (2 per child).
		n = 1 + 2*len(e.children)
	case e.isDevice():
		// Root's child-sets in IODeviceTree and IOService (2) + DT children's parent-sets.
		n = 2 + len(e.children)
	default:
		// Parent's child-set in IODeviceTree (1) + DT children's parent-sets.
		n = 1 + len(e.children)
	}
	return uint32(n + 2 + e.iterRefs)
}

func (e *ioEntry) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	if e.root {
		switch id {
		case 2800: // io_object_get_class
			return migName(rootClass), true
		case 2801: // io_object_conforms_to
			class := r.name()
			if r.failed {
				return migCode(migBadArguments), true
			}
			return migData(le32(uint32(truth(slices.Contains(rootClasses, class))))), true
		case 2856, 2869: // io_service_get_state, io_service_add_interest_notification_64: Root is an IORegistryEntry, not an IOService (measured)
			return migCode(ioReturnBadArgument), true
		}
	}
	if e.isDevice() {
		switch id {
		case 2810: // io_registry_entry_get_name: for its board, the first thing its tree says it is
			name := e.deviceName()
			if name == "" {
				return migReply{}, false
			}
			return migName(name), true
		case 2800: // io_object_get_class
			return migName(deviceClass), true
		case 2801: // io_object_conforms_to
			class := r.name()
			if r.failed {
				return migCode(migBadArguments), true
			}
			conforms := uint32(0)
			if slices.Contains(deviceClasses, class) {
				conforms = 1
			}
			return migData(le32(conforms)), true
		case 2856: // io_service_get_state: IOPlatformExpertDevice is registered by the kernel (measured on macOS 27.2.1)
			return migServiceState(ioServiceStateReady), true
		}
	}
	switch id {
	case 2816: // io_service_close requires a connection, not a service
		return migCode(ioReturnBadArgument), true
	case 2869: // io_service_add_interest_notification_64
		return p.serviceInterest(body, serviceInterests)
	case 2800: // io_object_get_class: DT nodes are allocated by IODeviceTreeAlloc as IOService (measured on macOS 27.2.1)
		return migName(serviceClass), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migData(le32(uint32(truth(slices.Contains(serviceClasses, class))))), true
	case 2810: // io_registry_entry_get_name
		return migName(e.name), true
	case 2826: // io_registry_entry_get_path
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		path, ok := e.pathInPlane(plane)
		if !ok {
			return migCode(ioReturnBadArgument), true
		}
		return migString(path), true
	case 2828: // io_registry_entry_set_properties
		data, ok, code := p.readSetProperties(body)
		if !ok {
			return migCode(code), true
		}
		val, isDict, parsed := ioUnserialize(data)
		p.note("  I/O Registry set properties on %s: parsed=%t isDict=%t val=%v", e.name, parsed, isDict, val)
		if !parsed {
			return migData(le32(ioReturnBadArgument)), true
		}
		if e.parent != nil && e.parent.isDevice() && e.name == "options" {
			return p.setNVRAMProperties(e, val, isDict), true
		}
		// Root (IORegistryEntry::setProperties), IOPlatformExpertDevice::setProperties, and
		// unmatched device-tree IOService nodes return kIOReturnUnsupported (XNU IORegistryEntry.cpp:584,
		// IOPlatformExpert.cpp:2122).
		return migData(le32(ioReturnUnsupported)), true
	case 2830: // io_object_get_retain_count
		return migData(le32(e.retainCount())), true
	case 2843: // io_registry_entry_get_name_in_plane
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if e.isDevice() && plane != dtPlane {
			name := e.deviceName()
			if name == "" {
				return migReply{}, false
			}
			return migName(name), true
		}
		return migName(e.name), true
	case 2854: // io_registry_entry_get_location_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if e.location == "" {
			return migCode(ioReturnNotFound), true
		}
		return migName(e.location), true
	case 2856: // io_service_get_state: unmatched IODeviceTreeAlloc IOService nodes have state 0 (!registered, !matched, active; measured on macOS 27.2.1)
		return migServiceState(0), true
	case 2871: // io_registry_entry_get_registry_entry_id
		return migData(le64(e.id)), true
	case 2829: // io_registry_entry_in_plane (measured on macOS 27.2.1: Root is 0, unknown plane falls back to inPlane(NULL))
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		var in bool
		switch {
		case e.root:
			in = false
		case plane == dtPlane:
			in = true
		case plane == servicePlane:
			in = e.isDevice()
		case plane == powerPlane:
			in = false
		default:
			in = true
		}
		return migData(le32(uint32(truth(in)))), true
	case 2812: // io_registry_entry_get_property_bytes
		name := r.name()
		room := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if e.root {
			val, found, known := p.rootProperty(name)
			p.note("  I/O Registry property bytes %s of Root: found %t", name, found)
			if !known {
				p.unimplemented("I/O Registry property "+name+" of Root", nil)
				return migCode(ioReturnNoResources), true
			}
			if !found {
				return migCode(ioReturnNoResources), true
			}
			return migPropertyBytes(val, room), true
		}
		raw, found := e.propertyValue(name)
		p.note("  I/O Registry property bytes %s of %s: found %t", name, e.name, found)
		if !found {
			return migCode(ioReturnNoResources), true
		}
		return migPropertyBytes(raw, room), true
	case 2813, 2814: // io_registry_entry_get_child_iterator, io_registry_entry_get_parent_iterator
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if !isPlane(plane) {
			return migPort(0), true
		}
		if !p.knownPlane(e, plane, "entries") {
			return migReply{}, false
		}
		var next []ioFound
		for _, entry := range e.inPlane(plane, id == 2814) {
			next = append(next, entry)
		}
		return p.migObject(newIOIterator(p.m, next)), true
	case 2833: // io_registry_entry_create_iterator
		plane := r.name()
		options := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if !p.knownPlane(e, plane, "entries") {
			return migReply{}, false
		}
		return p.registryIterator(e, plane, options), true
	case 2889: // io_registry_entry_get_property_bin_buf
		plane, name := r.name(), r.name()
		options := r.u32()
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		value, found := e.search(p, plane, name, options)
		p.note("  I/O Registry property %s of %s: found %t", name, e.name, found)
		if !found {
			return migCode(ioReturnNotFound), true
		}
		return p.migSerialized(append(le32(ioSerializeMagic), serializeIOVal(value, true)...), buf, room), true
	case 2888: // io_registry_entry_get_properties_bin_buf
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if e.root {
			return p.migSerialized(serializeIODict(p.rootProperties()), buf, room), true
		}
		properties := e.properties
		out := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|uint32(len(properties)))
		for i, property := range properties {
			out = append(out, le32(ioSymbolType<<24|uint32(len(property.name)+1))...)
			out = xpcPadded(append(out, str(property.name)...))
			out = append(out, serializeIOVal(property.any(), i == len(properties)-1)...)
		}
		return p.migSerialized(out, buf, room), true
	}
	return migReply{}, false
}

// setNVRAMProperties implements IODTNVRAM::setProperties on IODeviceTree:/options
// (XNU IONVRAM.cpp, verified natively on macOS 27.2.1).
func (p *Process) setNVRAMProperties(e *ioEntry, val any, isDict bool) migReply {
	if !isDict {
		return migData(le32(ioReturnBadArgument))
	}
	dict := val.(map[string]any)
	if len(dict) == 0 {
		return migData(le32(0))
	}
	keys := make([]string, 0, len(dict))
	for k := range dict {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	ents := p.targetEntitlements()
	hasEnt := func(name string) bool {
		if ents == nil {
			return false
		}
		v, ok := ents.get(name)
		if !ok {
			return false
		}
		if b, isBool := v.(bool); isBool {
			return b
		}
		return true
	}
	privileged := p.uid == 0 || hasEnt("com.apple.private.iokit.nvram-write-access")
	removeProp := func(name string) uint32 {
		if !privileged {
			return ioReturnNotPrivileged
		}
		for i, prop := range e.properties {
			if prop.name == name {
				e.properties = slices.Delete(e.properties, i, i+1)
				return 0
			}
		}
		return ioReturnNotFound
	}
	for _, k := range keys {
		v := dict[k]
		switch k {
		case "IONVRAM-SYNCNOW-PROPERTY", "IONVRAM-FORCESYNCNOW-PROPERTY":
			if _, ok := v.(string); !ok {
				return migData(le32(ioReturnError))
			}
		case "IONVRAM-DELETE-PROPERTY":
			target, ok := v.(string)
			if !ok {
				return migData(le32(ioReturnError))
			}
			_ = removeProp(target) // XNU IONVRAM.cpp:1912 ignores removeRet unless WRET
		case "IONVRAM-DELETE-PROPERTY-WRET":
			target, ok := v.(string)
			if !ok {
				return migData(le32(ioReturnError))
			}
			if ret := removeProp(target); ret != 0 {
				return migData(le32(ret))
			}
		default:
			if !privileged {
				return migData(le32(ioReturnNotPrivileged))
			}
			var raw []byte
			switch x := v.(type) {
			case []byte:
				raw = append([]byte(nil), x...)
			case string:
				raw = []byte(x)
			default:
				return migData(le32(ioReturnBadArgument))
			}
			if (p.cache == nil || !p.cache.Platform.Embedded()) && len(raw) == 0 {
				if ret := removeProp(k); ret != 0 {
					return migData(le32(ret))
				}
				continue
			}
			setProperty(&e.properties, k, raw)
		}
	}
	return migData(le32(0))
}

// rootProperty returns a boot-time property of the I/O Registry root (IOStartIOKit.cpp,
// OSKext.cpp, IORegistryEntry.cpp) measured on macOS 27.2.1. known is false for runtime
// properties not modeled here (such as IOKitDiagnostics or OSPrelinkKextCount).
func (p *Process) rootProperty(name string) (val any, found, known bool) {
	switch name {
	case "OSKernelCPUType":
		if ct, _, ok := p.m.kernelCPU(); ok {
			return ioNumber32(ct), true, true
		}
		return nil, false, false
	case "OSKernelCPUSubtype":
		if _, st, ok := p.m.kernelCPU(); ok {
			return ioNumber32(st), true, true
		}
		return nil, false, false
	case "OS Build Version":
		if build := p.os["build"]; build != "" {
			return build, true, true
		}
		return nil, false, false
	case "IOKitBuildVersion":
		if ver, ok := p.m.kernelVersion(); ok {
			return ver, true, true
		}
		return nil, false, false
	case "IORegistryPlanes":
		return ioDict{
			{dtPlane, dtPlane},
			{servicePlane, servicePlane},
			{powerPlane, powerPlane},
		}, true, true
	}
	if slices.Contains(rootAbsent, name) {
		return nil, false, true
	}
	return nil, false, false
}

// rootProperties returns the boot-time properties of the I/O Registry root that are known
// for this release, omitting unmodeled runtime kernel stats (IOKitDiagnostics, OSPrelinkKextCount).
func (p *Process) rootProperties() []ioProp {
	var props []ioProp
	for _, name := range []string{"OSKernelCPUType", "OSKernelCPUSubtype", "OS Build Version", "IOKitBuildVersion", "IORegistryPlanes"} {
		if val, found, _ := p.rootProperty(name); found {
			props = append(props, ioProp{name, val})
		}
	}
	return props
}

// search is a property of an entry, or as the options ask of the first entry that has it among
// those below it in the plane, or above it.
func (e *ioEntry) search(p *Process, plane, name string, options uint32) (any, bool) {
	if e.root {
		val, found, known := p.rootProperty(name)
		if found {
			return val, true
		}
		if options&ioRegistryRecursively == 0 {
			if !known {
				p.unimplemented("I/O Registry property "+name+" of Root", nil)
			}
			return nil, false
		}
		if name == "IOKitDiagnostics" || name == "OSPrelinkKextCount" {
			p.unimplemented("I/O Registry property "+name+" of Root", nil)
			return nil, false
		}
	} else if value, found := e.propertyValue(name); found || options&ioRegistryRecursively == 0 {
		return value, found
	}
	if !p.knownPlane(e, plane, "search") {
		return nil, false
	}
	it := newWalk(e, plane, options)
	defer it.released()
	for next := it.step(); next != nil; next = it.step() {
		if next.root {
			if val, found, _ := p.rootProperty(name); found {
				return val, true
			}
			if name == "IOKitDiagnostics" || name == "OSPrelinkKextCount" {
				p.unimplemented("I/O Registry property "+name+" of Root", nil)
				return nil, false
			}
			continue
		}
		if value, found := next.propertyValue(name); found {
			return value, true
		}
	}
	return nil, false
}

// serializeIOVal encodes a property value in XNU's binary IOKit serialization format.
func serializeIOVal(v any, last bool) []byte {
	var flag uint32
	if last {
		flag = ioLast
	}
	switch x := v.(type) {
	case bool:
		return le32(flag | ioBooleanType<<24 | uint32(truth(x)))
	case ioNumber32:
		// XNU OSKext.cpp casts int32_t cpu_type_t/cpu_subtype_t to uint64_t (sign-extending)
		// with bit size 32; OSSerializeBinary writes 8 bytes of value (measured on macOS 27.2.1).
		return append(le32(flag|ioNumberType<<24|32), le64(uint64(int64(x)))...)
	case uint64:
		return append(le32(flag|ioNumberType<<24|64), le64(x)...)
	case string:
		return append(le32(flag|ioStringType<<24|uint32(len(x))), xpcPadded([]byte(x))...)
	case []byte:
		return serializedData(x, last)
	case ioDict:
		out := le32(flag | ioDictionaryType<<24 | uint32(len(x)))
		for i, prop := range x {
			out = append(out, le32(ioSymbolType<<24|uint32(len(prop.name)+1))...)
			out = xpcPadded(append(out, str(prop.name)...))
			out = append(out, serializeIOVal(prop.val, i == len(x)-1)...)
		}
		return out
	}
	return nil
}

// serializeIODict encodes a top-level property dictionary in XNU's binary IOKit format.
func serializeIODict(props []ioProp) []byte {
	return append(le32(ioSerializeMagic), serializeIOVal(ioDict(props), true)...)
}

// migPropertyBytes formats a single property value as raw bytes for io_registry_entry_get_property_bytes
// (routine 2812), matching XNU IOUserClient.cpp is_io_registry_entry_get_property_bytes and macOS 27.2.1.
func migPropertyBytes(v any, room uint32) migReply {
	var raw []byte
	switch x := v.(type) {
	case []byte:
		raw = x
	case string:
		raw = str(x)
	case bool:
		if x {
			raw = str("Yes")
		} else {
			raw = str("No")
		}
	case ioNumber32:
		raw = le32(uint32(x))
	case uint64:
		raw = le64(x)
	default:
		return migCode(ioReturnBadArgument)
	}
	if uint64(len(raw)) > uint64(min(room, ioInbandMax)) {
		return migCode(ioReturnIPCError)
	}
	return migData(append(le32(uint32(len(raw))), xpcPadded(slices.Clone(raw))...))
}

// migServiceState formats the reply for io_service_get_state (routine 2856):
// out state (uint64), out busy_state (uint32), out accumulated_busy_time (uint64), packed at 4-byte alignment.
func migServiceState(state uint64) migReply {
	out := make([]byte, 0, 20)
	out = append(out, le64(state)...)
	out = append(out, le32(0)...)
	out = append(out, le64(0)...)
	return migData(out)
}

// serializedData is bytes in the kernel's binary serialization.
func serializedData(value []byte, last bool) []byte {
	word := ioSerializeData<<24 | uint32(len(value))
	if last {
		word |= ioLast
	}
	return xpcPadded(append(le32(word), value...))
}

// ioText is a string as a request or a reply carries it: where it starts, its length with the
// zero that ends it, and it.
func ioText(s string) []byte { return append(le32(0, uint32(len(s)+1)), xpcPadded(str(s))...) }

// ioBoundedText encodes a MIG c_string reply clamped to maxLen-1 bytes plus NUL (matching XNU
// strlcpy into io_name_t[128] or io_string_t[512]), stopping at any embedded NUL.
func ioBoundedText(s string, maxLen int) []byte {
	s, _, _ = strings.Cut(s, "\x00")
	if len(s) >= maxLen {
		s = s[:maxLen-1]
	}
	return ioText(s)
}

// migName is a reply carrying an io_name_t (at most 127 bytes plus NUL).
func migName(name string) migReply { return migData(ioBoundedText(name, ioNameMax)) }

// migString is a reply carrying an io_string_t (at most 511 bytes plus NUL).
func migString(s string) migReply { return migData(ioBoundedText(s, ioStringMax)) }

// migSerialized is a reply of serialized properties: in the caller's buffer if it gave one they
// fit, and otherwise in memory of their own.
func (p *Process) migSerialized(data []byte, buf, room uint64) migReply {
	if buf != 0 && uint64(len(data)) <= room {
		p.write(buf, data)
		return migMemory(nil, append(le64(uint64(len(data))), le32(0)...))
	}
	return migMemory(data, append(le64(0), le32(uint32(len(data)))...))
}

// registryBinWithoutBuffer answers io_registry_entry_get_properties_bin (2878) and
// io_registry_entry_get_property_bin (2879), which are _bin_buf (2888, 2889) without the caller's
// buffer and its size (osfmk/device/device.defs): IOUserClient.cpp answers each by the other with
// a buffer of 0, which is always answered with memory of its own. So the object is asked the
// second with a buffer of 0, whatever kind of entry it is, and the size the reply would give back
// is dropped. As measured of the device tree, the power domain and IOResources
// (tests/kernel/mach/registry.c).
func (p *Process) registryBinWithoutBuffer(object kernelObject, id uint32, body []byte) (migReply, bool) {
	withBuffer := append([]byte(nil), body...)
	if len(withBuffer) == 24 { // 2878 has nothing after the header, not even NDR, as MIG lays out a request of no arguments
		withBuffer = append(withBuffer, ndr...)
	}
	withBuffer = append(withBuffer, make([]byte, 16)...)  // buf 0, bufsize 0
	le.PutUint32(withBuffer[4:], uint32(len(withBuffer))) // msgh_size
	reply, ok := object.request(p, id+10, withBuffer)
	if !ok || reply.none || reply.refused != 0 || !reply.complex {
		return reply, ok // not known, or an error
	}
	// body: the count of descriptors, the memory's, NDR, then bufsize (8) and the count (4).
	const sizeAt = 4 + 16 + 8
	if len(reply.body) != sizeAt+12 || le.Uint64(reply.body[sizeAt:]) != 0 {
		return migReply{}, false
	}
	reply.body = append(reply.body[:sizeAt:sizeAt], reply.body[sizeAt+8:]...)
	return reply, true
}

// cstr reads a MIG c_string[maxLen] (offset, count, inline bytes), enforcing 1 <= cnt <= maxLen
// and a NUL terminator inside [0:cnt), matching Apple mig's __MIG_check__Request__*.
func (r *ioReader) cstr(maxLen int) string {
	_ = r.u32() // offset
	cnt := r.u32()
	if r.failed || cnt == 0 || cnt > uint32(maxLen) {
		r.failed = true
		return ""
	}
	raw := r.bytes(int(cnt))
	if r.failed {
		return ""
	}
	nul := bytes.IndexByte(raw, 0)
	if nul < 0 {
		r.failed = true
		return ""
	}
	return string(raw[:nul])
}

func (r *ioReader) name() string     { return r.cstr(ioNameMax) }
func (r *ioReader) ioString() string { return r.cstr(ioStringMax) }

// ioWalk is an iterator that walks a plane from an entry, handing out entries one at a time: it
// goes into each entry it has handed out when told to, or by itself.
type ioWalk struct {
	level   []ioCursor
	from    *ioEntry
	plane   string
	options uint32
}

func newWalk(from *ioEntry, plane string, options uint32) *ioWalk {
	o := &ioWalk{from: from, plane: plane, options: options}
	o.reset()
	return o
}

// ioCursor is how far the iterator is among the entries next to one.
type ioCursor struct {
	entries []*ioEntry
	next    int
	current *ioEntry
}

func (o *ioWalk) clearLevels() {
	for _, cur := range o.level {
		for _, entry := range cur.entries {
			entry.iterRefs--
		}
	}
	o.level = nil
}

func (o *ioWalk) released() { o.clearLevels() }

func (o *ioWalk) reset() {
	o.clearLevels()
	o.enter(o.from)
}

// enter starts on the entries next to one, below those it is among.
func (o *ioWalk) enter(e *ioEntry) {
	entries := e.inPlane(o.plane, o.options&ioRegistryParents != 0)
	for _, entry := range entries {
		entry.iterRefs++
	}
	o.level = append(o.level, ioCursor{entries: entries})
}

// exit goes back to the entries the last one entered is among; false at the top.
func (o *ioWalk) exit() bool {
	if len(o.level) < 2 {
		return false
	}
	top := o.level[len(o.level)-1]
	for _, entry := range top.entries {
		entry.iterRefs--
	}
	o.level = o.level[:len(o.level)-1]
	return true
}

// step is the next entry: of the innermost entries, and with them at an end, for a walk that
// goes into entries by itself, of those around them.
func (o *ioWalk) step() *ioEntry {
	flat := func() *ioEntry {
		at := &o.level[len(o.level)-1]
		at.current = nil
		if at.next < len(at.entries) {
			at.current = at.entries[at.next]
			at.next++
		}
		return at.current
	}
	next := flat()
	if o.options&ioRegistryRecursively == 0 {
		return next
	}
	for next == nil && o.exit() {
		next = flat()
	}
	if next != nil { // once each: an entry is under one other, or above one
		o.enter(next)
	}
	return next
}

func (o *ioWalk) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 2802: // io_iterator_next
		return p.migEntry(o.step()), true
	case 2803: // io_iterator_reset
		o.reset()
		return migCode(0), true
	case 2834: // io_iterator_is_valid: nothing joins or leaves the registry
		return migData(le32(1)), true
	case 2807: // io_registry_iterator_enter_entry: the one it handed out last (or empty level if none, measured on macOS 27.2.1)
		at := o.level[len(o.level)-1]
		if at.current == nil {
			o.level = append(o.level, ioCursor{})
			return migCode(0), true
		}
		o.enter(at.current)
		return migCode(0), true
	case 2808: // io_registry_iterator_exit_entry
		if !o.exit() {
			return migCode(ioReturnNoDevice), true
		}
		return migCode(0), true
	}
	return ioIteratorMeta(p, id, body)
}

// serviceInterests are the kinds of interest a service takes, as measured on macOS 27.2.1 of the
// services' root, of a node of the device tree and of IOResources: any other is unsupported.
var serviceInterests = []string{"IOGeneralInterest", "IOBusyInterest", "IOAppPowerStateInterest", "IOPriorityPowerStateInterest", "IOConsoleSecurityInterest"}

// serviceInterest answers io_service_add_interest_notification_64 of a service that takes the
// kinds given. A port to be told on comes first, as a descriptor; then the kind of interest, and
// what the program wants handed back with each message. The answer is an object that stands for
// the registration, and no message comes of registering (measured). Nothing is ever sent to the
// port: no service here ends, is busy or changes its power.
func (p *Process) serviceInterest(body []byte, kinds []string) (migReply, bool) {
	at, ok := descriptors(body, func(int, byte) {})
	interest := ioReader{data: body, at: at + 8}
	kind := interest.name()
	if !ok || interest.failed {
		return migCode(migBadArguments), true
	}
	if !slices.Contains(kinds, kind) {
		return migCode(ioReturnUnsupported), true
	}
	p.note("  IOKit interest in a service: %s", kind)
	return p.migObject(interestObject{}), true
}

// interestObject stands for a program's registration to be told of a service.
type interestObject struct{}

func (interestObject) released() {}

func (interestObject) request(_ *Process, id uint32, _ []byte) (migReply, bool) {
	switch id {
	case 2800: // io_object_get_class, as measured
		return migName("IOServiceMessageUserNotification"), true
	case 2810, 2856, 2889: // io_registry_entry_get_name, io_service_get_state, io_registry_entry_get_property_bin_buf: it is no entry of the registry and no service (measured: no name, no state, and no property given)
		return migCode(ioReturnBadArgument), true
	}
	return migReply{}, false
}
