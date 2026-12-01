package emulator

import (
	"bytes"
	"errors"
	"fmt"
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
	// rootAbsent are properties of the registry root that only exist once a GUI session
	// (WindowServer) or DriverKit extension sets them, or that IOKit queries before reading
	// a class name (measured absent on macOS 27.2.1 and in XNU source).
	rootAbsent = []string{"IOClassNameOverride", "IOConsoleUsers", "IOConsoleLocked", "IOUserClasses"}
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
	id         uint64 // unique 64-bit registry entry ID (0x100000100 for Root)
	name       string // as the device tree names it
	location   string // unit address from AAPL,unit-string or reg (IODeviceTreeSupport.cpp)
	properties []ioProperty
	children   []*ioEntry
	parent     *ioEntry
	root       bool  // the registry's root, which the device tree hangs from
	kernelOnly bool  // the kernel keeps what it holds from processes
	port       *port // what processes hold it by, once one has
}

type ioProperty struct {
	name  string
	value []byte
}

func (*ioEntry) released() {}

// parseDeviceTree reads a flattened device tree: for each node its properties, each a name of 32
// bytes, a length and the value, and then its children.
func parseDeviceTree(data []byte) (*ioEntry, error) {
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
				e.name = string(bytes.TrimRight(value, "\x00"))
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
		for _, rp := range rawProps {
			if e.kernelOnly {
				// On a release kernel, IODeviceTreeSupport marks every OSData of a kernel-only node
				// non-serializable, so userland sees 0-byte OSData for every property (including
				// placeholders filled by the boot loader) on both 2888/2889 and 2812 (measured on macOS 27.2.1).
				e.properties = append(e.properties, ioProperty{rp.name, nil})
			} else if !rp.placeholder {
				e.properties = append(e.properties, ioProperty{rp.name, rp.value})
			}
		}
		// Derive the device-tree location (after '@' in IODeviceTree paths), matching XNU
		// IODeviceTreeSupport.cpp and measured on macOS 27.2.1: AAPL,unit-string if present,
		// else the first 32-bit LE cell of reg formatted in uppercase hex. Placeholder reg
		// values were omitted above so boot-loader addresses are not invented.
		if unit, ok := property(e.properties, "AAPL,unit-string"); ok && len(unit) > 0 {
			e.location = string(bytes.TrimRight(unit, "\x00"))
		} else if reg, ok := property(e.properties, "reg"); ok && len(reg) >= 4 {
			e.location = fmt.Sprintf("%X", le.Uint32(reg))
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
						tree.properties = append(tree.properties, ioProperty{"platform-name", buf})
					}
				}
			}
		}
	}
	return tree, nil
}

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

func (m *Machine) surfaceRegistryID() uint64 {
	if m.ioSurfaceID == 0 {
		m.ioSurfaceID = m.nextRegistryID()
	}
	return m.ioSurfaceID
}

func (m *Machine) driverRegistryID(driver Driver) uint64 {
	if len(m.ioDriverIDs) < len(m.cfg.Drivers) {
		m.ioDriverIDs = slices.Grow(m.ioDriverIDs, len(m.cfg.Drivers)-len(m.ioDriverIDs))
		m.ioDriverIDs = m.ioDriverIDs[:len(m.cfg.Drivers)]
	}
	for i, d := range m.cfg.Drivers {
		if d.Class() == driver.Class() {
			if m.ioDriverIDs[i] == 0 {
				m.ioDriverIDs[i] = m.nextRegistryID()
			}
			return m.ioDriverIDs[i]
		}
	}
	return m.nextRegistryID()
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
	tree, err := parseDeviceTree(data)
	if err != nil {
		stopf("the I/O Registry is the device's tree: %v", err)
	}
	m.ioRoot = &ioEntry{id: ioRegistryRootID, name: "Root", root: true, children: []*ioEntry{tree}}
	tree.parent = m.ioRoot
	var assignIDs func(*ioEntry)
	assignIDs = func(e *ioEntry) {
		e.id = m.nextRegistryID()
		for _, child := range e.children {
			assignIDs(child)
		}
	}
	assignIDs(tree)
	return m.ioRoot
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

// locationMatches compares two I/O Registry location strings the way XNU's
// IORegistryEntry::compareName does (measured on macOS 27.2.1): case-insensitive
// string match or equal hexadecimal numeric value (e.g. "10F00000" == "10f00000",
// "1" == "01", "00010000" == "10000").
func locationMatches(entryLoc, want string) bool {
	if entryLoc == "" || want == "" {
		return false
	}
	if strings.EqualFold(entryLoc, want) {
		return true
	}
	a, errA := strconv.ParseUint(entryLoc, 16, 64)
	b, errB := strconv.ParseUint(want, 16, 64)
	return errA == nil && errB == nil && a == b
}

// fromPath is the entry a path names: a plane, a colon, and from the plane's root the names of
// the entries on the way, each after a slash. Nil if there is none.
func (p *Process) fromPath(root *ioEntry, path string) *ioEntry {
	plane, rest, ok := strings.Cut(path, ":")
	if !ok || !strings.HasPrefix(rest, "/") || !isPlane(plane) {
		return nil
	}
	e := root.children[0]
	if rest == "/" {
		return e
	}
	for _, name := range strings.Split(rest[1:], "/") {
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
				return (base == "" || c.name == base) && locationMatches(c.location, loc)
			})
			if at < 0 && base != "" && slices.ContainsFunc(below, func(c *ioEntry) bool { return c.name == base && c.location == "" }) {
				// The node exists in the tree, but its location (from a boot-loader-filled reg or
				// a driver) is not present in the restore image.
				p.unimplemented("I/O Registry path with a location, "+path, nil)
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
		path := r.text()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if path == powerPath || path == powerServicePath { // the kernel's own service for power (power.go)
			p.note("  I/O Registry entry at %s: found true", path)
			return powerRoot{}.found(p), true
		}
		e := p.fromPath(root, path)
		p.note("  I/O Registry entry at %s: found %t", path, e != nil)
		return p.migEntry(e), true
	case 2827: // io_registry_get_root_entry
		return p.migEntry(root), true
	case 2806: // io_registry_create_iterator
		plane := r.text()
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

// pathInPlane builds the registry path of e in plane (matching XNU IORegistryEntry::getPath
// and measured on macOS 27.2.1).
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
	if e.isDevice() {
		return dtPlane + ":/", true
	}
	var parts []string
	for cur := e; cur != nil && !cur.isDevice() && !cur.root; cur = cur.parent {
		seg := cur.name
		if cur.location != "" {
			seg += "@" + cur.location
		}
		parts = append(parts, seg)
	}
	slices.Reverse(parts)
	path := dtPlane + ":/" + strings.Join(parts, "/")
	if len(path) >= 512 { // io_string_t is 512 bytes (511 chars + NUL); matches XNU is_io_registry_entry_get_path
		return "", false
	}
	return path, true
}

func (e *ioEntry) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	if e.root {
		switch id {
		case 2800: // io_object_get_class
			return migName(rootClass), true
		case 2801: // io_object_conforms_to
			class := r.text()
			if r.failed {
				return migCode(migBadArguments), true
			}
			return migData(le32(uint32(truth(slices.Contains(rootClasses, class))))), true
		case 2856: // io_service_get_state: Root is an IORegistryEntry, not an IOService (measured)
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
			class := r.text()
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
	case 2800: // io_object_get_class: DT nodes are allocated by IODeviceTreeAlloc as IOService (measured on macOS 27.2.1)
		return migName(serviceClass), true
	case 2801: // io_object_conforms_to
		class := r.text()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migData(le32(uint32(truth(slices.Contains(serviceClasses, class))))), true
	case 2810: // io_registry_entry_get_name
		return migName(e.name), true
	case 2826: // io_registry_entry_get_path
		plane := r.text()
		if r.failed {
			return migCode(migBadArguments), true
		}
		path, ok := e.pathInPlane(plane)
		if !ok {
			return migCode(ioReturnBadArgument), true
		}
		return migName(path), true
	case 2830: // io_object_get_retain_count
		return migData(le32(uint32(2 + len(e.children)))), true
	case 2843: // io_registry_entry_get_name_in_plane
		plane := r.text()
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
		_ = r.text()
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
		plane := r.text()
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
		name := r.text()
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
		raw, found := property(e.properties, name)
		p.note("  I/O Registry property bytes %s of %s: found %t", name, e.name, found)
		if !found {
			return migCode(ioReturnNoResources), true
		}
		return migPropertyBytes(raw, room), true
	case 2813, 2814: // io_registry_entry_get_child_iterator, io_registry_entry_get_parent_iterator
		plane := r.text()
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
		return p.migObject(&ioIterator{services: next}), true
	case 2833: // io_registry_entry_create_iterator
		plane := r.text()
		options := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if !p.knownPlane(e, plane, "entries") {
			return migReply{}, false
		}
		return p.registryIterator(e, plane, options), true
	case 2889: // io_registry_entry_get_property_bin_buf
		plane, name := r.text(), r.text()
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
			out = append(out, serializedData(property.value, i == len(properties)-1)...)
		}
		return p.migSerialized(out, buf, room), true
	}
	return migReply{}, false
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
	} else if value, found := property(e.properties, name); found || options&ioRegistryRecursively == 0 {
		return value, found
	}
	if !p.knownPlane(e, plane, "search") {
		return nil, false
	}
	it := newWalk(e, plane, options)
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
		if value, found := property(next.properties, name); found {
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

// migName is a reply of a name.
func migName(name string) migReply { return migData(ioText(name)) }

// migSerialized is a reply of serialized properties: in the caller's buffer if it gave one they
// fit, and otherwise in memory of their own.
func (p *Process) migSerialized(data []byte, buf, room uint64) migReply {
	if buf != 0 && uint64(len(data)) <= room {
		p.write(buf, data)
		return migMemory(nil, append(le64(uint64(len(data))), le32(0)...))
	}
	return migMemory(data, append(le64(0), le32(uint32(len(data)))...))
}

// text reads a string that travels with where it starts and its length before it.
func (r *ioReader) text() string {
	r.u32()
	text, _, _ := strings.Cut(string(r.bytes(int(r.u32()))), "\x00")
	return text
}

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

func (*ioWalk) released() {}

func (o *ioWalk) reset() {
	o.level = nil
	o.enter(o.from)
}

// enter starts on the entries next to one, below those it is among.
func (o *ioWalk) enter(e *ioEntry) {
	o.level = append(o.level, ioCursor{entries: e.inPlane(o.plane, o.options&ioRegistryParents != 0)})
}

// exit goes back to the entries the last one entered is among; false at the top.
func (o *ioWalk) exit() bool {
	if len(o.level) < 2 {
		return false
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
	case 2807: // io_registry_iterator_enter_entry: the one it handed out last
		at := o.level[len(o.level)-1]
		if at.current == nil {
			return migReply{}, false
		}
		o.enter(at.current)
		return migCode(0), true
	case 2808: // io_registry_iterator_exit_entry
		if !o.exit() {
			return migCode(ioReturnNoDevice), true
		}
		return migCode(0), true
	}
	return ioIteratorMeta(id, body)
}
