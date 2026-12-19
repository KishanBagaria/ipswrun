package emulator

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// IOKit is how a process reaches a driver in the kernel: it asks the kernel for the services
// that match a description, opens a connection to one, and calls the driver's methods over it
// by number, with numbers and bytes going in and coming out. All of that is Mach messages to
// ports the kernel receives on, which are answered here. What is not here is any driver. One
// is given to the machine as a Driver (Config.Drivers), and with none the kernel has no
// services at all: every search comes back empty, as on a system where the driver is not loaded.

// Driver is a service of the kernel's that guests can find by its class and open.
type Driver interface {
	// Class is the name it is matched by, as the IOProviderClass of a search.
	Class() string
	// Open makes a connection for a process: kind is the type of connection it asked for. A
	// driver that will not have the client returns the IOReturn that says why.
	Open(client Client, kind uint32) (UserClient, uint32)
}

// UserClient is one process's connection to a driver.
type UserClient interface {
	// Call runs one of the driver's methods.
	Call(call Call) Result
	// Close is called once, when the process closes the connection or has let go of it.
	Close()
}

// Client is the process at the other end of a connection, as a driver may ask about it: who it
// is, what its code signature says of it, and its memory, which a method may be handed
// addresses in.
type Client struct {
	PID, UID     uint32
	Identity     string // the name its executable was signed under, if it was signed
	Entitlements string // what it was signed with, as a property list
	Read         func(addr, n uint64) ([]byte, error)
	Write        func(addr uint64, data []byte) error
}

// Call is one call of a method: its number, and what goes in. A driver may give back at most
// MaxScalars numbers and MaxOutput bytes.
type Call struct {
	Selector   uint32
	Scalars    []uint64
	Input      []byte
	MaxScalars int
	MaxOutput  int
}

// Result is what a method gives back: an IOReturn (0: success), and with success its output.
type Result struct {
	Code    uint32
	Scalars []uint64
	Output  []byte
}

// IOReturn values, and MIG's for a request it cannot read.
const (
	ioReturnError           = 0xE00002BC
	ioReturnNoResources     = 0xE00002BE
	ioReturnIPCError        = 0xE00002BF
	ioReturnBadArgument     = 0xE00002C2
	ioReturnMessageTooLarge = 0xE00002C5
	ioReturnUnsupported     = 0xE00002C7
	ioReturnTimeout         = 0xE00002D6
	ioReturnNotReady        = 0xE00002D8
	ioReturnNotFound        = 0xE00002F0
	migBadArguments         = 0xFFFFFED0 // -304
	migTypeError            = 0xFFFFFED4 // -300

	// kIOServiceRegisteredState | Matched | FirstPublish | FirstMatch (measured on macOS 27.2.1).
	ioServiceStateReady = 0x1e

	ioServerVersion = 20150715 // what the kernel says of its side of the interface
	ioInbandMax     = 4096     // bytes that travel inside a message: more is left in the caller's memory
	ioScalarMax     = 16
	ioAsyncRefMax   = 8 // words of an asynchronous call's reference (io_async_ref64_t)
)

// kernelObject is something of the kernel's that a process holds a port to and sends requests.
type kernelObject interface {
	// request answers the message with that id; false if the object has no such routine.
	request(p *Process, id uint32, body []byte) (migReply, bool)
	// released is called when the last right to the object has gone.
	released()
}

// kernelRight gives the process a send right to a new port that stands for an object.
func (p *Process) kernelRight(object kernelObject) uint32 {
	return p.sendRight(&port{m: p.m, object: object})
}

// migObject is a reply that hands over a right to a new object.
func (p *Process) migObject(object kernelObject) migReply { return migPort(p.kernelRight(object)) }

// ioMain is what every search starts from.
type ioMain struct{}

func (ioMain) released() {}

// migHostGetIOMain gives the process the port IOKit's searches are sent to.
func migHostGetIOMain(p *Process, _ []byte) migReply {
	return migPort(p.sendRight(p.m.ioMainPort()))
}

func (m *Machine) ioMainPort() *port {
	if m.ioMain == nil || m.ioMain.dead {
		m.ioMain = &port{m: m, object: ioMain{}}
	}
	return m.ioMain
}

func (ioMain) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 2860: // io_object_get_superclass
		r := ioReader{data: body, at: 32}
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if class == "OSObject" {
			return migCode(ioReturnNotFound), true
		}
		if p.m.kext != nil {
			if sup := p.m.kext.superClassOf(class); sup != "" {
				return migName(sup), true
			}
		}
		if sup, ok := ioSuperclasses[class]; ok {
			return migName(sup), true
		}
		p.unimplemented("IOKit superclass of "+class, nil)
		return migCode(ioReturnNotFound), true
	case 2877: // io_server_version
		return migData(le64(ioServerVersion)), true
	case 2880, 2881: // io_service_get_matching_service_bin, io_service_get_matching_services_bin
		r := ioReader{data: body, at: 32}
		matching := r.bytes(int(r.u32()))
		if r.failed {
			return migCode(migBadArguments), true
		}
		found := p.m.matching(p, matching)
		if id == 2881 {
			return p.migObject(newIOIterator(p.m, found)), true
		}
		if len(found) == 0 {
			return migCode(ioReturnNotFound), true
		}
		return found[0].found(p), true
	case 2884: // io_service_add_notification_bin_64
		return p.addMatchingNotification(body)
	}
	return p.registryRequest(id, body)
}

// findMatchingService looks up an already-started and registered kext IOService by class name
// or runtime registry entry name (resolving serviceAliases such as IOCoreSurfaceRoot -> IOSurfaceRoot).
func (k *kextHost) findMatchingService(target string) (uint64, string) {
	canonical := canonicalServiceName(target)
	for _, obj := range []uint64{
		k.services[target],
		k.serviceNames[target],
		k.services[canonical],
		k.drivers[target],
		k.drivers[canonical],
	} {
		if obj != 0 && k.registered[obj] {
			class := k.objectClassName(obj)
			if class == "" {
				class = canonical
			}
			return obj, class
		}
	}
	return 0, ""
}

// servicesOfKind are the registered services of the kexts that are of the class or a subclass
// of it, as the kernel's own metaclasses say (OSMetaClass::checkMetaCastWithName), the earliest
// made first and but one, which the caller has: what a search for IOAccelerator finds in
// AppleParavirtGPU, and each function of a bus that a search for IOPCIDevice finds.
//
// limit(divergence): a program's search for a class of service finds a kext's service of a subclass only where the kernelcache has symbols (OSMetaClass::checkMetaCastWithName is not found by its shape on one that has none)
func (k *kextHost) servicesOfKind(p *Process, target string, but uint64) []ioFound {
	check := k.symByName["__ZN11OSMetaClass21checkMetaCastWithNameEPKcPK15OSMetaClassBase"]
	if check == 0 || len(k.registered) == 0 || k.callDepth != 0 {
		return nil
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	name := k.allocCString(target)
	defer k.free(name)
	var found []ioFound
	for _, obj := range slices.Sorted(maps.Keys(k.registered)) {
		if !k.registered[obj] || k.call(check, name, obj) == 0 {
			continue
		}
		if class := k.objectClassName(obj); class != "" && obj != but {
			found = append(found, kextService{k: k, class: class, obj: obj})
		}
	}
	return found
}

func (m *Machine) matchKextService(p *Process, target string) []ioFound {
	find := func() []ioFound {
		if k := m.kext; k != nil {
			if obj, class := k.findMatchingService(target); obj != 0 {
				return append([]ioFound{kextService{k: k, class: class, obj: obj}}, k.servicesOfKind(p, target, obj)...)
			}
			return k.servicesOfKind(p, target, 0)
		}
		return nil
	}
	if found := find(); found != nil {
		return found
	}
	m.startDriverOf(p, target)
	return find()
}

// matching are the services a search describes: drivers, and the device itself, which is the
// one service the kernel makes with no driver (see registry.go). The description is a dictionary
// in the kernel's binary serialization, matching IOProviderClass or IONameMatch.
func (m *Machine) matching(p *Process, description []byte) []ioFound {
	d, ok := ioDictionary(description)
	p.note("  IOKit search for %v", d)
	if !ok {
		return nil
	}
	if len(d) != 1 || d["IOPropertyMatch"] != nil || d["IOPropertyExistsMatch"] != nil || d["IOPathMatch"] != nil {
		var found []ioFound
		if class, valid := matchJobClass(d); valid {
			found = m.matchBuiltinProperties(d)
			if class == resourcesClass || class == deviceClass || class == powerClass {
				return found
			}
		}
		if class, isClass := d["IOProviderClass"].(string); isClass && class != "" && class != deviceClass && class != powerClass && class != resourcesClass {
			m.startDriverOf(p, class) // as a search for the class alone starts it
		}
		if k := m.kext; k != nil {
			return append(found, k.servicesMatching(p, d)...)
		}
		return found
	}
	if class, isClass := d["IOProviderClass"].(string); isClass && class != "" {
		var found []ioFound
		if class == deviceClass {
			if device := m.device(); device != nil {
				found = append(found, device)
			}
		}
		if class == powerClass {
			found = append(found, powerRoot{})
		}
		if class == resourcesClass {
			found = append(found, ioResources{})
		}
		if class != deviceClass && class != powerClass && class != resourcesClass {
			found = append(found, m.matchKextService(p, class)...)
		}
		for i, driver := range m.cfg.Drivers {
			if driver.Class() == class {
				found = append(found, ioService{driver: driver, index: i})
			}
		}
		return found
	}
	if name, isName := d["IONameMatch"].(string); isName && name != "" {
		return m.matchKextService(p, name)
	}
	if k := m.kext; k != nil {
		return k.servicesMatching(p, d)
	}
	return nil
}

// servicesMatching are the kexts' registered services that the kernel itself says a description
// matches (IOService::passiveMatch, which has each service's class compare what it compares: a
// medium its BSD name, which IOBSDNameMatching describes), the earliest made first.
//
// limit(divergence): Built-in services lack parent matching. Only IOResources supports matching by path. A search starts only drivers of a named class.
func (k *kextHost) servicesMatching(p *Process, d map[string]any) []ioFound {
	passive := k.symByName["__ZN9IOService12passiveMatchEP12OSDictionaryb"]
	if passive == 0 || len(k.registered) == 0 || k.callDepth != 0 {
		return nil
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	dict := k.goToOSObject(d)
	if dict == 0 {
		return nil
	}
	defer k.releaseOSObject(dict)
	var found []ioFound
	for _, obj := range slices.Sorted(maps.Keys(k.registered)) {
		if k.registered[obj] && k.call(passive, obj, dict, 0)&0xff != 0 {
			found = append(found, kextService{k: k, class: k.objectClassName(obj), obj: obj})
		}
	}
	return found
}

// serviceAtPath is the kexts' registered service at a path of the registry that the emulator's
// own registry has nothing at, as the kernel's own registry of them finds it
// (IORegistryEntry::fromPath): NXOpenEventStatus finds IOHIDSystem so, at
// IOService:/IOResources/IOHIDSystem, and without it WindowServer asks the HID event system for
// what the service's properties say.
//
// limit(divergence): a path of the registry is looked for among the kexts' services only once a kext runs, and only where the emulator's own registry has nothing there; a path through both (a kext's service under a device of the emulator's) is not found
func (k *kextHost) serviceAtPath(p *Process, path string) (kextService, bool) {
	fromPath := k.symByName["__ZN15IORegistryEntry8fromPathEPKcPK15IORegistryPlanePcPiPS_"]
	if fromPath == 0 || len(k.registered) == 0 || k.callDepth != 0 {
		return kextService{}, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	name := k.allocCString(path)
	obj := k.call(fromPath, name, 0, 0, 0, 0)
	k.free(name)
	if obj == 0 {
		return kextService{}, false
	}
	defer k.releaseOSObject(obj)
	if !k.registered[obj] {
		return kextService{}, false
	}
	return kextService{k: k, class: k.objectClassName(obj), obj: obj}, true
}

// ioFound is what an iterator hands out: a service, or an entry of the registry.
type ioFound interface {
	// found is a reply that hands over a right to it.
	found(p *Process) migReply
}

// ioIterator is the result of a search: the services found, handed out one at a time.
type ioIterator struct {
	watch    *ioWatch
	m        *Machine
	services []ioFound
	next     int
}

func adjustIterRef(m *Machine, f ioFound, delta int) {
	switch x := f.(type) {
	case *ioEntry:
		x.iterRefs += delta
	case powerRoot:
		if m != nil {
			m.ioPowerIterRefs += delta
		}
	case kextService:
		if m != nil {
			if m.ioKextIterRefs == nil {
				m.ioKextIterRefs = map[string]int{}
			}
			m.ioKextIterRefs[x.class] += delta
		}
	case ioService:
		if m != nil && x.index >= 0 && x.index < len(m.cfg.Drivers) {
			if len(m.ioDriverIterRefs) < len(m.cfg.Drivers) {
				m.ioDriverIterRefs = slices.Grow(m.ioDriverIterRefs, len(m.cfg.Drivers)-len(m.ioDriverIterRefs))
				m.ioDriverIterRefs = m.ioDriverIterRefs[:len(m.cfg.Drivers)]
			}
			m.ioDriverIterRefs[x.index] += delta
		}
	}
}

func newIOIterator(m *Machine, services []ioFound) *ioIterator {
	for i, s := range services {
		adjustIterRef(m, s, 1)
		// It holds each object it lists until it is let go of, as the OSArray behind an
		// OSCollectionIterator does in the kernel.
		if item, ok := s.(kextService); ok && !item.held {
			item.k.retainOSObject(item.obj)
			item.held = true
			services[i] = item
		}
	}
	return &ioIterator{m: m, services: services}
}

func (o *ioIterator) released() {
	if o.watch != nil {
		o.m.ioWatches = slices.DeleteFunc(o.m.ioWatches, func(it *ioIterator) bool { return it == o })
		if o.watch.notifier != 0 && !o.m.closing {
			o.m.kext.removeMatch(o.watch)
		}
		release(o.watch.to)
		o.watch = nil
	}
	for _, s := range o.services {
		adjustIterRef(o.m, s, -1)
		if item, ok := s.(kextService); ok {
			item.released()
		}
	}
	o.services = nil
}

// ioSuperclasses is the OSMetaClass inheritance of the kernel IOKit classes modeled here
// (measured via IOObjectCopySuperclassForClass on macOS 27.2.1).
var ioSuperclasses = map[string]string{
	"IOServiceUserNotification":      "IOUserNotification",
	"IOUserNotification":             "IOUserIterator",
	"IOPlatformExpertDevice":         "IOService",
	"IOPMrootDomain":                 "IOService",
	"IOSurfaceRoot":                  "IOService",
	"com_apple_driver_FairPlayIOKit": "IOService",
	"IOService":                      "IORegistryEntry",
	"IORegistryEntry":                "OSObject",
	"IOUserIterator":                 "OSIterator",
	"OSIterator":                     "OSObject",
}

// ioIteratorMeta handles the common OSObject/non-IORegistryEntry queries on IOKit iterators
// (measured on macOS 27.2.1: IOUserIterator conforms to OSIterator/OSObject, retain count 2,
// and IORegistryEntry/IOService routines return kIOReturnBadArgument).
func ioIteratorMeta(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2800: // io_object_get_class
		return migName("IOUserIterator"), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		conforms := class == "IOUserIterator" || class == "OSIterator" || class == "OSObject"
		return migData(le32(uint32(truth(conforms)))), true
	case 2830: // io_object_get_retain_count
		return migData(le32(2)), true
	case 2889: // io_registry_entry_get_property_bin_buf checks IORegistryEntry
		_, _ = r.name(), r.name()
		_, _, _ = r.u32(), r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migCode(ioReturnBadArgument), true
	case 2813, 2814, 2826, 2829, 2843, 2854: // plane-taking IORegistryEntry routines: iterator is not an IORegistryEntry
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migCode(ioReturnBadArgument), true
	case 2810, 2856, 2871: // io_registry_entry_get_name, io_service_get_state, io_registry_entry_get_registry_entry_id
		return migCode(ioReturnBadArgument), true
	case 2828: // io_registry_entry_set_properties: iterator is not an IORegistryEntry
		if !validSetPropertiesMsg(body) {
			return migCode(migBadArguments), true
		}
		p.discardSetPropertiesOOL(body)
		return migCode(ioReturnBadArgument), true
	}
	return migReply{}, false
}

// ioConnectionMeta rejects io_object_t-only introspection routines on io_connect_t ports
// (IKOT_IOKIT_CONNECT): XNU's iokit_lookup_object_port only resolves IKOT_IOKIT_OBJECT,
// so these routines return kIOReturnBadArgument (measured on macOS 27.2.1).
func ioConnectionMeta(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2800, 2810, 2830, 2856, 2871:
		return migCode(ioReturnBadArgument), true
	case 2801, 2813, 2814, 2826, 2829, 2843, 2854:
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migCode(ioReturnBadArgument), true
	case 2828: // io_registry_entry_set_properties: io_connect_t is not an IKOT_IOKIT_OBJECT
		if !validSetPropertiesMsg(body) {
			return migCode(migBadArguments), true
		}
		p.discardSetPropertiesOOL(body)
		return migCode(ioReturnBadArgument), true
	}
	return migReply{}, false
}

func (o *ioIterator) request(p *Process, id uint32, body []byte) (migReply, bool) {
	if o.watch != nil {
		return o.notificationRequest(p, id, body)
	}
	switch id {
	case 2802: // io_iterator_next: nothing, once they have all been given
		if o.next >= len(o.services) {
			return migPort(0), true
		}
		o.next++
		item := o.services[o.next-1]
		if s, ok := item.(kextService); ok {
			s.held = false // what it holds is its own until it is let go of: the port takes another
			item = s
		}
		return item.found(p), true
	case 2803: // io_iterator_reset
		o.next = 0
		return migCode(0), true
	case 2807, 2808: // IOUserClient.cpp CHECKLOCKED requires an IORegistryIterator
		return migCode(ioReturnBadArgument), true
	case 2834: // io_iterator_is_valid: no service arrives or goes
		return migData(le32(1)), true
	}
	return ioIteratorMeta(p, id, body)
}

// ioService is a driver as a process holds it.
type ioService struct {
	driver Driver
	index  int
}

func (ioService) released() {}

func (o ioService) found(p *Process) migReply { return p.migObject(o) }

func (o ioService) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2816: // io_service_close requires a connection, not a service
		return migCode(ioReturnBadArgument), true
	case 2800: // io_object_get_class
		return migName(o.driver.Class()), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		conforms := class == o.driver.Class() || findsEveryService(class)
		return migData(le32(uint32(truth(conforms)))), true
	case 2810: // io_registry_entry_get_name
		return migName(o.driver.Class()), true
	case 2828: // io_registry_entry_set_properties: default IORegistryEntry::setProperties returns kIOReturnUnsupported
		data, ok, code := p.readSetProperties(body)
		if !ok {
			return migCode(code), true
		}
		if _, _, parsed := ioUnserialize(data); !parsed {
			return migData(le32(ioReturnBadArgument)), true
		}
		return migData(le32(ioReturnUnsupported)), true
	case 2830: // io_object_get_retain_count
		refs := 3 // IOService plane link (1) + Mach port (1) + in-flight MIG lookup (1)
		if o.index >= 0 && o.index < len(p.m.ioDriverIterRefs) {
			refs += p.m.ioDriverIterRefs[o.index]
		}
		if o.index >= 0 && o.index < len(p.m.ioDriverConns) {
			refs += p.m.ioDriverConns[o.index]
		}
		return migData(le32(uint32(refs))), true
	case 2843: // io_registry_entry_get_name_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migName(o.driver.Class()), true
	case 2854: // io_registry_entry_get_location_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migCode(ioReturnNotFound), true
	case 2856: // io_service_get_state
		return migServiceState(ioServiceStateReady), true
	case 2871: // io_registry_entry_get_registry_entry_id
		return migData(le64(p.m.driverRegistryID(o.index))), true
	case 2862: // io_service_open_extended
		// The task that will own the connection and properties for it come first, as descriptors;
		// then the type of connection asked for.
		at, ok := descriptors(body, func(int, byte) {})
		open := ioReader{data: body, at: at + 8}
		kind := open.u32()
		if !ok || open.failed {
			return migCode(migBadArguments), true
		}
		client, code := o.driver.Open(p.ioClient(), kind)
		p.note("  IOKit open of %s, type %d: %#x", o.driver.Class(), kind, code)
		var connection uint32
		if code == 0 {
			if o.index >= 0 && o.index < len(p.m.cfg.Drivers) {
				if len(p.m.ioDriverConns) < len(p.m.cfg.Drivers) {
					p.m.ioDriverConns = slices.Grow(p.m.ioDriverConns, len(p.m.cfg.Drivers)-len(p.m.ioDriverConns))
					p.m.ioDriverConns = p.m.ioDriverConns[:len(p.m.cfg.Drivers)]
				}
				p.m.ioDriverConns[o.index]++
			}
			idx := o.index
			m := p.m
			connection = p.kernelRight(&ioConnection{
				client: client,
				onClose: func() {
					if idx >= 0 && idx < len(m.ioDriverConns) {
						m.ioDriverConns[idx]--
					}
				},
			})
		}
		return migPortData(connection, le32(code)), true
	}
	return migReply{}, false
}

// ioClient is the process as a driver sees it.
func (p *Process) ioClient() Client {
	guarded := func(f func()) (err error) {
		defer func() {
			if r := recover(); r != nil {
				bad, ok := r.(fault)
				if !ok {
					panic(r)
				}
				err = fmt.Errorf("%s", bad.message)
			}
		}()
		f()
		return nil
	}
	return Client{PID: p.pid, UID: p.uid, Identity: p.identity, Entitlements: p.entitlements,
		Read: func(addr, n uint64) (data []byte, err error) {
			err = guarded(func() { data = p.read(addr, n) })
			return data, err
		},
		Write: func(addr uint64, data []byte) error { return guarded(func() { p.write(addr, data) }) }}
}

// ioConnection is an open connection to a driver.
type ioConnection struct {
	client  UserClient
	onClose func()
	closed  bool
}

func (o *ioConnection) released() {
	if !o.closed {
		o.closed = true
		o.client.Close()
		if o.onClose != nil {
			o.onClose()
		}
	}
}

func (o *ioConnection) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 2816: // io_service_close
		o.released()
		return migCode(0), true
	case 2817: // io_connect_get_service
		// Of a kext's user client, the service the client itself names (IOUserClient::getService,
		// as is_io_connect_get_service has it). NXClickTime and its kin read the HID system's
		// parameters from that service's properties.
		kc, isKext := o.client.(*kextUserClient)
		if !isKext || o.closed {
			return migReply{}, false
		}
		s, ok := kc.serviceOf(p)
		if !ok {
			return migReply{}, false
		}
		return s.found(p), true
	case 2821: // io_connect_set_properties: as io_registry_entry_set_properties, of the user client
		setter, isSetter := o.client.(interface {
			SetProperties(p *Process, data []byte) (uint32, bool)
		})
		if !isSetter {
			return migReply{}, false
		}
		if o.closed { // CHECK(IOUserClient) fails before what was sent is read
			if !validSetPropertiesMsg(body) {
				return migCode(migBadArguments), true
			}
			p.discardSetPropertiesOOL(body)
			return migCode(ioReturnBadArgument), true
		}
		data, ok, code := p.readSetProperties(body)
		if !ok {
			return migCode(code), true
		}
		code, ok = setter.SetProperties(p, data)
		if !ok {
			return migReply{}, false
		}
		p.note("  IOKit properties set on a connection: %#x", code)
		return migData(le32(code)), true
	case 2863: // io_connect_map_memory_into_task
		if o.closed {
			return migCode(ioReturnBadArgument), true
		}
		var taskPort uint32
		var hasTaskPort bool
		at, ok := descriptors(body, func(pos int, kind byte) {
			if kind == 0 && !hasTaskPort {
				taskPort = le.Uint32(body[pos:])
				hasTaskPort = true
			}
		})
		r := ioReader{data: body, at: at + 8}
		memType := r.u32()
		inAddr := r.u64()
		inSize := r.u64()
		flags := r.u32()
		if !ok || r.failed {
			return migCode(migBadArguments), true
		}
		target := p
		if hasTaskPort {
			tr := p.names[taskPort]
			if tr == nil || tr.port == nil || tr.port.dead {
				return migCode(ioReturnBadArgument), true
			}
			kp, isKP := tr.port.object.(kernelPort)
			if !isKP || kp.kind != kindTask || kp.of == nil || kp.of.exited {
				return migCode(ioReturnBadArgument), true
			}
			target = kp.of
		}
		mapper, ok := o.client.(interface {
			MapMemory(p *Process, into *Process, memType uint32, address, size uint64, options uint32) (addr, mappedSize uint64, code uint32)
		})
		if !ok {
			return migCode(ioReturnUnsupported), true
		}
		addr, size, code := mapper.MapMemory(p, target, memType, inAddr, inSize, flags)
		p.note("  IOKit map memory type %d flags %#x: %#x (%#x+%#x)", memType, flags, code, addr, size)
		if code != 0 {
			return migCode(code), true
		}
		return migData(le64(addr, size)), true
	case 2867: // io_connect_set_notification_port_64
		if o.closed {
			return migCode(ioReturnBadArgument), true
		}
		// The port to tell, as a right the caller makes (or none, to tell no one), then the
		// kind of notification and the caller's reference for it: IOUserClient's
		// registerNotificationPort, under the connection's lock (is_io_connect_set_notification_port_64).
		var name uint32
		var hasPort bool
		at, ok := descriptors(body, func(pos int, kind byte) {
			if kind == 0 && !hasPort {
				name = le.Uint32(body[pos:])
				hasPort = true
			}
		})
		r := ioReader{data: body, at: at + 8}
		typ, ref := r.u32(), r.u64()
		if !ok || !hasPort || r.failed {
			return migCode(migBadArguments), true
		}
		var q *port
		if name != 0 {
			if e := p.names[name]; e != nil && e.port != nil && !e.port.dead {
				q = e.port
			}
		}
		registrar, ok := o.client.(interface {
			RegisterNotificationPort(p *Process, q *port, typ uint32, ref uint64) uint32
		})
		if !ok {
			stopf("IOKit: a notification port (type %d) is set on a connection to a driver the host models, which does not say what it does with one", typ)
		}
		code := registrar.RegisterNotificationPort(p, q, typ, ref)
		p.note("  IOKit notification port %#x type %d ref %#x: %#x", name, typ, ref, code)
		return migCode(code), true
	case 2865, 2866: // io_connect_method, io_connect_async_method
		if o.closed {
			return migCode(ioReturnBadArgument), true
		}
		r := ioReader{data: body, at: 32}
		var wake *port
		var async []uint64
		if id == 2866 {
			// First the port to wake when the work is done, as a right made for the kernel,
			// and the caller's reference to send back with it (io_async_ref64_t, at most
			// eight words, the first of them the kernel's). None of it is a reference: the
			// kernel's bad argument (is_io_connect_async_method).
			var name uint32
			var hasPort bool
			at, ok := descriptors(body, func(pos int, kind byte) {
				if kind == 0 && !hasPort {
					name = le.Uint32(body[pos:])
					hasPort = true
				}
			})
			r.at = at + 8
			n := r.u32()
			if !ok || !hasPort || r.failed || n > ioAsyncRefMax {
				return migCode(migBadArguments), true // a message cut short is MIG's to refuse
			}
			for range n {
				async = append(async, r.u64())
			}
			if r.failed {
				return migCode(migBadArguments), true
			}
			if n < 1 {
				return migCode(ioReturnBadArgument), true
			}
			if e := p.names[name]; e != nil && e.port != nil && !e.port.dead {
				wake = e.port
			}
		}
		// Numbers and bytes in, each with its count before it; bytes too many to travel in the
		// message are named by where they are in the caller's memory instead. Then how much
		// room there is for what comes out, of each kind and in each place.
		call := Call{Selector: r.u32()}
		for range min(r.u32(), ioScalarMax) {
			call.Scalars = append(call.Scalars, r.u64())
		}
		call.Input = r.bytes(int(r.u32()))
		inputAt, inputSize := r.u64(), r.u64()
		inbandRoom, scalarRoom := r.u32(), r.u32()
		outputAt, outputRoom := r.u64(), r.u64()
		if r.failed || inbandRoom > ioInbandMax || scalarRoom > ioScalarMax || inputSize > 1<<26 || outputRoom > 1<<26 {
			return migCode(migBadArguments), true
		}
		if inputAt != 0 {
			call.Input = p.read(inputAt, inputSize)
		}
		call.MaxScalars, call.MaxOutput = int(scalarRoom), int(inbandRoom)
		if outputAt != 0 {
			call.MaxOutput = int(outputRoom)
		}
		var result Result
		if async != nil {
			caller, ok := o.client.(interface {
				CallAsync(p *Process, call Call, wake *port, ref []uint64) Result
			})
			if !ok {
				stopf("IOKit: an asynchronous method (%d) is called on a connection to a driver the host models, which does not say when its work is done", call.Selector)
			}
			result = caller.CallAsync(p, call, wake, async)
		} else if caller, ok := o.client.(interface {
			CallFrom(p *Process, call Call) Result
		}); ok {
			result = caller.CallFrom(p, call)
		} else {
			result = o.client.Call(call)
		}
		if async != nil {
			p.note("  IOKit asynchronous method %d (%d numbers, %d bytes in): %#x, numbers %#x, %d bytes out", call.Selector, len(call.Scalars), len(call.Input), result.Code, result.Scalars, len(result.Output))
		} else {
			p.note("  IOKit method %d (%d numbers, %d bytes in): %#x, numbers %#x, %d bytes out", call.Selector, len(call.Scalars), len(call.Input), result.Code, result.Scalars, len(result.Output))
		}
		switch {
		case result.Code != 0:
			return migCode(result.Code), true
		case len(result.Scalars) > call.MaxScalars || len(result.Output) > call.MaxOutput:
			stopf("the driver's method %d gave back %d numbers and %d bytes, where there was room for %d and %d", call.Selector, len(result.Scalars), len(result.Output), call.MaxScalars, call.MaxOutput)
		}
		var inband []byte
		var left uint64
		if outputAt != 0 {
			p.write(outputAt, result.Output)
			left = uint64(len(result.Output))
		} else {
			inband = result.Output
		}
		out := append(le32(uint32(len(inband))), xpcPadded(slices.Clone(inband))...)
		out = append(append(out, le32(uint32(len(result.Scalars)))...), le64(result.Scalars...)...)
		return migData(append(out, le64(left)...)), true
	case 2872: // io_connect_method_var_output
		if o.closed {
			return migCode(ioReturnBadArgument), true
		}
		r := ioReader{data: body, at: 32}
		call := Call{Selector: r.u32()}
		for range min(r.u32(), ioScalarMax) {
			call.Scalars = append(call.Scalars, r.u64())
		}
		call.Input = r.bytes(int(r.u32()))
		inputAt, inputSize := r.u64(), r.u64()
		inbandRoom, scalarRoom := r.u32(), r.u32()
		if r.failed || inbandRoom > ioInbandMax || scalarRoom > ioScalarMax || inputSize > 1<<26 {
			return migCode(migBadArguments), true
		}
		if inputAt != 0 {
			call.Input = p.read(inputAt, inputSize)
		}
		call.MaxScalars, call.MaxOutput = int(scalarRoom), int(inbandRoom)
		var result Result
		var varOut []byte
		if varCaller, ok := o.client.(interface {
			CallVarOutput(p *Process, call Call) (Result, []byte)
		}); ok {
			result, varOut = varCaller.CallVarOutput(p, call)
		} else if caller, ok := o.client.(interface {
			CallFrom(p *Process, call Call) Result
		}); ok {
			result = caller.CallFrom(p, call)
		} else {
			result = o.client.Call(call)
		}
		p.note("  IOKit var-output method %d (%d numbers, %d bytes in): %#x, %d numbers, %d inband, %d var out", call.Selector, len(call.Scalars), len(call.Input), result.Code, len(result.Scalars), len(result.Output), len(varOut))
		if result.Code != 0 {
			return migCode(result.Code), true
		}
		if len(result.Scalars) > call.MaxScalars || len(result.Output) > call.MaxOutput {
			stopf("the driver's method %d gave back %d numbers and %d bytes, where there was room for %d and %d", call.Selector, len(result.Scalars), len(result.Output), call.MaxScalars, call.MaxOutput)
		}
		out := append(le32(uint32(len(result.Output))), xpcPadded(slices.Clone(result.Output))...)
		out = append(append(out, le32(uint32(len(result.Scalars)))...), le64(result.Scalars...)...)
		out = append(out, le32(uint32(len(varOut)))...)
		return migMemory(varOut, out), true
	}
	return ioConnectionMeta(p, id, body)
}

// ioReader reads the fields of a request one after another. Past the end it reads zeros, and
// says so in failed.
type ioReader struct {
	data   []byte
	at     int
	failed bool
}

// bytes is n bytes, and the padding after them to a whole word.
func (r *ioReader) bytes(n int) []byte {
	if n < 0 || r.at < 0 || r.at+n > len(r.data) {
		r.failed = true
		return make([]byte, max(min(n, 8), 0))
	}
	out := r.data[r.at : r.at+n]
	r.at += int(align(uint64(n), 4))
	return out
}

func (r *ioReader) u32() uint32 { return le.Uint32(r.bytes(4)) }
func (r *ioReader) u64() uint64 { return le.Uint64(r.bytes(8)) }

// The kernel's binary serialization of an object: a magic word, then for each object a word of
// its type, its length, and whether it is the last of the collection it is in.
const (
	ioSerializeMagic = 0x000000D3
	ioLast           = 0x80000000
	ioDictionaryType = 0x01
	ioArrayType      = 0x02
	ioSetType        = 0x03
	ioNumberType     = 0x04
	ioSymbolType     = 0x08
	ioStringType     = 0x09
	ioBooleanType    = 0x0B
	ioRefType        = 0x0C
)

// validSetPropertiesMsg checks the MIG wire shape of io_registry_entry_set_properties (2828):
// complex message with 1 OOL descriptor followed by 8-byte NDR and propertiesCnt == ool.size.
func validSetPropertiesMsg(body []byte) bool {
	if len(body) < 56 || le.Uint32(body[0:])&bitsComplex == 0 || le.Uint32(body[24:]) != 1 {
		return false
	}
	if body[28+11] != 1 { // MACH_MSG_OOL_DESCRIPTOR
		return false
	}
	return le.Uint32(body[28+12:]) == le.Uint32(body[52:])
}

// discardSetPropertiesOOL unmaps a deallocate=TRUE OOL buffer from a rejected 2828 request
// so sender memory is not leaked when CHECK(IORegistryEntry) fails.
func (p *Process) discardSetPropertiesOOL(body []byte) {
	if body[28+8] != 0 {
		oolAddr := le.Uint64(body[28:])
		cnt := uint64(le.Uint32(body[52:]))
		if cnt > 0 {
			p.unmap(oolAddr&^(pageSize-1), align(oolAddr+cnt, pageSize))
		}
	}
}

// readSetProperties decodes the OOL properties payload of io_registry_entry_set_properties (2828).
// Returns (data, true, 0) on success, or (nil, false, code) for MIG/size errors.
func (p *Process) readSetProperties(body []byte) ([]byte, bool, uint32) {
	if !validSetPropertiesMsg(body) {
		return nil, false, migBadArguments
	}
	oolAddr := le.Uint64(body[28:])
	dealloc := body[28+8]
	cnt := le.Uint32(body[52:])
	if cnt > ioInbandMax*1024 { // sizeof(io_struct_inband_t) * 1024 in XNU IOUserClient.cpp
		return nil, false, ioReturnMessageTooLarge
	}
	var data []byte
	if cnt > 0 {
		data = p.read(oolAddr, uint64(cnt))
		if dealloc != 0 {
			p.unmap(oolAddr&^(pageSize-1), align(oolAddr+uint64(cnt), pageSize))
		}
	}
	return data, true, 0
}

// ioUnserialize decodes an IOKit OSSerializeBinary or OSUnserializeXML payload (as accepted by
// XNU's is_io_registry_entry_set_properties -> OSUnserializeXML).
func ioUnserialize(data []byte) (val any, isDict, ok bool) {
	if len(data) == 0 {
		return nil, false, false
	}
	if len(data) >= 4 && le.Uint32(data) == ioSerializeMagic {
		v, parsed := ioUnserializeBinary(data)
		if !parsed {
			return nil, false, false
		}
		_, isD := v.(map[string]any)
		return v, isD, true
	}
	v, parsed := ioUnserializeXML(data)
	if !parsed {
		return nil, false, false
	}
	_, isD := v.(map[string]any)
	return v, isD, true
}

func ioUnserializeBinary(data []byte) (any, bool) {
	return readIOBinary(data, false)
}

const ioBinaryMaxDepth = 32

func readIOBinary(data []byte, matching bool) (any, bool) {
	r := ioReader{data: data}
	if r.u32() != ioSerializeMagic {
		return nil, false
	}
	var objs []any
	var readVal func(depth int) (any, bool, bool)
	readVal = func(depth int) (any, bool, bool) {
		if depth > ioBinaryMaxDepth {
			return nil, false, false
		}
		word := r.u32()
		if r.failed {
			return nil, false, false
		}
		last := word&ioLast != 0
		length := int(word & 0xFFFFFF)
		switch word >> 24 & 0x7F {
		case ioDictionaryType:
			idx := len(objs)
			objs = append(objs, nil)
			d := map[string]any{}
			for i := range length {
				k, keyLast, ok := readVal(depth + 1)
				ks, isStr := k.(string)
				if !ok || !isStr || matching && keyLast {
					return nil, false, false
				}
				v, end, ok := readVal(depth + 1)
				if !ok || matching && end != (i == length-1) {
					return nil, false, false
				}
				d[ks] = v
			}
			objs[idx] = d
			return d, last, true
		case ioArrayType, ioSetType:
			if matching && word>>24&0x7F == ioSetType {
				return nil, false, false // goToOSObject would turn the set into an array
			}
			idx := len(objs)
			objs = append(objs, nil)
			arr := make([]any, 0, min(length, 256))
			for i := range length {
				v, end, ok := readVal(depth + 1)
				if !ok || matching && end != (i == length-1) {
					return nil, false, false
				}
				arr = append(arr, v)
			}
			objs[idx] = arr
			return arr, last, true
		case ioSymbolType:
			b := r.bytes(length)
			if r.failed || length == 0 || b[length-1] != 0 {
				return nil, false, false
			}
			s := string(b[:length-1])
			objs = append(objs, s)
			return s, last, true
		case ioStringType:
			b := r.bytes(length)
			if r.failed {
				return nil, false, false
			}
			s := string(b)
			objs = append(objs, s)
			return s, last, true
		case ioNumberType:
			n := r.u64()
			if r.failed {
				return nil, false, false
			}
			objs = append(objs, n)
			return n, last, true
		case ioBooleanType:
			b := length != 0
			objs = append(objs, b)
			return b, last, true
		case ioSerializeData:
			b := append([]byte(nil), r.bytes(length)...)
			if r.failed {
				return nil, false, false
			}
			objs = append(objs, b)
			return b, last, true
		case ioRefType:
			if length < 0 || length >= len(objs) || objs[length] == nil {
				return nil, false, false
			}
			return objs[length], last, true
		}
		return nil, false, false
	}
	v, last, ok := readVal(0)
	if matching && (!last || r.at != len(data)) {
		return nil, false
	}
	return v, ok
}

func ioUnserializeXML(data []byte) (any, bool) {
	if i := bytes.IndexByte(data, 0); i >= 0 {
		data = data[:i]
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var parseElem func(start xml.StartElement, depth int) (any, bool)
	parseElem = func(start xml.StartElement, depth int) (any, bool) {
		if depth > 32 {
			return nil, false
		}
		switch start.Name.Local {
		case "true":
			return true, dec.Skip() == nil
		case "false":
			return false, dec.Skip() == nil
		case "string", "key":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			return s, true
		case "integer":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			t := strings.TrimSpace(s)
			if n, err := strconv.ParseInt(t, 0, 64); err == nil {
				return uint64(n), true
			}
			if u, err := strconv.ParseUint(t, 0, 64); err == nil {
				return u, true
			}
			return nil, false
		case "data":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, false
			}
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
			if err != nil {
				return nil, false
			}
			return b, true
		case "array", "set":
			var arr []any
			for {
				tok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				switch t := tok.(type) {
				case xml.StartElement:
					v, ok := parseElem(t, depth+1)
					if !ok {
						return nil, false
					}
					arr = append(arr, v)
				case xml.EndElement:
					return arr, true
				}
			}
		case "dict":
			d := map[string]any{}
			var curKey string
			hasKey := false
			for {
				tok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				switch t := tok.(type) {
				case xml.StartElement:
					if t.Name.Local == "key" {
						if hasKey {
							return nil, false
						}
						if err := dec.DecodeElement(&curKey, &t); err != nil {
							return nil, false
						}
						hasKey = true
					} else if hasKey {
						v, ok := parseElem(t, depth+1)
						if !ok {
							return nil, false
						}
						d[curKey] = v
						hasKey = false
					} else {
						return nil, false
					}
				case xml.EndElement:
					if hasKey {
						return nil, false
					}
					return d, true
				}
			}
		case "plist":
			for {
				tok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				if se, ok := tok.(xml.StartElement); ok {
					return parseElem(se, depth+1)
				}
			}
		default:
			return nil, false
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if se, ok := tok.(xml.StartElement); ok {
			return parseElem(se, 0)
		}
	}
}

// ioDictionary reads a binary matching dictionary. All three matching
// routines take io_struct_inband_t (osfmk/device/device.defs).
func ioDictionary(data []byte) (map[string]any, bool) {
	if len(data) > ioInbandMax {
		return nil, false
	}
	v, ok := readIOBinary(data, true)
	d, dict := v.(map[string]any)
	if !ok || !dict || !boundedIOMatch(d) {
		return nil, false
	}
	return d, true
}

// Repeated references can turn a small, shallow input into a deep or
// exponentially large tree when logging or recreating it as OSObjects.
// limit(diverge): Matching caps the expanded tree at 32 levels and one in-band message of values.
func boundedIOMatch(d map[string]any) bool {
	left := ioInbandMax
	var fits func(any, int) bool
	fits = func(v any, depth int) bool {
		left -= 4 // object header
		if depth > ioBinaryMaxDepth || left < 0 {
			return false
		}
		switch x := v.(type) {
		case map[string]any:
			for key, value := range x {
				left -= 4 + len(key)
				if !fits(value, depth+1) {
					return false
				}
			}
		case []any:
			for _, value := range x {
				if !fits(value, depth+1) {
					return false
				}
			}
		case string:
			left -= len(x)
		case []byte:
			left -= len(x)
		case uint64:
			left -= 8
		}
		return left >= 0
	}
	return fits(d, 0)
}

// matchPropertyTable follows internal_io_service_match_property_table in
// IOUserClient.cpp. Let the release deserialize the table and the particular
// service match it, including driver-specific keys such as the BSD name.
func (s kextService) matchPropertyTable(p *Process, data []byte) (migReply, bool) {
	k := s.k
	if k == nil || s.obj == 0 {
		return migReply{}, false
	}
	unserialize := k.symByName["__Z16OSUnserializeXMLPKcmPP8OSString"]
	set := k.symByName["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"]
	passive := k.symByName["__ZN9IOService12passiveMatchEP12OSDictionaryb"]
	if unserialize == 0 || set == 0 || passive == 0 {
		return migReply{}, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	if len(data) == 0 || !k.isSubclassOf(s.obj, "IOService") {
		return migCode(ioReturnBadArgument), true
	}
	buf := k.malloc(uint64(len(data)))
	k.write(buf, data)
	dict := k.call(unserialize, buf, uint64(len(data)), 0)
	k.free(buf)
	if dict == 0 {
		return migCode(ioReturnBadArgument), true
	}
	defer k.releaseOSObject(dict)
	if !k.isSubclassOf(dict, "OSDictionary") {
		return migCode(ioReturnBadArgument), true
	}
	// IOTaskRegistryCompatibilityMatching marks user matches before passiveMatch.
	value := k.goToOSObject(true)
	if value == 0 {
		return migReply{}, false
	}
	key := k.allocCString("IOServiceNotificationUser")
	ok := k.call(set, dict, key, value)
	k.free(key)
	k.releaseOSObject(value)
	if ok&1 == 0 {
		return migReply{}, false
	}
	return migData(le32(uint32(k.call(passive, s.obj, dict, 0) & 1))), true
}
