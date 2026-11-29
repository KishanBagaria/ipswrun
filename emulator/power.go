package emulator

import (
	"slices"
	"strings"
)

// The kernel's own service for the system's power (IOPMrootDomain), which every Mac and iPhone
// has and which a daemon that must know before the machine sleeps registers with as it starts
// (diskarbitrationd gives up without it). It is here as measured of a user's program on macOS
// 27.2.1 (tests/kernel/mach/power.c): found by its path in the plane of power, by where it is among the
// services and by its class; a service and an entry of the registry; openable; and taking the
// registration of a program that wants to be told of the system's power or of the service's own
// state, which it never is, as this machine does not sleep and the service does not change. Its properties are a machine's state (what woke it, whether its
// lid is shut) and are not given: asking for them, and any request not named here, stops the
// run. The platform's own entry it hangs from among the services (AppleARMPE) is not here, so
// a walk of that plane stops as before.
const (
	powerClass       = "IOPMrootDomain"
	powerPath        = "IOPower:/IOPowerConnection/IOPMrootDomain"
	powerServicePath = "IOService:/AppleARMPE/IOPMrootDomain"
	powerPlane       = "IOPower"
)

// powerClasses are what the power root is, from the kernel's source: a service, so an entry of
// the registry and an object.
var powerClasses = []string{powerClass, "IOService", "IORegistryEntry", "OSObject"}

// powerAbsent are properties a program asks the power root for that it does not have: measured
// as not there on macOS 27.2.1, and set nowhere in the kernel's source. The first is what a
// library asks before it says an object's class (another name for it); the rest are powerd's.
var powerAbsent = []string{"IOClassNameOverride", "IOPMBatteryPercentageFactors", "DarkWakeServices", "IOPlatformFeatureDefaults", "Power Status",
	// What names the last time the machine slept and woke, which one that has not slept does not
	// have (measured in a virtual machine, macOS 27.2; the source sets it at a sleep).
	"SleepWakeUUID",
	// The battery's state in the form it had long ago, which the portable measured does not
	// have either.
	"IOBatteryInfo",
	// The services that keep the machine from sleeping when idle and from sleeping at all, by
	// name and with their identifiers, which the kernel's source makes up when asked and gives
	// only if there is one: a driver says so of itself, and there is none here. From the
	// source, not measured (a Mac always has some).
	"IdleSleepPreventers", "SystemSleepPreventers", "IdleSleepPreventersWithID", "SystemSleepPreventersWithID"}

// powerEmpty are properties the kernel's source has the power root start with as dictionaries
// that hold nothing: the features its drivers then publish, of which a machine with no driver
// has none, and the platform's overrides of the power settings, which are none on the two Macs
// measured.
var powerEmpty = []string{"Supported Features", "SystemPowerProfileOverrideDict"}

type powerRoot struct{}

func (powerRoot) released() {}

// found is a reply that hands over a right to the power root, the same port each time.
func (powerRoot) found(p *Process) migReply {
	if p.m.ioPower == nil || p.m.ioPower.dead {
		p.m.ioPower = &port{m: p.m, object: powerRoot{}}
	}
	return migPort(p.sendRight(p.m.ioPower))
}

// powerProperties returns the boot-time properties initialized by XNU IOPMrootDomain::start()
// (iokit/Kernel/IOPMrootDomain.cpp) together with properties set via io_registry_entry_set_properties.
// Hardware-dependent state not present on an emulated machine (battery, wake reason, lid) is omitted.
func (p *Process) powerProperties() []powerProp {
	defaults := []powerProp{
		{"IOUserClientClass", "RootDomainUserClient"},
		{"IOSleepSupported", true},
		{"IOPMUserIsActive", true},
		{"System Capabilities", uint64(0x0f)}, // kIOPMSystemCapabilityCPU|Graphics|Audio|Network
		{"Supported Features", powerEmptyDict{}},
		{"SystemPowerProfileOverrideDict", powerEmptyDict{}},
		{"System Shutdown", false},
	}
	seen := map[string]int{}
	props := make([]powerProp, 0, len(defaults)+len(p.m.powerPropOrder))
	for _, prop := range defaults {
		seen[prop.name] = len(props)
		props = append(props, prop)
	}
	for _, name := range p.m.powerPropOrder {
		val := p.m.powerProps[name]
		if idx, ok := seen[name]; ok {
			props[idx].val = val
		} else {
			seen[name] = len(props)
			props = append(props, powerProp{name, val})
		}
	}
	return props
}

type powerEmptyDict struct{}
type powerProp struct {
	name string
	val  any
}

func serializePowerVal(v any, last bool) []byte {
	var flag uint32
	if last {
		flag = ioLast
	}
	switch x := v.(type) {
	case bool:
		return le32(flag | ioBooleanType<<24 | uint32(truth(x)))
	case uint64:
		return append(le32(flag|ioNumberType<<24|64), le64(x)...)
	case string:
		return append(le32(flag|ioStringType<<24|uint32(len(x))), xpcPadded([]byte(x))...)
	case []byte:
		return serializedData(x, last)
	case powerEmptyDict:
		return le32(flag | ioDictionaryType<<24)
	}
	return nil
}

func serializePowerDict(props []powerProp) []byte {
	out := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|uint32(len(props)))
	for i, prop := range props {
		out = append(out, le32(ioSymbolType<<24|uint32(len(prop.name)+1))...)
		out = xpcPadded(append(out, str(prop.name)...))
		out = append(out, serializePowerVal(prop.val, i == len(props)-1)...)
	}
	return out
}

func (o powerRoot) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2810: // io_registry_entry_get_name
		return migName(powerClass), true
	case 2828: // io_registry_entry_set_properties
		// Its settings are for those with the entitlement for it: anyone else is refused
		// whatever it sets (kIOReturnNotPermitted), as measured. Of one who has it, what powerd sets as
		// it starts is taken, as the source has it (iokit/Kernel/IOPMrootDomain.cpp), not
		// measured: the kernel hands the time zone on to the drivers that asked to be told
		// of it, and nothing here asked. Any other setting is not answered.
		if !strings.Contains(p.entitlements, "<key>com.apple.private.iokit.rootdomain-set-property</key>") {
			return migData(le32(0xe00002e2)), true
		}
		if len(body) < 44 {
			return migReply{}, false
		}
		set := p.read(le.Uint64(body[28:]), uint64(min(le.Uint32(body[40:]), 4096)))
		dict, ok := ioDictionary(set)
		if !ok {
			p.note("  a setting of the system's power that could not be parsed: %q", set)
			return migReply{}, false
		}
		if p.m.powerProps == nil {
			p.m.powerProps = map[string]any{}
		}
		for k, v := range dict {
			if k == "TimeZoneOffsetSeconds" {
				if n, ok := v.(uint64); ok {
					p.m.zoneOffset = int64(n)
					p.m.zoneOffsetSet = true
				}
			}
			if _, exists := p.m.powerProps[k]; !exists {
				p.m.powerPropOrder = append(p.m.powerPropOrder, k)
			}
			p.m.powerProps[k] = v
		}
		return migData(le32(0)), true
	case 2800: // io_object_get_class
		return migName(powerClass), true
	case 2801: // io_object_conforms_to
		class := r.text()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migData(le32(uint32(truth(slices.Contains(powerClasses, class))))), true
	case 2826: // io_registry_entry_get_path: where it is in a plane
		switch plane := r.text(); {
		case r.failed:
			return migCode(migBadArguments), true
		case plane == servicePlane:
			return migName(powerServicePath), true
		case plane == powerPlane:
			return migName(powerPath), true
		}
	case 2829: // io_registry_entry_in_plane
		switch plane := r.text(); {
		case r.failed:
			return migCode(migBadArguments), true
		case plane == servicePlane, plane == powerPlane:
			return migData(le32(1)), true
		case plane == dtPlane:
			return migData(le32(0)), true
		}
	case 2888: // io_registry_entry_get_properties_bin_buf
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return p.migSerialized(serializePowerDict(p.powerProperties()), buf, room), true
	case 2889: // io_registry_entry_get_property_bin_buf
		_, name := r.text(), r.text()
		options := r.u32()
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if options&1 != 0 { // kIORegistryIterateRecursively: the entries above or below are asked too
			p.unimplemented("I/O Registry property "+name+" of the power root, looked for in other entries too", nil)
			return migReply{}, false
		}
		if slices.Contains(powerAbsent, name) {
			if v, ok := p.m.powerProps[name]; ok {
				return p.migSerialized(append(le32(ioSerializeMagic), serializePowerVal(v, true)...), buf, room), true
			}
			return migCode(ioReturnNotFound), true
		}
		for _, prop := range p.powerProperties() {
			if prop.name == name {
				return p.migSerialized(append(le32(ioSerializeMagic), serializePowerVal(prop.val, true)...), buf, room), true
			}
		}
		if (name == "AppleClamshellState" || name == "AppleClamshellCausesSleep") && p.m.lidless() {
			// Whether the lid is shut, and whether shutting it sleeps the machine: the kernel's
			// source has the power root say so only once a lid's driver has told it of one, which
			// a Mac that is a box or a screen has none of. From the source, not measured.
			return migCode(ioReturnNotFound), true
		}
		p.unimplemented("I/O Registry property "+name+" of the power root, whose properties are a machine's state", nil)
	case 2862: // io_service_open_extended
		given := false // properties to open it with, which the kernel's source has it refuse
		at, ok := descriptors(body, func(at int, kind byte) { given = given || kind == 1 && le.Uint64(body[at:]) != 0 })
		open := ioReader{data: body, at: at + 8}
		kind := open.u32()
		if !ok || open.failed {
			return migCode(migBadArguments), true
		}
		if given {
			return migCode(ioReturnUnsupported), true
		}
		if kind != 0 && kind != 7 { // the two that were measured
			p.unimplemented("opening the power root with a type that was not measured", []uint64{uint64(kind)})
			return migReply{}, false
		}
		p.note("  IOKit open of the power root, type %d", kind)
		return migPortData(p.kernelRight(powerConnection{}), le32(0)), true
	case 2869: // io_service_add_interest_notification_64
		// A port to be told on comes first, as a descriptor; then the kind of interest, and what
		// the program wants handed back with each message. The answer is an object that stands
		// for the registration. Nothing is ever sent to the port: the system's power does not
		// change here.
		at, ok := descriptors(body, func(int, byte) {})
		interest := ioReader{data: body, at: at + 8}
		kind := interest.text()
		if !ok || interest.failed {
			return migCode(migBadArguments), true
		}
		// The kinds there are, as measured: of the system's power (which IORegisterForSystemPower
		// asks) and of it before others, of what the system can do, of the service's own state, of its
		// being busy, and of the console's being locked. None
		// of those changes here. Any other is one the kernel does not have.
		if !slices.Contains([]string{"IOAppPowerStateInterest", "IOPriorityPowerStateInterest", "IOGeneralInterest", "IOBusyInterest", "IOPMSystemCapabilityInterest", "IOConsoleSecurityInterest"}, kind) {
			return migCode(ioReturnUnsupported), true
		}
		p.note("  IOKit interest in the power root: %s", kind)
		return p.migObject(powerInterest{}), true
	}
	return migReply{}, false
}

// powerInterest stands for a program's registration to be told of the system's power.
type powerInterest struct{}

func (powerInterest) released() {}

func (powerInterest) request(*Process, uint32, []byte) (migReply, bool) { return migReply{}, false }

// powerConnection is an open connection to the power root. Closing it is all that is asked of
// one here: what a program does through it (sleeping the machine, saying it may sleep) stops.
type powerConnection struct{}

func (powerConnection) released() {}

func (powerConnection) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 2816: // io_service_close
		return migCode(0), true
	case 2865: // io_connect_method (RootDomainUserClient::externalMethod)
		r := ioReader{data: body, at: 32}
		sel := r.u32()
		nScalar := min(r.u32(), ioScalarMax)
		scalars := make([]uint64, nScalar)
		for i := range scalars {
			scalars[i] = r.u64()
		}
		_ = r.bytes(int(r.u32()))
		_, _ = r.u64(), r.u64()
		_, scalarRoom := r.u32(), r.u32()
		_, _ = r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		p.note("  RootDomainUserClient externalMethod selector=%d scalars=%v scalarRoom=%d", sel, scalars, scalarRoom)
		switch sel {
		case 0: // kPMSetAggressiveness(type, value) -> [0] = kIOReturnSuccess
			if len(scalars) != 2 {
				return migCode(ioReturnBadArgument), true
			}
			if p.m.powerAggressiveness == nil {
				p.m.powerAggressiveness = map[uint32]uint32{}
			}
			p.m.powerAggressiveness[uint32(scalars[0])] = uint32(scalars[1])
			return ioConnectReply(0, []uint64{0}, scalarRoom), true
		case 1: // kPMGetAggressiveness(type) -> [0] = value
			if len(scalars) != 1 {
				return migCode(ioReturnBadArgument), true
			}
			val := uint64(p.m.powerAggressiveness[uint32(scalars[0])])
			return ioConnectReply(0, []uint64{val}, scalarRoom), true
		case 9: // kPMSetUserAssertionLevels(levels)
			if len(scalars) != 1 {
				return migCode(ioReturnBadArgument), true
			}
			return ioConnectReply(0, nil, scalarRoom), true
		case 10: // kPMActivityTickle
			return ioConnectReply(0, nil, scalarRoom), true
		case 12: // kPMGetSystemSleepType -> [0] = kIOPMSleepTypeNormalSleep (2), [1] = 0
			return ioConnectReply(0, []uint64{2, 0}, scalarRoom), true
		case 13: // kPMSleepWakeWatchdogEnable (root only, 0 scalars in/out, XNU RootDomainUserClient.cpp)
			if p.uid != 0 {
				return migCode(0xe00002e2), true // kIOReturnNotPrivileged
			}
			return ioConnectReply(0, nil, scalarRoom), true
		}
		p.unimplemented("RootDomainUserClient externalMethod", []uint64{uint64(sel)})
		return migReply{}, false
	}
	return migReply{}, false
}

func ioConnectReply(code uint32, scalars []uint64, scalarRoom uint32) migReply {
	if code != 0 {
		return migCode(code)
	}
	if uint32(len(scalars)) > scalarRoom {
		scalars = scalars[:scalarRoom]
	}
	out := append(le32(0, uint32(len(scalars))), le64(scalars...)...)
	return migData(append(out, le64(0)...))
}

// lidless says whether the device is a Mac of a kind that has no lid: a Mac mini, an iMac or a
// Mac Pro, by what its tree says its model is. Of any other it says no, without knowing: newer
// Macs' models (Mac14,2) do not say what they are.
func (m *Machine) lidless() bool {
	device := m.device()
	if device == nil {
		return false
	}
	model, _ := property(device.properties, "model")
	for _, kind := range []string{"Macmini", "iMac", "MacPro"} {
		if strings.HasPrefix(string(model), kind) {
			return true
		}
	}
	return false
}
