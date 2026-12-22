package emulator

import (
	"maps"
	"slices"
	"strings"
)

// The kernel's own service for the system's power (IOPMrootDomain), which every Mac and iPhone
// has and which a daemon that must know before the machine sleeps registers with as it starts
// (diskarbitrationd gives up without it). It is here as measured of a user's program on macOS
// 27.2.1 (tests/kernel/mach/power.c): found by its path in the plane of power, by where it is among the
// services and by its class; a service and an entry of the registry; openable; and taking the
// registration of a program that wants to be told of the system's power or of the service's own
// state, which it never is, as this machine does not sleep and the service does not change.
// The properties XNU's IOPMrootDomain::start() gives it are returned by 2888/2889; a machine's
// state is omitted, and unknown single-property queries or requests stop the run. The platform's own entry it hangs from among the services
// (AppleARMPE) is not here, so a walk of that plane stops as before.
const (
	powerClass            = "IOPMrootDomain"
	powerPath             = "IOPower:/IOPowerConnection/IOPMrootDomain"
	powerServicePath      = "IOService:/AppleARMPE/IOPMrootDomain"
	powerPlane            = "IOPower"
	ioReturnNotPrivileged = 0xe00002c1 // kIOReturnNotPrivileged
	ioReturnNotPermitted  = 0xe00002e2 // kIOReturnNotPermitted
)

// powerClasses are what the power root is, from the kernel's source: a service, so an entry of
// the registry and an object.
var powerClasses = []string{powerClass, "IOService", "IORegistryEntry", "OSObject"}

// powerAbsent are properties a program asks the power root for that it does not have: measured
// as not there on macOS 27.2.1 unless noted below. The first is what a
// library asks before it says an object's class (another name for it); the rest are powerd's.
var powerAbsent = []string{"IOClassNameOverride", "IOPMBatteryPercentageFactors", "DarkWakeServices", "IOPlatformFeatureDefaults", "Power Status",
	// What names the last time the machine slept and woke, which one that has not slept does not
	// have (measured in a virtual machine, macOS 27.2; the source sets it at a sleep).
	"SleepWakeUUID",
	// Only published at registration of the NVRAM trace handler, which
	// is absent here (IOPMrootDomain::callPlatformFunction, powerset.c).
	"PMStatusCode",
	// These settings go to drivers, never the registry (powerset.c).
	"TimeZoneOffsetSeconds", "Sleep On Power Button", "PowerByCalendarDate", "WakeByCalendarDate",
	// The battery's state in the form it had long ago, which the portable measured does not
	// have either.
	"IOBatteryInfo",
	// The services that keep the machine from sleeping when idle and from sleeping at all, by
	// name and with their identifiers, which the kernel's source makes up when asked and gives
	// only if there is one: a driver says so of itself, and there is none here. From the
	// source, not measured (a Mac always has some).
	"IdleSleepPreventers", "SystemSleepPreventers", "IdleSleepPreventersWithID", "SystemSleepPreventersWithID",
	// What powerd sets of the system's shutting down, which the kernel acts on and does not
	// keep (the source; a Mac's power root, powerd running, has none: measured on macOS 27.2.1).
	"System Shutdown"}

type powerRoot struct{}

func (powerRoot) released() {}

// found is a reply that hands over a right to the power root, the same port each time.
func (powerRoot) found(p *Process) migReply {
	if p.m.ioPower == nil || p.m.ioPower.dead {
		p.m.ioPower = &port{m: p.m, object: powerRoot{}}
	}
	return migPort(p.sendRight(p.m.ioPower))
}

// powerProperties are the properties XNU's IOPMrootDomain::start() gives the power root
// (iokit/Kernel/IOPMrootDomain.cpp), each as a Mac's has it (measured on macOS 27.2.1) but for
// the features its drivers publish, of which there are none here. A machine's state (its
// battery, why it woke, its lid) is omitted.
func (p *Process) powerProperties() []ioProp { return p.m.powerProperties() }

func (m *Machine) powerProperties() []ioProp {
	props := []ioProp{
		{"IOUserClientClass", "RootDomainUserClient"},
		{"IOSleepSupported", true},
		{"IOPMUserIsActive", true},
		{"System Capabilities", uint64(0x0f)}, // kIOPMSystemCapabilityCPU|Graphics|Audio|Network
		{"Supported Features", ioDict{}},
		{"SystemPowerProfileOverrideDict", ioDict{}},
	}
	for _, key := range slices.Sorted(maps.Keys(m.powerFlags)) {
		props = append(props, ioProp{key, m.powerFlags[key]})
	}
	return props
}

const powerSetEntitlement = "com.apple.private.iokit.rootdomain-set-property"

// IOPMrootDomain::setProperties permits an administrator without the
// entitlement to set exactly one alarm, even for the two debug keys.
func powerAlarm(key string) bool {
	switch key {
	case "wake", "poweron", "WakeByCalendarDate", "PowerByCalendarDate", "WakeRelativeToSleep", "PowerRelativeToShutdown":
		return true
	}
	return false
}

// setPMSetting retains these values for copyPMSetting, independently of
// the public IORegistry. There are no registered setting callbacks here.
func driverPowerSetting(key string) bool {
	switch key {
	case "Sleep On Power Button", "Wake On Modem Ring", "Automatic Restart On Power Loss",
		"Wake On Clamshell Open", "Wake On AC Change", "TimeZoneOffsetSeconds",
		"Display Sleep Uses Dim", "MobileMotionModule", "GPUSwitch", "ConsoleShutdown",
		"ProModeControl", "ProModeDefer", "SilentRunning", "LowLatencyAudioMode":
		return true
	}
	return powerAlarm(key)
}

// See XNU iokit/Kernel/IOPMrootDomain.cpp and tests/kernel/mach/powerset.c.
// limit(unmeasured): Entitled power-root writes and administrator alarm writes follow XNU. Only unprivileged failures were measured natively.
func (p *Process) setPowerProperties(body []byte) (migReply, bool) {
	data, ok, code := p.readSetProperties(body)
	if !ok {
		return migCode(code), true
	}
	value, isDict, parsed := ioUnserialize(data)
	if !parsed || !isDict {
		return migData(le32(ioReturnBadArgument)), true
	}
	dict := value.(map[string]any)
	keys := slices.Sorted(maps.Keys(dict))
	entitlement, _ := p.targetEntitlements().get(powerSetEntitlement)
	if entitlement != true {
		if len(keys) != 1 || !powerAlarm(keys[0]) {
			return migData(le32(ioReturnNotPermitted)), true
		}
		if p.uid != 0 {
			return migData(le32(ioReturnNotPrivileged)), true
		}
	}
	m := p.m
	for _, key := range keys {
		v := dict[key]
		switch {
		case driverPowerSetting(key):
			if m.powerSettings == nil {
				m.powerSettings = make(map[string]any)
			}
			m.powerSettings[key] = v
			if offset, ok := v.(uint64); ok && key == "TimeZoneOffsetSeconds" {
				m.zoneOffset = int64(offset)
			}
		case key == "SleepWakeUUID":
			// A string is queued for the next sleep. False clears only a
			// published UUID, which this never-sleeping guest does not have.
			if uuid, ok := v.(string); ok {
				m.queuedSleepUUID = uuid
			}
		case key == "System Shutdown" && v == false:
			// The initial not-shutting-down event has no registry entry.
		case key == "Standby Enabled", key == "SleepDisabled", key == "DestroyFVKeyOnStandby",
			key == "AutoPowerOff Enabled", key == "StallSystemAtHalt":
			// XNU ignores values that fail the OSBoolean cast.
			if b, ok := v.(bool); ok {
				if m.powerFlags == nil {
					m.powerFlags = make(map[string]bool)
				}
				m.powerFlags[key] = b
			}
		default:
			p.unimplemented("a setting of the system's power: "+key, nil)
			return migReply{}, false
		}
	}
	return migData(le32(0)), true
}

func (o powerRoot) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2816: // io_service_close requires a connection, not a service
		return migCode(ioReturnBadArgument), true
	case 2810: // io_registry_entry_get_name
		return migName(powerClass), true
	case 2812: // io_registry_entry_get_property_bytes
		name := r.name()
		room := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if slices.Contains(powerAbsent, name) {
			return migCode(ioReturnNoResources), true
		}
		for _, prop := range p.powerProperties() {
			if prop.name == name {
				return migPropertyBytes(prop.val, room), true
			}
		}
		if (name == "AppleClamshellState" || name == "AppleClamshellCausesSleep") && p.m.lidless() {
			return migCode(ioReturnNoResources), true
		}
		p.unimplemented("I/O Registry property "+name+" of the power root, whose properties are a machine's state", nil)
		return migCode(ioReturnNoResources), true
	case 2830: // io_object_get_retain_count: IOService+IOPower links (2) + Mach port (1) + in-flight MIG lookup (1) + iterators + open connections
		return migData(le32(uint32(4 + p.m.ioPowerIterRefs + p.m.ioPowerConns))), true
	case 2843: // io_registry_entry_get_name_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migName(powerClass), true
	case 2854: // io_registry_entry_get_location_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migCode(ioReturnNotFound), true
	case 2856: // io_service_get_state
		return migServiceState(ioServiceStateReady), true
	case 2871: // io_registry_entry_get_registry_entry_id
		return migData(le64(p.m.powerRegistryID())), true
	case 2828: // io_registry_entry_set_properties
		return p.setPowerProperties(body)
	case 2800: // io_object_get_class
		return migName(powerClass), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migData(le32(uint32(truth(slices.Contains(powerClasses, class))))), true
	case 2826: // io_registry_entry_get_path: where it is in a plane
		switch plane := r.name(); {
		case r.failed:
			return migCode(migBadArguments), true
		case plane == servicePlane:
			return migString(powerServicePath), true
		case plane == powerPlane:
			return migString(powerPath), true
		default:
			return migCode(ioReturnBadArgument), true
		}
	case 2829: // io_registry_entry_in_plane
		switch plane := r.name(); {
		case r.failed:
			return migCode(migBadArguments), true
		case plane == servicePlane, plane == powerPlane:
			return migData(le32(1)), true
		case plane == dtPlane:
			return migData(le32(0)), true
		default:
			return migData(le32(1)), true
		}
	case 2888: // io_registry_entry_get_properties_bin_buf
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return p.migSerialized(serializeIODict(p.powerProperties()), buf, room), true
	case 2889: // io_registry_entry_get_property_bin_buf
		_, name := r.name(), r.name()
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
			return migCode(ioReturnNotFound), true
		}
		for _, prop := range p.powerProperties() {
			if prop.name == name {
				return p.migSerialized(append(le32(ioSerializeMagic), serializeIOVal(prop.val, true)...), buf, room), true
			}
		}
		if (name == "AppleClamshellState" || name == "AppleClamshellCausesSleep") && p.m.lidless() {
			// Whether the lid is shut, and whether shutting it sleeps the machine: the kernel's
			// source has the power root say so only once a lid's driver has told it of one, which
			// a Mac that is a box or a screen has none of. From the source, not measured.
			return migCode(ioReturnNotFound), true
		}
		p.unimplemented("I/O Registry property "+name+" of the power root, whose properties are a machine's state", nil)
		return migCode(ioReturnNotFound), true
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
		p.m.ioPowerConns++
		return migPortData(p.kernelRight(&powerConnection{m: p.m}), le32(0)), true
	case 2869: // io_service_add_interest_notification_64
		// The kinds there are, as measured: a service's, and of what the system can do. None of
		// those changes here.
		return p.serviceInterest(body, append([]string{"IOPMSystemCapabilityInterest"}, serviceInterests...))
	}
	return migReply{}, false
}

// powerConnection is an open RootDomainUserClient connection to IOPMrootDomain.
type powerConnection struct {
	m      *Machine
	closed bool
}

func (o *powerConnection) released() {
	if !o.closed {
		o.closed = true
		if o.m != nil {
			o.m.ioPowerConns--
		}
	}
}

func (o *powerConnection) request(p *Process, id uint32, body []byte) (migReply, bool) {
	switch id {
	case 2816: // io_service_close
		o.released()
		return migCode(0), true
	case 2865: // io_connect_method (RootDomainUserClient::externalMethod, selectors from IOPMLibDefs.h)
		if o.closed {
			return migCode(ioReturnBadArgument), true
		}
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
		if r.failed || scalarRoom > ioScalarMax {
			return migCode(migBadArguments), true
		}
		p.note("  RootDomainUserClient externalMethod selector=%d scalars=%v scalarRoom=%d", sel, scalars, scalarRoom)
		switch sel {
		case 0: // kPMSetAggressiveness(type, value) -> [0] = kIOReturnSuccess (measured on macOS 27.2.1)
			if len(scalars) != 2 || scalarRoom < 1 {
				return migCode(ioReturnBadArgument), true
			}
			if p.m.powerAggressiveness == nil {
				p.m.powerAggressiveness = map[uint32]uint32{}
			}
			p.m.powerAggressiveness[uint32(scalars[0])] = uint32(scalars[1])
			return ioConnectReply([]uint64{0}, scalarRoom), true
		case 1: // kPMGetAggressiveness(type) -> [0] = value (measured on macOS 27.2.1)
			if len(scalars) != 1 || scalarRoom < 1 {
				return migCode(ioReturnBadArgument), true
			}
			val := uint64(p.m.powerAggressiveness[uint32(scalars[0])])
			return ioConnectReply([]uint64{val}, scalarRoom), true
		case 9: // kPMSetUserAssertionLevels(levels) (measured on macOS 27.2.1)
			if len(scalars) != 1 || scalarRoom != 0 {
				return migCode(ioReturnBadArgument), true
			}
			p.m.powerUserAssertions = uint32(scalars[0])
			return ioConnectReply(nil, scalarRoom), true
		case 10: // kPMActivityTickle (0 scalars in/out, measured on macOS 27.2.1)
			if len(scalars) != 0 || scalarRoom != 0 {
				return migCode(ioReturnBadArgument), true
			}
			return ioConnectReply(nil, scalarRoom), true
		case 11: // kPMGetSystemSleepType -> [0] = kIOPMSleepTypeNormalSleep (2), [1] = 0 (root-only, measured on macOS 27.2.1)
			if len(scalars) != 0 || scalarRoom < 2 {
				return migCode(ioReturnBadArgument), true
			}
			if p.uid != 0 {
				return migCode(ioReturnNotPrivileged), true
			}
			return ioConnectReply([]uint64{2, 0}, scalarRoom), true
		case 12: // kPMSetClamshellSleepState(state) (1 scalar in, 0 out, measured on macOS 27.2.1)
			if len(scalars) != 1 || scalarRoom != 0 {
				return migCode(ioReturnBadArgument), true
			}
			p.m.powerClamshellState = uint32(scalars[0])
			return ioConnectReply(nil, scalarRoom), true
		case 13: // kPMSleepWakeWatchdogEnable (root-only, 0 scalars in/out, XNU RootDomainUserClient.cpp)
			if len(scalars) != 0 || scalarRoom != 0 {
				return migCode(ioReturnBadArgument), true
			}
			if p.uid != 0 {
				return migCode(ioReturnNotPrivileged), true
			}
			return ioConnectReply(nil, scalarRoom), true
		case 15: // kPMSetDisplayPowerOn(on) (1 scalar in, 0 out, an administrator's: measured on macOS 27.2.1, tests/kernel/mach/displaypower.c)
			if len(scalars) != 1 || scalarRoom != 0 {
				return migCode(ioReturnBadArgument), true
			}
			if p.uid != 0 {
				return migCode(ioReturnNotPrivileged), true
			}
			// The power root has the display wrangler's power held up, or let down, and asks for a
			// full wake if the machine is in a dark one (IOPMrootDomain::handleSetDisplayPowerOn).
			// This machine is always fully awake, graphics included (System Capabilities).
			// limit(divergence): kPMSetDisplayPowerOn changes nothing: the machine has no display wrangler (IODisplayWrangler, which a Mac has) whose power state it would set
			return ioConnectReply(nil, scalarRoom), true
		case 17: // kPMRequestIdleSleepRevert -> [0] = whether an idle sleep can be given up (an administrator's: measured on macOS 27.3, tests/kernel/mach/idlesleeprevert.c)
			if len(scalars) != 0 || scalarRoom != 1 {
				return migCode(ioReturnBadArgument), true
			}
			if p.uid != 0 {
				return migCode(ioReturnNotPrivileged), true
			}
			// It can on a machine that has not slept, as this one never does
			// (IOPMrootDomain::checkSystemCanAbortIdleSleep), and there is no sleep to give up.
			return ioConnectReply([]uint64{1}, scalarRoom), true
		}
		p.unimplemented("RootDomainUserClient externalMethod", []uint64{uint64(sel)})
		return migReply{refused: sendInvalidDest}, false
	}
	return ioConnectionMeta(p, id, body)
}

func ioConnectReply(scalars []uint64, scalarRoom uint32) migReply {
	if uint32(len(scalars)) > scalarRoom {
		return migCode(ioReturnBadArgument)
	}
	out := append(le32(0, uint32(len(scalars))), le64(scalars...)...)
	return migData(append(out, le64(0)...))
}

// lidless says whether the device is a Mac of a kind that has no lid: a Mac mini, an iMac, a
// Mac Pro, or a virtual Mac (VirtualMac2,1's power root has no AppleClamshellState, measured in
// a Virtualization.framework VM on macOS 27.2), by what its tree says its model is. Of any other it says no, without knowing: newer
// Macs' models (Mac14,2) do not say what they are.
func (m *Machine) lidless() bool {
	device := m.device()
	if device == nil {
		return false
	}
	model, _ := property(device.properties, "model")
	for _, kind := range []string{"Macmini", "iMac", "MacPro", "VirtualMac"} {
		if strings.HasPrefix(string(model), kind) {
			return true
		}
	}
	return false
}
