package emulator

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Drivers of the device tree's devices, started when they are first looked for. At boot the
// kernel's catalogue holds every personality of the kernelcache and matching runs on every nub
// the platform makes: the platform expert's device, the I/O nubs its drivers make of the device
// tree's nodes, and so on down. The host starts only what is looked for: when a kext asks for a
// class of service (IOService::serviceMatching) that a driver of a device in the device tree is
// a kind of, or for an interrupt controller by the name a device's interrupts give it
// (IOPlatformExpert::lookUpInterruptController), the personalities that match that device's
// node, and each node above it, are put in the kernel's catalogue, and the kernel's own matching
// starts, from the nubs that are there, the drivers that make the rest.

// dtPersonality is a personality that names device tree nodes (IONameMatch) and a node it names.
type dtPersonality struct {
	pers kextPersonality
	node *ioEntry
}

// nameMatches are a personality's IONameMatch names.
func nameMatches(table map[string]any) []string {
	switch v := table["IONameMatch"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, one := range v {
			if s, ok := one.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// dtNameMatches says whether name is one of node's, as IODTCompareNubName holds it: its name,
// compatible, device_type or model, each a list of strings; a name that ends in * matches any
// that begins with the rest.
func dtNameMatches(node *ioEntry, name string) bool {
	if name == "" {
		return false
	}
	for _, key := range []string{"name", "compatible", "device_type", "model"} {
		raw, ok := property(node.loaded, key)
		if !ok {
			continue
		}
		for _, have := range dtStrings(raw) {
			if prefix, wild := strings.CutSuffix(name, "*"); wild {
				if strings.HasPrefix(have, prefix) {
					return true
				}
			} else if have == name {
				return true
			}
		}
	}
	return false
}

// dtStrings is a device tree property's list of strings, each ended by a zero.
func dtStrings(raw []byte) []string {
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
}

// dtPersonalities are the kernelcache's personalities that name a node of the device tree, with
// each node they name.
func (k *kextHost) dtPersonalities() []dtPersonality {
	if k.dtPers != nil {
		return k.dtPers
	}
	k.dtPers = []dtPersonality{}
	info, device := k.m.bundleInfo(), k.m.device()
	if info == nil || device == nil {
		return k.dtPers
	}
	var nodes []*ioEntry
	var walk func(e *ioEntry)
	walk = func(e *ioEntry) {
		nodes = append(nodes, e)
		for _, c := range e.children {
			walk(c)
		}
	}
	for _, c := range device.children {
		walk(c)
	}
	for _, provider := range slices.Sorted(maps.Keys(info.byProvider)) {
		for _, pers := range info.byProvider[provider] {
			names := nameMatches(pers.table)
			for _, node := range nodes {
				if slices.ContainsFunc(names, func(n string) bool { return dtNameMatches(node, n) }) {
					k.dtPers = append(k.dtPers, dtPersonality{pers, node})
				}
			}
		}
	}
	return k.dtPers
}

// hookServiceMatching runs, before the kernel makes a dictionary that matches a class of
// service (IOService::serviceMatching, which waitForMatchingService and the like are given),
// the drivers of the device tree's devices that are of that class.
func (k *kextHost) hookServiceMatching() {
	k.lookedFor, k.catalogued = map[string]bool{}, map[string]bool{}
	getCStr := k.symByName["__ZNK8OSString16getCStringNoCopyEv"]
	for _, sym := range []string{
		"__ZN9IOService15serviceMatchingEPK8OSStringP12OSDictionary",
		"__ZN9IOService15serviceMatchingEPK8OSString11OSSharedPtrI12OSDictionaryE",
		"__ZN9IOService15serviceMatchingEPKcP12OSDictionary",
		"__ZN9IOService15serviceMatchingEPKc11OSSharedPtrI12OSDictionaryE",
		// A service's name is its class's unless its driver gives it another, so one looked
		// for by name (IOService::nameMatching) is looked for as a class is.
		// limit(divergence): a kext that looks for a service by a name its driver gave it (IOService::nameMatching) does not start that driver: only a driver whose class is the name is started
		"__ZN9IOService12nameMatchingEPK8OSStringP12OSDictionary",
		"__ZN9IOService12nameMatchingEPK8OSString11OSSharedPtrI12OSDictionaryE",
		"__ZN9IOService12nameMatchingEPKcP12OSDictionary",
		"__ZN9IOService12nameMatchingEPKc11OSSharedPtrI12OSDictionaryE",
	} {
		fn := k.symByName[sym]
		if fn == 0 {
			continue
		}
		if strings.Contains(sym, "OSString") {
			k.patchAddr(fn, "IOService::serviceMatching or nameMatching", kpiServiceMatchingOSString)
		} else {
			k.patchAddr(fn, "IOService::serviceMatching or nameMatching", kpiServiceMatchingCString)
		}
	}
	if fn := k.symByName["__ZN16IOPlatformExpert25lookUpInterruptControllerEP8OSSymbol"]; fn != 0 && getCStr != 0 {
		k.patchAddr(fn, "IOPlatformExpert::lookUpInterruptController", kpiLookUpInterruptController)
	}
}

func kpiServiceMatchingOSString(k *kextHost) {
	saved := k.saveRegs()
	name := ""
	if arg, getCStr := k.x(0), k.symByName["__ZNK8OSString16getCStringNoCopyEv"]; arg != 0 && getCStr != 0 {
		name = k.cstr(k.call(getCStr, arg))
	}
	k.startDeviceDrivers(name)
	k.startResourceDriver(name)
	k.restoreRegs(saved)
	k.passThrough = true
}

func kpiServiceMatchingCString(k *kextHost) {
	saved := k.saveRegs()
	name := ""
	if arg := k.x(0); arg != 0 {
		name = k.cstr(arg)
	}
	k.startDeviceDrivers(name)
	k.startResourceDriver(name)
	k.restoreRegs(saved)
	k.passThrough = true
}

func kpiLookUpInterruptController(k *kextHost) {
	saved := k.saveRegs()
	name := ""
	if arg, getCStr := k.x(1), k.symByName["__ZNK8OSString16getCStringNoCopyEv"]; arg != 0 && getCStr != 0 {
		name = k.cstr(k.call(getCStr, arg))
	}
	k.startInterruptController(name)
	k.restoreRegs(saved)
	k.passThrough = true
}

// modelsDevices says whether the devices of the machine's tree are modelled, for their drivers to
// start on: a virtual Mac's are (avp.go).
// limit(diverge): the drivers of a real device's hardware (its interrupt controller, power manager and Secure Enclave among them) do not start, and a kext that waits for one waits as if it were still to come.
func (m *Machine) modelsDevices() bool { return devicesModelled(m.cfg.OS["model"]) }

// devicesModelled says whether the devices of a model's tree are modelled (modelsDevices).
func devicesModelled(model string) bool {
	_, ok := avpGICAt[model]
	return ok
}

// findsEveryService says whether a search for class finds every service: IOService and the
// classes above it, which every service is a kind of (IOService's match of IOProviderClass is a
// metaCast). They are named rather than read from the kernelcache, as a search is answered before
// the kext host is up.
func findsEveryService(class string) bool {
	return class == "IOService" || class == "IORegistryEntry" || class == "OSObject"
}

// startDeviceDrivers catalogues, once for each class, the drivers of the device tree's devices
// that are a kind of class, and the drivers of the nodes above each. A search of every service
// (findsEveryService) starts none: a real Mac has started them all as it booted, and here that
// would start the drivers of every device the tree has, most of which (its real-time clocks,
// buttons, serial port and panic device) are not modelled.
// limit(diverge): a search of every service (IOProviderClass IOService, as WindowServer's for HIDServiceSupport) starts no device's driver and finds only the drivers started so far, where a real Mac has started every device's driver at boot
func (k *kextHost) startDeviceDrivers(class string) {
	if class == "" || findsEveryService(class) || k.lookedFor[class] || !k.bootsIOKit() || !k.m.modelsDevices() {
		return
	}
	k.lookedFor[class] = true
	var nodes []*ioEntry
	for _, dp := range k.dtPersonalities() {
		if slices.Contains(nodes, dp.node) || !k.kindOf(dp.pers, class) {
			continue
		}
		nodes = append(nodes, dp.node)
	}
	for _, node := range nodes {
		k.catalogueDevice(node, "a "+class)
	}
	if len(nodes) == 0 {
		k.startDriversOver(class, 0)
	}
}

// startDriversOver catalogues the drivers of the class that are to start on what a device
// tree's device's driver makes (as IOSurfaceParavirtMapperService is, on the
// IOSurfaceParavirtMapperDevice of iosurface-mapper), and that device's with them: a
// personality of exactly the class, whose provider is a kind a device's driver is, or is itself
// such a personality's class. It says whether any was.
func (k *kextHost) startDriversOver(class string, depth int) bool {
	info := k.m.bundleInfo()
	if info == nil || depth > 4 {
		return false
	}
	var tables []any
	for _, provider := range slices.Sorted(maps.Keys(info.byProvider)) {
		if provider == "IOService" || provider == resourcesClass || provider == class {
			continue
		}
		for _, pers := range info.byProvider[provider] {
			key := pers.bundle + "\x00" + pers.name
			if pers.class != class || k.catalogued[key] {
				continue
			}
			under := false
			for _, dp := range k.dtPersonalities() {
				if k.kindOf(dp.pers, provider) {
					k.catalogueDevice(dp.node, "a "+class+", which is on a "+provider)
					under = true
				}
			}
			if !under && !k.startDriversOver(provider, depth+1) {
				continue
			}
			k.catalogued[key] = true
			if err := k.loadBundle(pers.bundle, 0); err != nil {
				stopKind(StopUnimplemented, "kext host: loading %s, whose %s is on a %s: %v", pers.bundle, pers.name, provider, err)
			}
			tables = append(tables, catalogueTable(pers))
		}
	}
	if len(tables) > 0 {
		k.addDrivers(tables, true)
	}
	return len(tables) > 0
}

// startInterruptController catalogues the driver of the interrupt controller of that name, the
// name IODTMapInterrupts gives a controller of a device's interrupts: IOInterruptController and
// the phandle of its node, in eight hexadecimal digits.
func (k *kextHost) startInterruptController(name string) {
	hex, ok := strings.CutPrefix(name, "IOInterruptController")
	if !ok || len(hex) != 8 || k.lookedFor[name] || !k.m.modelsDevices() {
		return
	}
	k.lookedFor[name] = true
	phandle, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return
	}
	if node := k.dtNodeWithPhandle(uint32(phandle)); node != nil {
		k.catalogueDevice(node, "the interrupt controller "+name)
	}
}

// dtNodeWithPhandle is the device tree's node of that phandle (AAPL,phandle).
func (k *kextHost) dtNodeWithPhandle(phandle uint32) *ioEntry {
	device := k.m.device()
	var find func(e *ioEntry) *ioEntry
	find = func(e *ioEntry) *ioEntry {
		if raw, ok := property(e.loaded, "AAPL,phandle"); ok && len(raw) == 4 && le.Uint32(raw) == phandle {
			return e
		}
		for _, c := range e.children {
			if f := find(c); f != nil {
				return f
			}
		}
		return nil
	}
	if device == nil {
		return nil
	}
	return find(device)
}

// kindOf says whether the personality's class is class or one of its subclasses, as the
// kernelcache says: each class's metaclass is made (its MetaClass constructor) with its
// superclass's (OSMetaClass::OSMetaClass(name, superclass's gMetaClass, size)). Only the
// bundles are mapped to read them; none of their code runs.
func (k *kextHost) kindOf(pers kextPersonality, class string) bool {
	bundle := pers.bundle
	for c, n := pers.class, 0; c != "" && n < 64; n++ {
		if c == class {
			return true
		}
		c, bundle = k.superClass(c, bundle)
	}
	return false
}

// superClass is the superclass of class, which bundle (or a bundle it needs) has, and the
// bundle of the superclass's own constructor; "" where that is not found.
func (k *kextHost) superClass(class, bundle string) (string, string) {
	if k.supers == nil {
		k.supers = map[string][2]string{}
	}
	if s, ok := k.supers[class]; ok {
		return s[0], s[1]
	}
	k.supers[class] = [2]string{}
	mangled := fmt.Sprintf("__ZN%d%s9MetaClassC2Ev", len(class), class)
	ctor, in := k.symByName[mangled], bundle
	for _, id := range append([]string{bundle}, k.m.bundleInfo().libraries[bundle]...) {
		if ctor != 0 {
			break
		}
		if strings.HasPrefix(id, "com.apple.kpi.") || id == "com.apple.kernel" || id == "" {
			continue
		}
		if _, err := k.loadAdditionalKext(id); err != nil {
			continue
		}
		ctor, in = k.symByName[mangled], id
	}
	if ctor == 0 {
		return k.loadedSuperClass(class, bundle)
	}
	// adrp, add and ldr are followed to the first call, which is OSMetaClass's constructor; its
	// third argument is the superclass's gMetaClass.
	var regs [32]uint64
	for i := uint64(0); i < 32; i++ {
		pc := ctor + i*4
		w := k.u32(pc)
		rd, rn := w&0x1F, w>>5&0x1F
		switch {
		case w&0x9F000000 == 0x90000000: // adrp
			imm := int64((w>>29&3)|(w>>5&0x7FFFF)<<2) << 43 >> 31
			regs[rd] = uint64(int64(pc&^0xFFF) + imm)
		case w&0xFFC00000 == 0x91000000: // add (immediate, 64-bit)
			regs[rd] = regs[rn] + uint64(w>>10&0xFFF)
		case w&0xFFC00000 == 0xF9400000: // ldr (unsigned immediate, 64-bit)
			if at := regs[rn] + uint64(w>>10&0xFFF)*8; k.mappedRange(at, 8) {
				regs[rd] = k.u64(at)
			}
		case w>>26 == 0x25: // bl
			sym := k.symByAddr[regs[2]]
			name, ok := strings.CutSuffix(strings.TrimPrefix(sym, "__ZN"), "10gMetaClassE")
			if !ok {
				return "", ""
			}
			digits := len(name) - len(strings.TrimLeft(name, "0123456789"))
			if n, err := strconv.Atoi(name[:digits]); err != nil || n != len(name)-digits {
				return "", ""
			}
			k.supers[class] = [2]string{name[digits:], in}
			return name[digits:], in
		}
	}
	return "", ""
}

// loadedSuperClass is the superclass of class as the kernel's registry of classes has it, once
// bundle is loaded and its classes made (OSMetaClass::getMetaClassWithName, getSuperClass): for
// a class whose metaclass's constructor has no name of its own (made inline in its file's
// initializer).
func (k *kextHost) loadedSuperClass(class, bundle string) (string, string) {
	withName, super, name := k.symByName["__ZN11OSMetaClass20getMetaClassWithNameEPK8OSSymbol"], k.symByName["__ZNK11OSMetaClass13getSuperClassEv"], k.symByName["__ZNK11OSMetaClass12getClassNameEv"]
	withCString := k.symByName["__ZN8OSSymbol11withCStringEPKc"]
	if withName == 0 || super == 0 || name == 0 || withCString == 0 || k.loadBundle(bundle, 0) != nil {
		return "", ""
	}
	s := k.allocCString(class)
	sym := k.call(withCString, s)
	k.free(s)
	if sym == 0 {
		return "", ""
	}
	mc := k.call(withName, sym)
	k.releaseOSObject(sym)
	if mc == 0 {
		return "", ""
	}
	sup := k.call(super, mc)
	if sup == 0 {
		return "", ""
	}
	n := k.cstr(k.call(name, sup))
	k.supers[class] = [2]string{n, bundle}
	return n, bundle
}

// catalogueDevice puts in the kernel's catalogue the personalities that match node and each
// node above it, those not there yet, with their bundles loaded, and has the kernel match them
// to the nubs there are (IOCatalogue::addDrivers).
func (k *kextHost) catalogueDevice(node *ioEntry, why string) {
	var path []*ioEntry
	for e := node; e != nil && !e.isDevice() && !e.root; e = e.parent {
		path = append([]*ioEntry{e}, path...)
	}
	var tables []any
	for _, e := range path {
		for _, dp := range k.dtPersonalities() {
			key := dp.pers.bundle + "\x00" + dp.pers.name
			if dp.node != e || k.catalogued[key] {
				continue
			}
			k.catalogued[key] = true
			if err := k.loadBundle(dp.pers.bundle, 0); err != nil {
				stopKind(StopUnimplemented, "kext host: loading %s, whose %s matches %s: %v", dp.pers.bundle, dp.pers.name, e.name, err)
			}
			if k.caller != nil {
				k.caller.note("  IOKit driver %s of %s catalogued for %s, for %s", dp.pers.class, dp.pers.bundle, e.name, why)
			}
			tables = append(tables, catalogueTable(dp.pers))
		}
	}
	if len(tables) > 0 {
		k.addDrivers(tables, true)
	}
}

// catalogueTable is a personality as OSKext gives it to the catalogue: with its bundle's
// identifier where it has none, and the bundle that published it where it names another
// (OSKext::copyPersonalitiesArray).
func catalogueTable(pers kextPersonality) map[string]any {
	table := maps.Clone(pers.table)
	switch id, _ := table["CFBundleIdentifier"].(string); {
	case id == "":
		table["CFBundleIdentifier"] = pers.bundle
	case id != pers.bundle:
		table["IOPersonalityPublisher"] = pers.bundle
	}
	return table
}

// addDrivers is IOCatalogue::addDrivers(tables, doNubMatching).
func (k *kextHost) addDrivers(tables []any, nubMatching bool) {
	catalogue := k.symByName["_gIOCatalogue"]
	if k.addDriversFn == 0 || catalogue == 0 || k.u64(catalogue) == 0 {
		stopKind(StopUnimplemented, "kext host: personalities are to be put in the kernel's catalogue, and IOCatalogue::addDrivers or the catalogue was not found")
	}
	arr := k.goToOSObject(tables)
	if arr == 0 {
		stopKind(StopUnimplemented, "kext host: personalities are not made into the kernel's objects: %s", fmt.Sprint(tables))
	}
	k.call(k.addDriversFn, k.u64(catalogue), arr, uint64(truth(nubMatching)))
	k.releaseOSObject(arr)
}

// catalogueBusDrivers puts in the kernel's catalogue the personalities of the drivers of a
// bus's functions (whose provider is a kind of class), and of what those drivers make: each
// whose provider is a kind of a class catalogued so far (but IOService, which any is), until
// no more are; the kernel's own matching starts those that match what there is.
func (k *kextHost) catalogueBusDrivers(class string) {
	info := k.m.bundleInfo()
	if info == nil {
		return
	}
	k.busCatalogued = true
	classes := []kextPersonality{{class: class}}
	providers := map[string]bool{"IOService": true}
	var tables []any
	for changed := true; changed; {
		changed = false
		for _, provider := range slices.Sorted(maps.Keys(info.byProvider)) {
			if providers[provider] {
				continue
			}
			match := false
			for _, c := range classes {
				if c.class == provider || (c.bundle != "" && k.kindOf(c, provider)) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
			providers[provider], changed = true, true
			for _, pers := range info.byProvider[provider] {
				key := pers.bundle + "\x00" + pers.name
				if k.catalogued[key] {
					continue
				}
				k.catalogued[key] = true
				classes = append(classes, pers)
				tables = append(tables, catalogueTable(pers))
			}
		}
	}
	if len(tables) > 0 {
		k.addDrivers(tables, true)
	}
}

// catalogueDriversOf puts in the kernel's catalogue, before a service of a machine with a bus
// is registered and matched, the personalities of the drivers of what it is: those whose
// provider is its class or a class above it, as the catalogue of a kernel that has booted has
// them all. What a bus's drivers make is not always a class any personality is of (a disk's
// driver makes an IOMedia, which the partition schemes and the filesystems are drivers of), so
// catalogueBusDrivers, which follows the personalities' classes, does not reach those.
// IOService's own and IOResources' are left to the searches that start them
// (hookResourceMatching, startDeviceDrivers).
func (k *kextHost) catalogueDriversOf(service uint64) {
	info := k.m.bundleInfo()
	if info == nil {
		return
	}
	var tables []any
	for class := k.objectClassName(service); class != "" && class != "IOService" && class != resourcesClass; class = k.superClassOf(class) {
		for _, pers := range info.byProvider[class] {
			key := pers.bundle + "\x00" + pers.name
			if k.catalogued[key] {
				continue
			}
			k.catalogued[key] = true
			tables = append(tables, catalogueTable(pers))
		}
	}
	if len(tables) > 0 {
		saved := k.saveRegs()
		k.addDrivers(tables, false)
		k.restoreRegs(saved)
	}
}
