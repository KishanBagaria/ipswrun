package emulator

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-plist"
)

// IOResources is the kernel's own service that stands for what the system has without any
// hardware behind it: a resource is a property of it, and a driver whose personality names
// IOResources as its provider is started once the resources it asks for (IOResourceMatch) are
// there. A program publishes a resource by setting a property of it (scsid does, to have the
// driver of the SCSI subsystem's globals started), which the kernel lets root do, or a program
// entitled to (XNU's IOResources::setProperties, iokit/Kernel/IOService.cpp).
//
// It is here as far as that: found by a search for its class, saying its class, and taking
// properties. The resources a Mac's kernel and drivers publish as it starts are not here, so a
// driver that asks for one of them beside one a program published stops the run.
const (
	resourcesClass       = "IOResources"
	resourcesEntitlement = "com.apple.private.iokit.ioresources.setproperty" // kIOResourcesSetPropertyKey
)

type ioResources struct{}

func (ioResources) released() {}

// found is a reply that hands over a right to it, the same port each time.
func (ioResources) found(p *Process) migReply {
	if p.m.ioResources == nil || p.m.ioResources.dead {
		p.m.ioResources = &port{m: p.m, object: ioResources{}}
	}
	return migPort(p.sendRight(p.m.ioResources))
}

func (o ioResources) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2816: // io_service_close requires a connection, not a service
		return migCode(ioReturnBadArgument), true
	case 2800: // io_object_get_class
		return migName(resourcesClass), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		conforms := class == resourcesClass || findsEveryService(class)
		return migData(le32(uint32(truth(conforms)))), true
	case 2888: // io_registry_entry_get_properties_bin_buf
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		// limit(diverge): IOResources 2888 returns only IOKit, IOBSD (as "IOService", per IOService::publishResource default), and run-published resources, omitting other boot-published kernel resources.
		all := make(map[string]any, len(kernelResources)+len(p.m.resources))
		for _, key := range kernelResources {
			all[key] = "IOService"
		}
		maps.Copy(all, p.m.resources)
		props := make([]ioProp, 0, len(all))
		for _, key := range slices.Sorted(maps.Keys(all)) {
			props = append(props, ioProp{key, all[key]})
		}
		return p.migSerialized(serializeIODict(props), buf, room), true
	case 2889: // io_registry_entry_get_property_bin_buf
		_, name := r.name(), r.name()
		options := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		// Another name for its class, which a library asks before it says an object's class
		// and only a driver outside the kernel has (measured as not there on macOS 27.2.1).
		if name == "IOClassNameOverride" && options&1 == 0 {
			return migCode(ioReturnNotFound), true
		}
	case 2828: // io_registry_entry_set_properties
		data, ok, code := p.readSetProperties(body)
		if !ok {
			return migCode(code), true
		}
		v, _, parsed := ioUnserialize(data)
		if !parsed {
			return migData(le32(ioReturnBadArgument)), true
		}
		if p.uid != 0 && !p.hasEntitlementAny(resourcesEntitlement) {
			return migData(le32(ioReturnNotPrivileged)), true
		}
		d, isDict := v.(map[string]any)
		if !isDict {
			return migData(le32(ioReturnBadArgument)), true
		}
		for _, key := range slices.Sorted(maps.Keys(d)) {
			p.m.publishResource(p, key, d[key])
		}
		return migData(le32(0)), true
	}
	return migReply{}, false
}

// publishResource gives IOResources a property and starts the drivers that waited for it, as
// IOService::publishResource does by registering IOResources anew.
func (m *Machine) publishResource(p *Process, key string, value any) {
	p.note("  IOKit resource %s published", key)
	if m.resources == nil {
		m.resources = map[string]any{}
	}
	m.resources[key] = value
	// IOResources was already registered at boot. A new property
	// publishes it again, without repeating either first event.
	m.notifyResources("IOServicePublish")
	// limit(source-only): XNU publishResource registers the existing service again. Late publication after the first match was not measured natively.
	m.resourcesRegistered(p)
	m.startResourceMatches(p, key, value)
	m.notifyResources("IOServiceMatched")
}

func (m *Machine) startResourceMatches(p *Process, key string, value any) {
	k := m.ensureKext(p)
	if k == nil {
		return
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	provider := k.resourcesObject()
	if provider != 0 {
		if set := k.virtualMethod(provider, "__ZTV15IORegistryEntry", "__ZN15IORegistryEntry11setPropertyEPKcP8OSObject"); set != 0 {
			if obj := k.goToOSObject(value); obj != 0 {
				name := k.allocCString(key)
				k.call(set, provider, name, obj)
				k.free(name)
				k.releaseOSObject(obj)
			}
		}
	}
	for _, pers := range k.resourcePersonalities() {
		if !slices.Contains(pers.resources, key) || k.categories[pers.category] {
			continue
		}
		for _, other := range pers.resources {
			if _, there := m.resources[other]; !there {
				stopKind(StopUnimplemented, "the driver %s of %s waits for the resource %s beside %s: whether a %s has it is not known",
					pers.class, pers.bundle, other, key, m.cfg.Cache.Platform)
			}
		}
		if provider == 0 {
			stopKind(StopUnimplemented, "the driver %s of %s is to start on IOResources, which this kernel's image does not name", pers.class, pers.bundle)
		}
		if err := k.startDriver(pers, provider); err != nil {
			stopKind(StopUnimplemented, "kext host: starting %s of %s: %v", pers.class, pers.bundle, err)
		}
	}
}

// kernelResources are the resources the kernel itself publishes on IOResources as it starts,
// whatever the machine: IOKit, once power management's root is published
// (IOService::publishPMRootDomain, iokit/Kernel/IOService.cpp), and IOBSD, once BSD is up and
// before any process is (IOKitBSDInit, from bsd_init).
var kernelResources = []string{"IOKit", "IOBSD"}

// IOResources publishes the two boot resources before any job starts.
// Explicit publications, including false, override those values.
func (m *Machine) resourceValue(name string) (any, bool) {
	if v, ok := m.resources[name]; ok {
		return v, true
	}
	return "IOService", slices.Contains(kernelResources, name)
}

func (m *Machine) matchesResources(d map[string]any) bool {
	if class, ok := d["IOProviderClass"]; ok && class != resourcesClass {
		return false
	}
	if name, ok := d["IONameMatch"]; ok && name != resourcesClass {
		return false
	}
	// IOClass and IORegistryName are not generic selectors in matchInternal
	// and IOResources ignores them (resourcematch.c).
	if path, ok := d["IOPathMatch"]; ok && path != "IOService:/IOResources" {
		return false
	}
	return matchProperties(d, m.resourceValue)
}

// serviceAliases maps runtime names registered via IORegistryEntry::setName in driver code
// (outside __PRELINK_INFO personalities) back to the personality's IOClass.
// On iOS, IOSurfaceRoot::start calls setName("IOCoreSurfaceRoot").
var serviceAliases = map[string]string{
	"IOCoreSurfaceRoot": "IOSurfaceRoot",
}

func canonicalServiceName(name string) string {
	if alias, ok := serviceAliases[name]; ok {
		return alias
	}
	return name
}

// startDriverOf starts the driver of a class that the kernel would have started on IOResources
// as the system started, the first time a program looks for that class: one whose personality
// waits only for resources the kernel publishes itself or a program has published. One that
// waits for a resource no code of the kernelcache names (see namedByCode) is not started, the
// resource being a program's to publish, and the search finds nothing, as a Mac's does before
// scsid publishes the SCSI subsystem's. A driver of the class that waits for any other resource
// stops the run, whether the machine has it being unknown.
func (m *Machine) startDriverOf(p *Process, class string) {
	class = canonicalServiceName(class)
	info := m.bundleInfo()
	m.startDeviceDriversOf(p, class)
	if info == nil || !slices.ContainsFunc(info.personalities, func(pers kextPersonality) bool { return pers.class == class }) {
		return
	}
	k := m.ensureKext(p)
	if k == nil || k.drivers[class] != 0 || k.services[class] != 0 {
		return
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	for _, pers := range k.resourcePersonalities() {
		if pers.class != class || k.categories[pers.category] {
			continue
		}
		waits := false
		for _, key := range pers.resources {
			if k.hasResource(key) {
				continue
			}
			if !info.namedByCode[key] { // only a program publishes it, and none has
				waits = true
				continue
			}
			stopKind(StopUnimplemented, "the driver %s of %s waits for the resource %s: whether a %s has it is not known",
				pers.class, pers.bundle, key, m.cfg.Cache.Platform)
		}
		if waits {
			continue
		}
		provider := k.resourcesObject()
		if provider == 0 {
			stopKind(StopUnimplemented, "the driver %s of %s is to start on IOResources, which this kernel's image does not name", pers.class, pers.bundle)
		}
		if p != nil { // a snapshot's warmup starts drivers before any program runs
			p.note("  IOKit driver %s of %s started on IOResources", pers.class, pers.bundle)
		}
		if err := k.startDriver(pers, provider); err != nil {
			stopKind(StopUnimplemented, "kext host: starting %s of %s: %v", pers.class, pers.bundle, err)
		}
	}
}

// startDeviceDriversOf starts, the first time a program looks for a class, the drivers of the
// device tree's devices that are a kind of it, as a kext's looking for one does (see
// startDeviceDrivers; a search of every service starts none): where the kernel's own IOKit has
// booted, and the kext host is up or the kernelcache has such a driver.
func (m *Machine) startDeviceDriversOf(p *Process, class string) {
	if class == "" || findsEveryService(class) || m.cfg.OS["model"] == "" || m.device() == nil {
		return
	}
	if _, boots := avpUtilStorageAt[m.cfg.OS["model"]]; !boots {
		return
	}
	k := m.ensureKext(p)
	if k == nil || !k.bootsIOKit() || k.lookedFor[class] {
		return
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	k.startDeviceDrivers(class)
	k.settleGfx()
}

// hookResourceMatching runs, before the kernel makes a dictionary that matches a resource on
// IOResources (IOService::resourceMatching, which IOService::waitForService and
// IOPlatformExpert::callPlatformFunction wait on), the driver of that name the kernel would have
// started on IOResources as the system started (AppleKeyStore on a VirtualMac2,1 waits for the
// platform function AppleVirtualPlatformXART, a driver on IOResources that publishes itself).
// The host starts such drivers when they are first looked for, not at boot; one that waits for a
// resource neither the kernel nor a program has published is left, and the wait goes on as the
// kernel has it.
func (k *kextHost) hookResourceMatching() {
	for _, sym := range []string{
		"__ZN9IOService16resourceMatchingEPK8OSStringP12OSDictionary",
		"__ZN9IOService16resourceMatchingEPK8OSString11OSSharedPtrI12OSDictionaryE",
		"__ZN9IOService16resourceMatchingEPKcP12OSDictionary",
		"__ZN9IOService16resourceMatchingEPKc11OSSharedPtrI12OSDictionaryE",
	} {
		if fn := k.symByName[sym]; fn != 0 && strings.Contains(sym, "OSString") {
			k.patchAddr(fn, "IOService::resourceMatching", kpiResourceMatchingOSString)
		} else if fn != 0 {
			k.patchAddr(fn, "IOService::resourceMatching", kpiResourceMatchingCString)
		}
	}
}

// kpiResourceMatchingOSString and kpiResourceMatchingCString are IOService::resourceMatching of a
// name given as an OSString and as a C string: they start the driver of that name, and the kernel's
// own resourceMatching then goes on.
func kpiResourceMatchingOSString(k *kextHost) { k.resourceMatching(true) }
func kpiResourceMatchingCString(k *kextHost)  { k.resourceMatching(false) }

func (k *kextHost) resourceMatching(byString bool) {
	saved := k.saveRegs()
	name := ""
	if arg := k.x(0); arg != 0 && !byString {
		name = k.cstr(arg)
	} else if getCStr := k.symByName["__ZNK8OSString16getCStringNoCopyEv"]; arg != 0 && getCStr != 0 {
		name = k.cstr(k.call(getCStr, arg))
	}
	k.startResourceDriver(name)
	k.restoreRegs(saved)
	k.passThrough = true
}

// startResourceDriver starts the driver of the class on IOResources, if one is to start there,
// has not, and waits only for resources that are there: one a kext waits for by its resource
// (IOService::resourceMatching) or by its class (IOService::serviceMatching, as AppleKeyStore
// waits for AppleCredentialManager). A driver of a subclass of the class looked for is not
// started: telling a bundle's classes apart needs its code run.
func (k *kextHost) startResourceDriver(class string) {
	if class == "" || k.drivers[class] != 0 || k.m == nil {
		return
	}
	if _, published := k.m.resources[class]; published {
		return
	}
	provider := uint64(0)
	for _, pers := range k.resourcePersonalities() {
		if pers.class != class || k.categories[pers.category] {
			continue
		}
		if slices.ContainsFunc(pers.resources, func(key string) bool { return !k.hasResource(key) }) {
			continue
		}
		if provider == 0 {
			if provider = k.resourcesObject(); provider == 0 {
				return
			}
		}
		if k.caller != nil {
			k.caller.note("  IOKit driver %s of %s started on IOResources", pers.class, pers.bundle)
		}
		if err := k.startDriver(pers, provider); err != nil {
			stopKind(StopUnimplemented, "kext host: starting %s of %s: %v", pers.class, pers.bundle, err)
		}
	}
}

// hasResource says whether IOResources has the property: one a program published, one the kernel
// publishes as it starts (kernelResources), or one the kernel's own code has published since, which
// only a resource some code of the kernelcache names can be (see namedByCode).
func (k *kextHost) hasResource(key string) bool {
	if _, ok := k.m.resourceValue(key); ok {
		return true
	}
	info := k.m.bundleInfo()
	return info != nil && info.namedByCode[key] && k.publishedByKernel(key)
}

// publishedByKernel says whether the kernel's own code has given IOResources the property, on a
// machine whose devices' drivers run, IOKit having been brought up whole (bootsIOKit). IONVRAM is
// there once the NVRAM has its controller (IOPlatformExpert::registerNVRAMController, which
// IONVRAMController::start calls), which is started here if it has not been.
func (k *kextHost) publishedByKernel(key string) bool {
	if !k.bootsIOKit() || !k.m.modelsDevices() {
		return false
	}
	if key == "IONVRAM" {
		k.startDeviceDrivers("IONVRAMController")
	}
	resources := k.resourcesObject()
	if resources == 0 {
		return false
	}
	get := k.virtualMethod(resources, "__ZTV15IORegistryEntry", "__ZNK15IORegistryEntry11getPropertyEPKc")
	if get == 0 {
		return false
	}
	name := k.allocCString(key)
	defer k.free(name)
	return k.call(get, resources, name) != 0
}

// resourcesObject is the kernel's own IOResources, which its IOService::initialize made.
func (k *kextHost) resourcesObject() uint64 {
	if obj := k.services["IOResources"]; obj != 0 {
		return obj
	}
	if fn := k.symByName["__ZN9IOService18getResourceServiceEv"]; fn != 0 {
		if obj := k.call(fn); obj != 0 {
			k.services["IOResources"] = obj
			return obj
		}
	}
	return 0
}

// kextPersonality is one of a bundle's IOKitPersonalities whose provider is IOResources.
type kextPersonality struct {
	bundle, name, class, category string
	resources                     []string // IOResourceMatch; none: started at boot
	table                         map[string]any
}

// passiveMatchKeys are the keys of a personality the kernel holds against the provider besides
// its class (IOService::matchInternal); IOResources adds IOResourceMatch and IOResourceMatched.
var passiveMatchKeys = []string{"IONameMatch", "IOPropertyMatch", "IOPropertyExistsMatch", "IOPathMatch", "IORegistryEntryID",
	"IOParentMatch", "IOLocationMatch", "IOMatchedServiceCountMatch", "IOResourceMatched", "IOUserServerName"}

// resourcePersonalities are the personalities of the kernelcache's own bundles on IOResources,
// those that start at boot and those that wait for a resource (see bundleInfo).
func (k *kextHost) resourcePersonalities() []kextPersonality {
	info := k.m.bundleInfo()
	if info == nil {
		stopKind(StopUnimplemented, "kext host: the kernelcache carries no information of its bundles (__PRELINK_INFO)")
	}
	k.libraries = info.libraries
	return info.personalities
}

// kernelBundles is what the kernelcache carries of its bundles (__PRELINK_INFO), which the
// kernel's catalogue starts from: the bundles each needs, and the personalities on IOResources,
// with the resources each waits for.
type kernelBundles struct {
	libraries     map[string][]string
	kmodInfo      map[string]uint64 // where each bundle's kmod_info is, unslid (_PrelinkKmodInfo)
	codeless      map[string]bool   // bundles with no executable (no CFBundleExecutable), only personalities
	personalities []kextPersonality
	byProvider    map[string][]kextPersonality // every personality, by its IOProviderClass
	// namedByCode is whether a resource a personality on IOResources waits for is named
	// anywhere in the kernelcache but its bundles' information: one that is not can be published
	// by no kext of it (IOService::publishResource takes the name), only by a program. On macOS
	// 27.2.1 com.apple.iokit.SCSISubsystemGlobals is named once in the kernelcache, by the
	// personality that waits for it, and on the system volume by that kext's Info.plist and by
	// scsid alone.
	// limit(unmeasured): a resource a kext names only in pieces, or that a kext outside the kernelcache publishes, is taken as a program's to publish.
	namedByCode map[string]bool
}

func prelinkInfo(f *macho.File, kc []byte) ([]byte, []any, error) {
	sec := f.Section("__PRELINK_INFO", "__info")
	if sec == nil || uint64(sec.Offset) > uint64(len(kc)) || sec.Size > uint64(len(kc))-uint64(sec.Offset) {
		return nil, nil, nil
	}
	raw := kc[sec.Offset : uint64(sec.Offset)+sec.Size]
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	var info map[string]any
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		return nil, nil, err
	}
	bundles, _ := info["_PrelinkInfoDictionary"].([]any)
	return raw, bundles, nil
}

// bundleInfo reads what the kernelcache carries of its bundles, once, without starting the kext
// host; nil where there is no kernelcache of bundles (MH_FILESET).
func (m *Machine) bundleInfo() *kernelBundles {
	if m.bundlesRead {
		return m.bundles
	}
	m.bundlesRead = true
	kc, err := m.readKernelCache()
	if err != nil {
		stopf("kext host: cannot read kernelcache: %v", err)
	}
	if len(kc) == 0 {
		return nil
	}
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil || f.FileHeader.Type != 0xc { // MH_FILESET
		return nil
	}
	raw, bundles, err := prelinkInfo(f, kc)
	if err != nil {
		stopKind(StopUnimplemented, "kext host: the kernelcache's information of its bundles is not read: %v", err)
	}
	if raw == nil {
		return nil
	}
	b := &kernelBundles{libraries: map[string][]string{}, kmodInfo: map[string]uint64{}, codeless: map[string]bool{}, byProvider: map[string][]kextPersonality{}}
	for _, one := range bundles {
		bundle, _ := one.(map[string]any)
		id, _ := bundle["CFBundleIdentifier"].(string)
		if id == "" {
			continue
		}
		if exe, _ := bundle["CFBundleExecutable"].(string); exe == "" {
			b.codeless[id] = true
		}
		if libs, ok := bundle["OSBundleLibraries"].(map[string]any); ok {
			b.libraries[id] = slices.Sorted(maps.Keys(libs))
		}
		switch at := bundle["_PrelinkKmodInfo"].(type) {
		case uint64:
			b.kmodInfo[id] = at
		case int64:
			b.kmodInfo[id] = uint64(at)
		}
		all, _ := bundle["IOKitPersonalities"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(all)) {
			table, _ := all[name].(map[string]any)
			provider, _ := table["IOProviderClass"].(string)
			if class, _ := table["IOClass"].(string); provider != "" && class != "" {
				b.byProvider[provider] = append(b.byProvider[provider], kextPersonality{bundle: id, name: name, class: class, table: table})
			}
			if provider != resourcesClass {
				continue
			}
			pers := kextPersonality{bundle: id, name: name, table: table}
			pers.class, _ = table["IOClass"].(string)
			pers.category, _ = table["IOMatchCategory"].(string)
			if pers.category == "" {
				pers.category = "IODefaultMatchCategory"
			}
			switch match := table["IOResourceMatch"].(type) {
			case string:
				pers.resources = []string{match}
			case []any:
				for _, one := range match {
					if s, ok := one.(string); ok {
						pers.resources = append(pers.resources, s)
					}
				}
			}
			// One that asks for no resource matches IOResources itself, which the kernel
			// registers as it starts, so it starts at boot.
			if pers.class == "" || slices.ContainsFunc(passiveMatchKeys, func(key string) bool { _, has := table[key]; return has }) {
				continue
			}
			b.personalities = append(b.personalities, pers)
		}
	}
	b.namedByCode = map[string]bool{}
	for _, pers := range b.personalities {
		for _, key := range pers.resources {
			if _, done := b.namedByCode[key]; !done {
				name := []byte(key)
				b.namedByCode[key] = bytes.Count(kc, name) > bytes.Count(raw, name)
			}
		}
	}
	m.bundles = b
	return b
}

const namingBundle = "com.apple.iokit.IOSurface"

// loadBundle maps a bundle of the kernelcache and runs what it runs when loaded, after the
// bundles it says it needs. The kernel's own parts (com.apple.kpi.*) are in the kernel.
func (k *kextHost) loadBundle(id string, depth int) error {
	if k.inited[id] || strings.HasPrefix(id, "com.apple.kpi.") || id == "com.apple.kernel" {
		return nil
	}
	if depth > 32 {
		return fmt.Errorf("the bundles %s needs go round", id)
	}
	if k.libraries == nil && k.m != nil {
		if info := k.m.bundleInfo(); info != nil {
			k.libraries = info.libraries
		}
	}
	// Where the kernelcache has no names, many of the kernel's functions are known by how IOSurface
	// calls them (resolveIOSurfaceBundle), so it is loaded first. Every device loads it as it boots.
	if k.isIOS && depth == 0 && id != namingBundle {
		if err := k.loadBundle(namingBundle, depth+1); err != nil {
			return fmt.Errorf("load %s for the kernel's names: %w", namingBundle, err)
		}
	}
	for _, lib := range k.libraries[id] {
		if err := k.loadBundle(lib, depth+1); err != nil {
			return err
		}
	}
	// A bundle with no executable has nothing to load (OSKext::load of a codeless kext).
	if info := k.m.bundleInfo(); info != nil && info.codeless[id] {
		k.inited[id] = true
		return nil
	}
	sub, err := k.loadAdditionalKext(id)
	if err != nil {
		return err
	}
	if shapes := os.Getenv("IPSWRUN_KEXT_SHAPES"); shapes != "" && shapes != "fairplay" && !k.isIOS && id == "com.apple.iokit.IOSurface" {
		return k.checkShapes()
	}
	// The kernel keeps the name preModLoad is given, uncopied, until postModLoad has made a
	// symbol of it, and that symbol until it is released there; it is the kext's own, so it
	// stays as long as the bundle does.
	var handle uint64
	pre, post := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"], k.symByName["__ZN11OSMetaClass11postModLoadEPv"]
	if pre != 0 {
		handle = k.call(pre, k.allocCString(id))
	}
	if err := k.runModInit(sub, id); err != nil {
		return err
	}
	if post != 0 && handle != 0 {
		k.call(post, handle)
	}
	k.inited[id] = true
	return k.startKmod(id)
}

// Where kmod_info keeps the kext's address and its start function: after next, info_version,
// id, name[64], version[64], reference_count and reference_list, then address, size, hdr_size
// and start (osfmk/mach/kmod.h, packed to 4 bytes).
const (
	kmodInfoAddress = 0x9c
	kmodInfoStart   = 0xb4
)

// startKmod runs a bundle's own start function, as OSKext::start does once its C++ constructors
// have run: kmod_info->start(kmod_info, NULL), which is the C++ kexts' stub, or the kext's own
// (corecrypto's registers the kernel's crypto functions and random number generator).
func (k *kextHost) startKmod(id string) error {
	var at uint64
	if k.m != nil {
		if info := k.m.bundleInfo(); info != nil {
			at = info.kmodInfo[id]
		}
	}
	if at == 0 {
		return nil
	}
	info := k.toEL0(at)
	// Where the kext is, slid as the kernel slides it when it reads a prelinked kext's
	// information (OSKext::initWithPrelinkedInfoDict); it is the kext's own header, which
	// corecrypto's integrity test reads.
	address := k.u64(info + kmodInfoAddress)
	if address == 0 {
		stopKind(StopUnimplemented, "kext host: the kmod_info of %s says not where it is, which the kernel then takes from the prelinked executable", id)
	}
	k.write(info+kmodInfoAddress, le64(k.toEL0(address)))
	start := k.u64(info + kmodInfoStart)
	if start == 0 {
		return nil
	}
	if ret := uint32(k.call(start, info, 0)); ret != 0 {
		return fmt.Errorf("its start returned %#x", ret)
	}
	return nil
}

// startDriver makes a driver of a personality and starts it on its provider, in the order of
// the kernel's IOService::probeCandidates and startCandidate: made by its class's name, given
// the personality, attached and asked whether it is the one (probe), then attached and started.
func (k *kextHost) startDriver(pers kextPersonality, provider uint64) error {
	if k.categories[pers.category] { // a driver of its category has started, perhaps from the kernel's code its caller ran
		return nil
	}
	if err := k.loadBundle(pers.bundle, 0); err != nil {
		return err
	}
	method := func(obj uint64, table, name string) (uint64, error) {
		fn := k.virtualMethod(obj, table, name)
		if fn == 0 {
			return 0, fmt.Errorf("%s is not found among its functions", name)
		}
		return fn, nil
	}
	props := k.goToOSObject(pers.table)
	if props == 0 {
		return fmt.Errorf("its personality %s is not made into the kernel's objects", pers.name)
	}
	defer k.releaseOSObject(props)
	inst := k.allocClass(pers.class)
	if inst == 0 {
		return fmt.Errorf("no class of that name after its bundle was loaded")
	}
	init, err := method(inst, "__ZTV9IOService", "__ZN9IOService4initEP12OSDictionary")
	if err != nil {
		return err
	}
	if k.call(init, inst, props)&0xff == 0 {
		return fmt.Errorf("init refused the personality")
	}
	setProperty, err := method(inst, "__ZTV15IORegistryEntry", "__ZN15IORegistryEntry11setPropertyEPKcP8OSObject")
	if err != nil {
		return err
	}
	set := func(key string, value any) {
		obj := k.goToOSObject(value)
		name := k.allocCString(key)
		k.call(setProperty, inst, name, obj)
		k.free(name)
		k.releaseOSObject(obj)
	}
	set("IOMatchCategory", pers.category)
	attach, err := method(inst, "__ZTV9IOService", "__ZN9IOService6attachEPS_")
	if err != nil {
		return err
	}
	detach, err := method(inst, "__ZTV9IOService", "__ZN9IOService6detachEPS_")
	if err != nil {
		return err
	}
	probe, err := method(inst, "__ZTV9IOService", "__ZN9IOService5probeEPS_Pi")
	if err != nil {
		return err
	}
	start, err := method(inst, "__ZTV9IOService", "__ZN9IOService5startEPS_")
	if err != nil {
		return err
	}
	if k.call(attach, inst, provider)&0xff == 0 {
		return fmt.Errorf("attach to IOResources failed")
	}
	var score uint64
	switch n := pers.table["IOProbeScore"].(type) {
	case uint64:
		score = n
	case int64:
		score = uint64(n)
	}
	scoreAt := k.mallocZero(8)
	k.write(scoreAt, le32(uint32(score)))
	chosen := k.call(probe, inst, provider, scoreAt)
	score = uint64(k.u32(scoreAt))
	k.free(scoreAt)
	k.call(detach, inst, provider)
	if chosen == 0 {
		k.releaseOSObject(inst)
		return nil // the driver says it is not the one, and nothing is started
	}
	if chosen != inst {
		return fmt.Errorf("probe names another driver in its place")
	}
	set("IOProbeScore", uint64(uint32(score)))
	if k.call(attach, inst, provider)&0xff == 0 {
		return fmt.Errorf("attach to IOResources failed")
	}
	if k.call(start, inst, provider)&0xff == 0 {
		k.call(detach, inst, provider)
		k.releaseOSObject(inst)
		return nil // as the kernel leaves a driver that would not start
	}
	k.categories[pers.category] = true
	k.drivers[pers.class] = inst
	if pers.class == "AppleKeyStore" {
		k.restoreKeys()
	}
	if os.Getenv("IPSWRUN_KEXT_SHAPES") == "fairplay" && !k.isIOS && pers.bundle == "com.apple.driver.FairPlayIOKit" {
		return k.checkShapes()
	}
	return nil
}

func kpiIOResourcesGetWorkLoop(k *kextHost) {
	// Without a platform expert (!bootsIOKit()), IOResources::getWorkLoop() would dereference a
	// nil gPlatform pointer when invoked on the gIOResources singleton. Real XNU returns the
	// platform's shared IOWorkLoop* (never NULL); lazily allocate and cache one via workLoop().
	if k.rootNub == 0 && k.x(0) != 0 && k.x(0) == k.services["IOResources"] {
		if k.resourcesWorkLoop == 0 {
			fn := k.symByName["__ZN10IOWorkLoop8workLoopEv"]
			if fn == 0 {
				stopKind(StopUnimplemented, "kext IOResources::getWorkLoop: IOWorkLoop::workLoop not found")
			}
			k.resourcesWorkLoop = k.call(fn)
			if k.resourcesWorkLoop == 0 {
				stopKind(StopUnimplemented, "kext IOResources::getWorkLoop: IOWorkLoop::workLoop returned NULL")
			}
		}
		k.setX(0, k.resourcesWorkLoop)
		return
	}
	k.passThrough = true
}

// kpiGetPMRootDomain is IOService::getPMRootDomain: the kernel's root power domain, which the
// platform expert makes as it starts (IOPlatformExpert::PMInstantiatePowerDomains: made, put
// under the platform, and started). The host has no platform expert started, and no power
// management (PMinit does nothing, see installKPITraps), which the root domain's start sets up
// and runs on: it is made the first time a kext asks for it, and put under the root of the
// service plane, the platform expert's device, and is not started.
func kpiGetPMRootDomain(k *kextHost) {
	if k.rootDomain == 0 {
		k.rootDomain = k.makePMRootDomain()
	}
	k.setX(0, k.rootDomain)
}

// kpiGetPlatform is IOService::getPlatform where no platform expert has started (!bootsIOKit).
// A real kernel always has one, so a kext uses what it is given without looking: AppleKeyStore's
// secureRoot, which opening its user client goes through, asks it callPlatformFunction("SecureRoot"),
// whether the system's root is secure. The kernel's own power management only keeps the answer.
func kpiGetPlatform(k *kextHost) {
	id := k.bundleAt(k.lr())
	if id == "com.apple.kernel" {
		// The kernel gets what its own global holds: the function runs on where it starts with a
		// hint, and where it starts with the load itself (adrp; ldr x0; ret) the host does the load.
		fn := k.symByName["__ZN9IOService11getPlatformEv"]
		w := k.origWord(fn)
		if w&0xFFFFF01F == 0xD503201F {
			k.passThrough = true
			return
		}
		rd, page, adrp := decodeADRP(fn, w)
		if ldr := k.origWord(fn + 4); adrp && ldr&0xFFC003FF == 0xF9400000|rd<<5 && k.origWord(fn+8) == 0xD65F03C0 {
			k.setX(0, k.u64(page+uint64(ldr>>10&0xFFF)*8))
			return
		}
		stopKind(StopUnimplemented, "kext host: IOService::getPlatform is neither a hint nor a load of the platform expert's global (%#08x)", w)
	}
	stopKind(StopUnimplemented, "kext host: %s asks for the platform expert (IOService::getPlatform), and none has started: IOKit is not brought up as on the device", cmp.Or(id, "a kext"))
}

func (k *kextHost) makePMRootDomain() uint64 {
	construct, serviceRoot := k.symByName["__ZN14IOPMrootDomain9constructEv"], k.symByName["__ZN9IOService14getServiceRootEv"]
	if construct == 0 || serviceRoot == 0 {
		stopKind(StopUnimplemented, "kext host: a kext asks for the root power domain, and IOPMrootDomain::construct or IOService::getServiceRoot is not among the kernel's functions")
	}
	platform := k.call(serviceRoot)
	if platform == 0 {
		platform = k.makeServiceRoot()
	}
	root := k.call(construct)
	if root == 0 {
		stopKind(StopUnimplemented, "kext host: IOPMrootDomain::construct made no root power domain")
	}
	attach := k.virtualMethod(root, "__ZTV9IOService", "__ZN9IOService6attachEPS_")
	if attach == 0 || k.call(attach, root, platform)&0xff == 0 {
		stopKind(StopUnimplemented, "kext host: the root power domain would not attach to the platform expert's device")
	}
	return root
}

// makeServiceRoot makes the root of the service plane as StartIOKit does: the platform
// expert's device, made from the device tree's root and attached to nothing, which makes it the
// root (IOService::attach). The host has no device tree, and the device is made without one,
// which IOPlatformExpertDevice::init(NULL) does by IOService's init alone.
func (k *kextHost) makeServiceRoot() uint64 {
	dev := k.allocClass("IOPlatformExpertDevice")
	if dev == 0 {
		stopKind(StopUnimplemented, "kext host: the root of the service plane is to be made, and IOPlatformExpertDevice is not among the kernel's classes")
	}
	init := k.virtualMethod(dev, "__ZTV9IOService", "__ZN9IOService4initEP12OSDictionary")
	attach := k.virtualMethod(dev, "__ZTV9IOService", "__ZN9IOService6attachEPS_")
	if init == 0 || attach == 0 || k.call(init, dev, 0)&0xff == 0 || k.call(attach, dev, k.rootProvider(attach))&0xff == 0 {
		stopKind(StopUnimplemented, "kext host: the platform expert's device would not be made the root of the service plane")
	}
	return dev
}

// rootProvider is what IOService::attach is given to make a service the root: nothing in the
// kernel the source is of, and in later ones the object attach first holds its provider against
// (a global it loads and compares the provider with before all else).
func (k *kextHost) rootProvider(attach uint64) uint64 {
	var page [32]uint64
	var loaded [32]uint64
	for i := range 16 {
		pc := attach + uint64(i*4)
		w := k.u32(pc)
		switch {
		case w&0x9F000000 == 0x90000000: // adrp
			imm := int64((w>>29&3)|(w>>5&0x7FFFF)<<2) << 43 >> 31
			page[w&0x1F] = uint64(int64(pc&^0xFFF) + imm)
		case w&0xFFC00000 == 0xF9400000: // ldr xt, [xn, #imm]
			if rn := w >> 5 & 0x1F; page[rn] != 0 {
				loaded[w&0x1F] = k.u64(page[rn] + uint64(w>>10&0xFFF)*8)
			}
		case w&0xFFE0FC1F == 0xEB00001F: // cmp xn, xm
			rn, rm := w>>5&0x1F, w>>16&0x1F
			if rn == 1 && loaded[rm] != 0 {
				return loaded[rm]
			}
			if rm == 1 && loaded[rn] != 0 {
				return loaded[rn]
			}
		}
	}
	return 0
}
