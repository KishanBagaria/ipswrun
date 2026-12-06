package emulator

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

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
	case 2800: // io_object_get_class
		return migName(resourcesClass), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		conforms := class == resourcesClass || class == "IOService" || class == "IORegistryEntry" || class == "OSObject"
		return migData(le32(uint32(truth(conforms)))), true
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

// resourcesObject is the kernel's own IOResources, which its IOService::initialize made.
func (k *kextHost) resourcesObject() uint64 {
	if fn := k.symByName["__ZN9IOService18getResourceServiceEv"]; fn != 0 {
		return k.call(fn)
	}
	return 0
}

// kextPersonality is one of a bundle's IOKitPersonalities whose provider is IOResources.
type kextPersonality struct {
	bundle, name, class, category string
	resources                     []string // IOResourceMatch
	table                         map[string]any
}

// passiveMatchKeys are the keys of a personality the kernel holds against the provider besides
// its class (IOService::matchInternal); IOResources adds IOResourceMatch and IOResourceMatched.
var passiveMatchKeys = []string{"IONameMatch", "IOPropertyMatch", "IOPropertyExistsMatch", "IOPathMatch", "IORegistryEntryID",
	"IOParentMatch", "IOLocationMatch", "IOMatchedServiceCountMatch", "IOResourceMatched", "IOUserServerName"}

// resourcePersonalities are the personalities of the kernelcache's own bundles that wait for a
// resource on IOResources, read from the information the kernelcache carries of each bundle
// (__PRELINK_INFO): the kernel's catalogue starts from the same.
func (k *kextHost) resourcePersonalities() []kextPersonality {
	if k.personalitiesRead {
		return k.personalities
	}
	k.personalitiesRead = true
	sec := k.kcFile.Section("__PRELINK_INFO", "__info")
	if sec == nil || uint64(sec.Offset)+sec.Size > uint64(len(k.kc)) {
		stopKind(StopUnimplemented, "kext host: the kernelcache carries no information of its bundles (__PRELINK_INFO)")
	}
	raw := k.kc[sec.Offset : uint64(sec.Offset)+sec.Size]
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	var info map[string]any
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		stopKind(StopUnimplemented, "kext host: the kernelcache's information of its bundles is not read: %v", err)
	}
	bundles, _ := info["_PrelinkInfoDictionary"].([]any)
	k.libraries = map[string][]string{}
	for _, b := range bundles {
		bundle, _ := b.(map[string]any)
		id, _ := bundle["CFBundleIdentifier"].(string)
		if id == "" {
			continue
		}
		if libs, ok := bundle["OSBundleLibraries"].(map[string]any); ok {
			k.libraries[id] = slices.Sorted(maps.Keys(libs))
		}
		all, _ := bundle["IOKitPersonalities"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(all)) {
			table, _ := all[name].(map[string]any)
			if provider, _ := table["IOProviderClass"].(string); provider != resourcesClass {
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
			if len(pers.resources) == 0 || pers.class == "" {
				continue
			}
			for _, key := range passiveMatchKeys {
				if _, has := table[key]; has {
					pers.resources = nil
				}
			}
			if pers.resources != nil {
				k.personalities = append(k.personalities, pers)
			}
		}
	}
	return k.personalities
}

// loadBundle maps a bundle of the kernelcache and runs what it runs when loaded, after the
// bundles it says it needs. The kernel's own parts (com.apple.kpi.*) are in the kernel.
func (k *kextHost) loadBundle(id string, depth int) error {
	if k.inited[id] || k.loadedKexts[id] || strings.HasPrefix(id, "com.apple.kpi.") || id == "com.apple.kernel" {
		return nil
	}
	if depth > 32 {
		return fmt.Errorf("the bundles %s needs go round", id)
	}
	for _, lib := range k.libraries[id] {
		if err := k.loadBundle(lib, depth+1); err != nil {
			return err
		}
	}
	sub, err := k.loadAdditionalKext(id)
	if err != nil {
		return err
	}
	if k.isIOS {
		return fmt.Errorf("the kernelcache names none of its functions, and what %s calls of the kernel is not found by shape", id)
	}
	var handle uint64
	pre, post := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"], k.symByName["__ZN11OSMetaClass11postModLoadEPv"]
	if pre != 0 {
		cs := k.allocCString(id)
		handle = k.call(pre, cs)
		k.free(cs)
	}
	if err := k.runModInit(sub, id); err != nil {
		return err
	}
	if post != 0 && handle != 0 {
		k.call(post, handle)
	}
	k.inited[id] = true
	return nil
}

// startDriver makes a driver of a personality and starts it on its provider, in the order of
// the kernel's IOService::probeCandidates and startCandidate: made by its class's name, given
// the personality, attached and asked whether it is the one (probe), then attached and started.
func (k *kextHost) startDriver(pers kextPersonality, provider uint64) error {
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
	return nil
}
