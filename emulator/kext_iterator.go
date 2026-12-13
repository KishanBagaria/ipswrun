package emulator

// IOUserClient.cpp wraps the live IORegistryIterator in an IOUserIterator.
// A client can enter or leave a level between calls to IOIteratorNext.
// The kernel owns the cursor and the entries it retains across those calls.
type kextRegistryIterator struct {
	k   *kextHost
	obj uint64
}

func (it *kextRegistryIterator) released() {
	it.k.releaseOSObject(it.obj)
	it.obj = 0
}

func (it *kextRegistryIterator) request(p *Process, id uint32, body []byte) (migReply, bool) {
	var method string
	switch id {
	case 2802:
		method = "13getNextObjectEv"
	case 2803:
		method = "5resetEv"
	case 2807:
		method = "10enterEntryEv"
	case 2808:
		method = "9exitEntryEv"
	case 2834:
		method = "7isValidEv"
	default:
		return ioIteratorMeta(p, id, body)
	}
	k := it.k
	fn := k.symByName["__ZN18IORegistryIterator"+method]
	if fn == 0 {
		return migReply{}, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	result := k.call(fn, it.obj)
	switch id {
	case 2802:
		if result == 0 {
			return migPort(0), true
		}
		return (kextService{k: k, class: k.objectClassName(result), obj: result}).found(p), true
	case 2808:
		if result&1 == 0 {
			return migCode(ioReturnNoDevice), true
		}
	case 2834:
		return migData(le32(uint32(result & 1))), true
	}
	return migCode(0), true
}

// IOUserClient.cpp searches the entry first. Only a recursive request
// with a plane can continue to its parents or children. IORegistryEntry's
// copyProperty overload performs that walk in the kernel's iterator order.
// limit(diverge): Direct registry property reads omit IOUserServiceProperties and task-specific compatibility fallbacks and do not apply MAC property filters.
func (s kextService) copyRegistryProperty(plane, name string, options uint32) (uint64, bool) {
	k := s.k
	key := k.allocCString(name)
	defer k.free(key)
	if options&ioRegistryRecursively != 0 && plane != "" {
		getPlane := k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]
		copyProp := k.symByName["__ZNK15IORegistryEntry12copyPropertyEPKcPK15IORegistryPlanej"]
		if getPlane == 0 || copyProp == 0 {
			return 0, false
		}
		cs := k.allocCString(plane)
		defer k.free(cs)
		// A nonexistent plane still allows the entry's own property.
		return k.call(copyProp, s.obj, key, k.call(getPlane, cs), uint64(options)), true
	}
	copyProp := k.symByName["__ZNK15IORegistryEntry12copyPropertyEPKc"]
	if copyProp == 0 {
		return 0, false
	}
	return k.call(copyProp, s.obj, key), true
}

// getParentIterator and getChildIterator snapshot the direct links in an
// OSCollectionIterator. A valid plane with no links yields an empty
// iterator. An unknown plane yields a null port (IOUserClient.cpp).
func (s kextService) linkIterator(p *Process, plane string, parents bool) (migReply, bool) {
	k := s.k
	getPlane := k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]
	links := k.symByName["__ZNK15IORegistryEntry16getChildIteratorEPK15IORegistryPlane"]
	if parents {
		links = k.symByName["__ZNK15IORegistryEntry17getParentIteratorEPK15IORegistryPlane"]
	}
	next := k.symByName["__ZN20OSCollectionIterator13getNextObjectEv"]
	if getPlane == 0 || links == 0 || next == 0 || s.obj == 0 {
		return migReply{}, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	cs := k.allocCString(plane)
	planePtr := k.call(getPlane, cs)
	k.free(cs)
	iter := k.call(links, s.obj, planePtr)
	if iter == 0 {
		return migPort(0), true
	}
	defer k.releaseOSObject(iter)
	var entries []ioFound
	for {
		obj := k.call(next, iter)
		if obj == 0 {
			break
		}
		entries = append(entries, kextService{k: k, class: k.objectClassName(obj), obj: obj})
	}
	return p.migObject(newIOIterator(p.m, entries)), true
}
