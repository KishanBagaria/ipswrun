package emulator

// Use the kernel's own matching catalogue and notifier lifetime. In
// particular, registerService alone does not mean matching has finished.
func (k *kextHost) matchingInstaller(d map[string]any) uint64 {
	if k == nil || !k.bootsIOKit() {
		return 0
	}
	switch d["IOProviderClass"] {
	case resourcesClass, deviceClass, powerClass:
		return 0 // provided by the machine's registry
	}
	return k.symByName["__ZN9IOService23addMatchingNotificationEPK8OSSymbolP12OSDictionaryPFbPvS5_PS_P10IONotifierES5_S5_i"]
}

func (k *kextHost) installMatch(o *ioIterator) {
	w := o.watch
	d, ok := ioDictionary(w.match)
	if !ok || w.target != 0 {
		return
	}
	add := k.matchingInstaller(d)
	if add == 0 {
		return
	}
	withCString := k.symByName["__ZN8OSSymbol11withCStringEPKc"]
	if withCString == 0 {
		stopKind(StopUnimplemented, "kext host: no OSSymbol constructor for matching notification")
	}
	name := k.allocCString(w.kind)
	sym := k.call(withCString, name)
	k.free(name)
	dict := k.goToOSObject(d)
	if sym == 0 || dict == 0 {
		stopKind(StopUnimplemented, "kext host: cannot create matching notification for %v", d)
	}
	defer k.releaseOSObject(sym)
	defer k.releaseOSObject(dict)
	if k.matchHandler == 0 {
		k.matchHandler = k.allocStub("_IOServiceUserNotification_handler", kpiMatchHandler)
	}
	// Existing matches can call back before addMatchingNotification returns.
	w.target = k.mallocZero(8)
	w.notifier = k.call(add, sym, dict, k.matchHandler, w.target, 0, 0)
	if w.notifier == 0 {
		stopKind(StopUnimplemented, "kext host: matching notification refused for %v", d)
	}
}

func (k *kextHost) removeMatch(w *ioWatch) {
	remove := k.virtualMethod(w.notifier, "__ZTV18_IOServiceNotifier", "__ZN18_IOServiceNotifier6removeEv")
	if remove == 0 {
		stopKind(StopUnimplemented, "kext host: matching notifier remove unavailable")
	}
	k.call(remove, w.notifier)
	k.free(w.target)
}

// IOService::invokeNotifier passes target, reference, service and notifier.
func kpiMatchHandler(k *kextHost) {
	target, obj := k.x(0), k.x(2)
	for _, o := range k.m.ioWatches {
		if target == 0 || o.watch.target != target {
			continue
		}
		if len(o.services) >= ioMaxOutstanding {
			break
		}
		// IOResources already has a machine-owned port and event path.
		if obj == k.services[resourcesClass] {
			break
		}
		k.retainOSObject(obj)
		o.enqueueMatch(kextService{k: k, class: k.objectClassName(obj), obj: obj, held: true})
		break
	}
	k.setX(0, 1)
}
