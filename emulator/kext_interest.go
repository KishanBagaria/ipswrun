package emulator

// A program's interest in a service a kext runs (io_service_add_interest_notification_64), as
// the kernel takes it (internal_io_service_add_interest_notification, IOUserClient.cpp): the
// service's own IOService::registerInterest is given a handler, and what the service then tells
// its clients (messageClients) is sent to the program's port as IOServiceMessageUserNotification
// sends it: kOSNotificationMessageID, a right to the service, then the notification's header
// (its size, its type with the argument's size in its top bits, and the program's reference)
// and the message's type and argument.

const (
	ioServiceMessageNotificationType = 160        // kIOServiceMessageNotificationType
	osNotificationMessageID          = 53         // kOSNotificationMessageID
	ioUserNotifyMaxMessageSize       = 64         // kIOUserNotifyMaxMessageSize
	ioMessageCopyClientID            = 0xe0000330 // kIOMessageCopyClientID
	ioAsyncReferenceMax              = 8          // the words of an OSAsyncReference64
)

// kextInterest is a program's registration: the port it is told on, its reference, and the
// notifier the service gave.
type kextInterest struct {
	s         kextService
	p         *Process
	to        *port
	reference []byte
	notifier  uint64
	self      *port
	removed   bool
}

func (n *kextInterest) released() {
	if n.removed {
		return
	}
	n.removed = true
	k := n.s.k
	delete(k.interests, n.notifier)
	// IONotifier::remove, which IONotifier leaves to the kind of notifier it is: the one
	// registerInterest makes.
	remove := k.virtualMethod(n.notifier, "__ZTV26_IOServiceInterestNotifier", "__ZN26_IOServiceInterestNotifier6removeEv")
	if remove == 0 {
		stopKind(StopUnimplemented, "kext host: an interest in %s is let go, and its notifier's remove is not found", n.s.class)
	}
	k.call(remove, n.notifier)
	release(n.to)
}

func (n *kextInterest) request(_ *Process, id uint32, _ []byte) (migReply, bool) {
	switch id {
	case 2800: // io_object_get_class
		return migName("IOServiceMessageUserNotification"), true
	}
	return migReply{}, false
}

// The two wrappers in XNU's IOPMrootDomain.cpp call registerInterest on
// gRootDomain, set by start. Without an IOKit boot, use the same root as
// IOService::getPMRootDomain and return the service's own notifier.
func kpiRegisterSleepWakeInterest(k *kextHost) {
	k.registerSleepWakeInterest("IOGeneralInterest")
}

func kpiRegisterPrioritySleepWakeInterest(k *kextHost) {
	k.registerSleepWakeInterest("IOPriorityPowerStateInterest")
}

func (k *kextHost) registerSleepWakeInterest(kind string) {
	handler, target, ref := k.x(0), k.x(1), k.x(2)
	kpiGetPMRootDomain(k)
	notifier, ok := k.registerInterest(k.rootDomain, kind, handler, target, ref)
	if !ok {
		stopKind(StopUnimplemented, "kext host: cannot resolve IOService::registerInterest or OSSymbol::withCString for %s", kind)
	}
	k.setX(0, notifier)
}

func (k *kextHost) registerInterest(obj uint64, kind string, handler, target, ref uint64) (uint64, bool) {
	register := k.virtualMethod(obj, "__ZTV9IOService", "__ZN9IOService16registerInterestEPK8OSSymbolPFiPvS3_jPS_S3_mES3_S3_")
	withCString := k.symByName["__ZN8OSSymbol11withCStringEPKc"]
	if register == 0 || withCString == 0 {
		return 0, false
	}
	name := k.allocCString(kind)
	sym := k.call(withCString, name)
	k.free(name)
	if sym == 0 {
		return 0, true
	}
	notifier := k.call(register, obj, sym, handler, target, ref)
	k.releaseOSObject(sym)
	return notifier, true
}

// addInterest answers io_service_add_interest_notification_64 of a kext's service: the port to
// be told on comes as a descriptor, then the kind of interest and the program's reference.
func (s kextService) addInterest(p *Process, body []byte) (migReply, bool) {
	at, ok := descriptors(body, func(int, byte) {})
	r := ioReader{data: body, at: at + 8}
	kind := r.name()
	count := r.u32()
	if !ok || r.failed || le.Uint32(body[24:]) != 1 || count > ioAsyncReferenceMax {
		return migCode(migBadArguments), true
	}
	reference := r.bytes(int(count) * 8)
	if r.failed {
		return migCode(migBadArguments), true
	}
	right := p.names[le.Uint32(body[28:])]
	if right == nil || right.port.dead {
		return migCode(migBadArguments), true
	}
	k := s.k
	if k.interestHandler == 0 {
		k.interests = map[uint64]*kextInterest{}
		k.interestHandler = k.allocStub("_IOServiceMessageUserNotification_handler", kpiInterestHandler)
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	n := &kextInterest{s: s, p: p, to: right.port, reference: append([]byte(nil), reference...)}
	right.port.sends++
	// The handler's target is the registration's key: the notifier, once there is one.
	key := k.mallocZero(8)
	notifier, ok := k.registerInterest(s.obj, kind, k.interestHandler, key, 0)
	if notifier == 0 {
		release(right.port)
		k.free(key)
		if !ok {
			return migReply{}, false
		}
		return migCode(ioReturnNoResources), true
	}
	n.notifier = notifier
	k.write(key, le64(notifier))
	k.interests[notifier] = n
	p.note("  IOKit interest in %s: %s", s.class, kind)
	n.self = &port{m: p.m, object: n}
	return migPort(p.sendRight(n.self)), true
}

// kpiInterestHandler is IOServiceMessageUserNotification's handler(target, refCon, messageType,
// provider, messageArgument, argSize): the message is sent to the program's port.
func kpiInterestHandler(k *kextHost) {
	target, msgType, provider, arg, argSize := k.x(0), uint32(k.x(2)), k.x(3), k.x(4), k.x(5)
	n := k.interests[k.u64(target)]
	if n == nil || n.removed {
		k.setX(0, 0)
		return
	}
	if msgType == ioMessageCopyClientID {
		// The number of the program that registered, made for the caller to keep.
		withNumber := k.symByName["__ZN8OSNumber10withNumberEyj"]
		if withNumber == 0 {
			stopKind(StopUnimplemented, "kext host: kIOMessageCopyClientID, and OSNumber::withNumber is not found\n%s", k.backtrace())
		}
		k.write(arg, le64(k.call(withNumber, uint64(n.p.pid), 32)))
		k.setX(0, 0)
		return
	}
	var content []byte
	size := uint64(8) // a 64-bit client's argument is the pointer itself
	if argSize != 0 {
		size = min(argSize, ioUserNotifyMaxMessageSize)
		content = k.read(arg, size)
	} else {
		content = le64(arg)
	}
	typ := uint32(ioServiceMessageNotificationType)&^(3<<30) | uint32(size&3)<<30
	padded := (size + 3) &^ 3
	content = append(content, make([]byte, padded-uint64(len(content)))...)
	body := append(le32(1), portDescriptor(0, moveSend)...)
	body = append(body, le32(ioUserNotifyMaxMessageSize+12, typ)...)
	body = append(body, n.reference...)
	body = append(body, le32(msgType)...)
	body = append(body, content...)
	k.retainOSObject(provider) // the port holds it (see kextService.found)
	providerPort := &port{m: n.p.m, object: kextService{k: k, class: n.s.class, obj: provider, held: true}, sends: 1}
	n.self.sends++
	post(n.to, machMessage{
		data:   append(header(bitsComplex|moveSend<<8|copySend, uint32(24+len(body)), 0, osNotificationMessageID), body...),
		reply:  carried{port: n.self, disposition: moveSend},
		rights: []carried{{port: providerPort, disposition: moveSend, at: 28, in: -1}},
	})
	k.setX(0, 0)
}
