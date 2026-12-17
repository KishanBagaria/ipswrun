package emulator

import (
	"slices"
	"strings"
	"time"

	"github.com/blacktop/go-macho"
)

// The requests of the kernel's extension manager (kernelmanagerd): that it is ready, the
// collections and codeless personalities it loads, the kernel's requests it takes, and the
// rest that only it is entitled to. They are answered by the kernel itself, on a machine whose
// IOKit the kernel brings up: its OSKext::handleRequest, as the kernel's kext_request calls it,
// which refuses them to a program without the entitlement, and for kernelmanagerd marks it
// active, sends the personalities to the catalogue, lets go of the registry's root (held busy
// from StartIOKitMatching until then) and queues the launches of the dexts they match.

// kernelPredicates are the requests the kernel's own OSKext::handleRequest answers: those only a
// program entitled to manage the kernel's extension collections may make, and the kexts of a
// collection, which kernelmanagerd asks for once it has loaded the codeless ones
// (libkern/c++/OSKext.cpp).
//
// limit(divergence): kext_request's Get Kexts in Collection is answered by the kernel's own record, which has __kernel__ and the codeless kexts and dexts kernelmanagerd loaded and not the kernelcache's own kexts (236 of a Mac's 261 on macOS 27.2), which the host loads without OSKext
var kernelPredicates = []string{
	"Unload", "Start", "Stop", "Get Kernel Requests", "Send Resource", "loadfilesetkc",
	"LoadCodelessKext", "LoadFromKC", "MissingAuxKCBundles", "AuxKCBundleAvailable", "DaemonReady",
	"Get Kexts in Collection",
}

// kextPredicate is what a kext_request asks, as the question names it.
func kextPredicate(question string) string {
	const key = "<key>Kext Request Predicate</key><string>"
	_, after, ok := strings.Cut(question, key)
	if !ok {
		return ""
	}
	predicate, _, _ := strings.Cut(after, "</string>")
	return predicate
}

// kernelHandlesKextRequest is the kext host whose kernel answers a question, or nil: one of
// kernelPredicates, on a machine whose IOKit the kernel brings up.
func (p *Process) kernelHandlesKextRequest(question string) *kextHost {
	k := p.m.kext
	if k == nil || !k.bootsIOKit() || !slices.Contains(kernelPredicates, kextPredicate(question)) {
		return nil
	}
	return k
}

// handleKextRequest is the kernel's OSKext::handleRequest of a question (with its nul), as its
// kext_request calls it for the caller: with the host's privileged port where the caller has
// it (a root task's host port is), and with the caller's log flags. It gives back how the
// request went and the response and log the kernel made, each a property list with its nul.
// OSKext::handleRequest has no name the kernel exports: it is the function that says a request
// has no predicate.
func (k *kextHost) handleKextRequest(p *Process, privileged bool, flags uint32, question []byte) (result uint32, response, log []byte) {
	if k.handleRequestFn == 0 {
		stopKind(StopUnimplemented, "kext host: kext_request is to be answered by the kernel, and OSKext::handleRequest (which says a request has no predicate) was not found in it")
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	buf := k.malloc(uint64(len(question)))
	k.write(buf, question)
	defer k.free(buf)
	out := k.mallocZero(32) // response, its length, log, its length
	defer k.free(out)
	hostPriv := uint64(0)
	if privileged {
		hostPriv = kextHostPrivAddr
	}
	result = uint32(k.call(k.handleRequestFn, hostPriv, uint64(flags), buf, uint64(len(question)), out, out+8, out+16, out+24))
	take := func(at, length uint64) []byte {
		addr := k.u64(at)
		if addr == 0 {
			return nil
		}
		data := k.read(addr, uint64(k.u32(length)))
		k.kmemFree(addr)
		return data
	}
	return result, take(out, out+8), take(out+16, out+24)
}

// quietWait is a program's wait for a service to be quiet (io_service_wait_quiet), which holds
// the service until it is answered.
type quietWait struct {
	obj      uint64
	deadline time.Time // when it is answered kIOReturnTimeout, if the service is not quiet by then; none for a wait for good
	answer   func(migReply)
}

// answerQuietWaits answers the waits of programs for services that have since become quiet,
// as the kernel wakes them when a service's busy count drops to nothing (IOService::adjustBusy),
// and says whether it answered any: it is looked at each time the kernel's code has run, in the
// turn in the kexts that code had (so the code it runs, at a depth, does not look again).
func (k *kextHost) answerQuietWaits() bool {
	if len(k.quietWaits) == 0 {
		return false
	}
	k.callDepth++
	defer func() { k.callDepth-- }()
	waits := k.quietWaits
	k.quietWaits = nil
	for _, w := range waits {
		state, found := k.busyState(w.obj)
		if !found {
			stopf("kext host: IOService::getBusyState of a service %#x a program waits on to be quiet was not found", w.obj)
		}
		if state != 0 {
			k.quietWaits = append(k.quietWaits, w)
			continue
		}
		w.answer(migCode(0))
		k.releaseOSObject(w.obj)
	}
	return len(k.quietWaits) < len(waits)
}

// busyState is the service's IOService::getBusyState, a UInt32, and whether the method was found.
func (k *kextHost) busyState(obj uint64) (uint32, bool) {
	busy := k.virtualMethod(obj, "__ZTV9IOService", "__ZN9IOService12getBusyStateEv")
	if busy == 0 {
		return 0, false
	}
	return uint32(k.call(busy, obj)), true
}

// endQuietWaits answers kIOReturnTimeout to the waits whose time is up at now.
func (k *kextHost) endQuietWaits(now time.Time) {
	var kept, ended []quietWait
	for _, w := range k.quietWaits {
		if w.deadline.IsZero() || now.Before(w.deadline) {
			kept = append(kept, w)
		} else {
			ended = append(ended, w)
		}
	}
	k.quietWaits = kept
	for _, w := range ended {
		w.answer(migCode(ioReturnTimeout))
		k.releaseOSObject(w.obj)
	}
}

// checkInTokenCancel is where IOUserServerCheckInToken::cancel is, which has no name the kernel
// exports, or 0: the call the kernel's iokit_ident_no_senders(port, mscount) makes of what an
// ident port stood for once it is cast to a check-in token. iokit_ident_no_senders is the
// function that casts to IOUserServerCheckInToken and whose first call passes on its port and
// count with the kind of the ident ports between them (IOMachPort::noMoreSenders(port,
// IKOT_IOKIT_IDENT, mscount)), iokit/Kernel/IOUserClient.cpp.
func (k *kextHost) checkInTokenCancel(kern *macho.File) uint64 {
	meta := k.metaClassNamed("IOUserServerCheckInToken")
	_, ident := k.makeSendRight()
	if meta == 0 || ident == 0 {
		return 0
	}
	for _, fn := range k.functionsReferencing(kern, meta, 64) {
		if cancel := k.callAfterIdentCast(fn, ident, meta); cancel != 0 {
			return cancel
		}
	}
	return 0
}

// callAfterIdentCast is, for iokit_ident_no_senders, the first call fn makes, after its first and
// after it makes the address of meta, of anything but the cast itself (OSMetaClassBase::
// safeMetaCast, where OSDynamicCast is not inlined, which is given meta as its second argument
// and is known so on a kernel without its name, and by its name alone on one with it), where fn's first call is given its own second
// argument as the third and ident as the second (mov x2, x1 or w2, w1; mov w1, #ident); 0 for
// any other function, and for any call past the end of fn (the next function's pacibsp).
func (k *kextHost) callAfterIdentCast(fn uint64, ident uint32, meta uint64) uint64 {
	const most = 64
	fn = k.afterBTI(fn)
	cast := k.symByName["__ZN15OSMetaClassBase12safeMetaCastEPKS_PK11OSMetaClass"]
	sawIdent, sawCount, sawMeta, sawFirst, metaArg := false, false, false, false, false
	var metaAt uint64 // the add that puts meta in x1
	for i := range most {
		pc := fn + uint64(i*4)
		if k.mapped[pc/pageSize] == 0 {
			return 0
		}
		w := k.origWord(pc)
		switch {
		case i > 0 && w == 0xD503237F: // pacibsp: the next function
			return 0
		case w == 0x52800001|ident<<5: // mov w1, #ident
			sawIdent = true
		case w&0x7FFFFFFF == 0x2A0103E2 && !sawIdent: // mov x2, x1 or mov w2, w1
			sawCount = true
		}
		if rd, page, ok := decodeADRP(pc, w); ok && i+1 < most && k.mapped[(pc+4)/pageSize] != 0 {
			if to, rn, off, ok := decodeADDImm(k.origWord(pc + 4)); ok && rn == rd && page+off == meta {
				sawMeta = true
				if to == 1 {
					metaAt = pc + 4
				}
			}
		}
		if isBL, _, dst := decodeBranch(pc, w); isBL {
			switch {
			case !sawFirst && (!sawIdent || !sawCount):
				return 0
			case !sawFirst:
				sawFirst = true
			case sawMeta && dst != cast && (cast != 0 || !metaArg):
				return dst
			}
		}
		metaArg = pc == metaAt || metaArg && addressWrites(w)&(1<<1) == 0
	}
	return 0
}

// identNoSenders is the kernel's iokit_ident_no_senders for an object whose ident port has lost
// its last send right: a dext's check-in token is cancelled (IOUserServerCheckInToken::cancel),
// which wakes the kernel's wait for the dext to check in, as it does when kernelmanagerd lets go
// of the token it was handed for a launch.
func (k *kextHost) identNoSenders(obj uint64) {
	if !k.isSubclassOf(obj, "IOUserServerCheckInToken") {
		return
	}
	cancel := k.tokenCancelFn
	if cancel == 0 {
		stopKind(StopUnimplemented, "kext host: the last right to a dext's check-in token is gone, and IOUserServerCheckInToken::cancel (the call iokit_ident_no_senders makes) was not found in the kernel")
	}
	k.call(cancel, obj)
}
