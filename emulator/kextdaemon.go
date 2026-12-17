package emulator

import (
	"slices"
	"strings"
	"time"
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

// kernelHandlesKextRequest is the kext host whose kernel answers a question, if it does: one of
// kernelPredicates, on a machine whose IOKit the kernel brings up.
func (p *Process) kernelHandlesKextRequest(question string) (*kextHost, bool) {
	k := p.m.kext
	if k == nil || !k.bootsIOKit() || !slices.Contains(kernelPredicates, kextPredicate(question)) {
		return nil, false
	}
	return k, true
}

// handleKextRequest is the kernel's OSKext::handleRequest of a question (with its nul), as its
// kext_request calls it for the caller: with the host's privileged port where the caller has
// it (a root task's host port is), and with the caller's log flags. It gives back how the
// request went and the response and log the kernel made, each a property list with its nul.
// OSKext::handleRequest has no name the kernel exports: it is the function that says a request
// has no predicate.
func (k *kextHost) handleKextRequest(p *Process, privileged bool, flags uint32, question []byte) (result uint32, response, log []byte) {
	if k.handleRequestFn == 0 && k.kernFile != nil {
		k.handleRequestFn = k.functionNaming(k.kernFile, "Recieved kext request from user space with no predicate.")
	}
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
// as the kernel wakes them when a service's busy count drops to nothing (IOService::adjustBusy):
// it is looked at each time the kernel's code has run.
func (k *kextHost) answerQuietWaits() {
	if len(k.quietWaits) == 0 || k.answeringQuiet {
		return
	}
	k.answeringQuiet = true
	defer func() { k.answeringQuiet = false }()
	waits := k.quietWaits
	k.quietWaits = nil
	for i, w := range waits {
		busy := k.virtualMethod(w.obj, "__ZTV9IOService", "__ZN9IOService12getBusyStateEv")
		if uint32(k.call(busy, w.obj)) != 0 {
			k.quietWaits = append(k.quietWaits, waits[i])
			continue
		}
		w.answer(migCode(0))
		k.releaseOSObject(w.obj)
	}
}

// endQuietWaits answers kIOReturnTimeout to the waits whose time is up at now, and says when
// the next one's is.
func (k *kextHost) endQuietWaits(now time.Time) (next time.Time) {
	var kept, ended []quietWait
	for _, w := range k.quietWaits {
		if w.deadline.IsZero() || now.Before(w.deadline) {
			kept = append(kept, w)
			next = earlier(next, w.deadline)
		} else {
			ended = append(ended, w)
		}
	}
	k.quietWaits = kept
	for _, w := range ended {
		w.answer(migCode(ioReturnTimeout))
		k.releaseOSObject(w.obj)
	}
	return next
}
