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
