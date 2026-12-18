package emulator

import (
	"bytes"
	"time"
)

// The kernel's table of the domains addresses were found by (bsd/kern/tracker.c), which
// mDNSResponder adds to as it answers a name, so that a connection to an address can be told by
// the domain it was looked up as and whether that is a known tracker's.
//
// tracker_action(action, buffer, size): only a process entitled to the table
// (com.apple.private.ip-domain-table) is let in, root too being refused (EPERM, as measured).
// What one entitled is answered is from xnu's source and was not measured: a measuring Mac's
// kernel would keep what was added until it restarts, and SIP lets no program of ours have the
// entitlement. To add (1), the buffer is TLVs (a byte of type, four of length, the value): the
// address's family (1, two bytes, of the older or newer domain), the address (2, a sockaddr of
// that family whole), its flags (6, four bytes, optional), the application's UUID (3, sixteen
// bytes, not all zero), the domain (4, at most 253 bytes, 63 with DOMAIN_SHORT) and, of a
// tracker's, the domain's owner (5, as long). A buffer of nothing is EINVAL and one of more than
// 200 KB ENOMEM; a family or address not there is ENOENT; any other fault EINVAL. An entry of the
// same application and address takes the new one's domain, owner and flags. An action of no kind
// is answered 0.
//
// limit(unmeasured): tracker_action as a process entitled to the table is from xnu's source: adding to a measuring Mac's table would change its kernel until it restarts
// limit(divergence): nothing looks the table up: a connection to an address in it is not marked a known tracker's, nor given its domain for the network's policy, which are not modelled
// limit(divergence): the table is not aged: the kernel's drops an entry not used for 10 seconds (120 once a policy used it)

const (
	trackerAdd          = 1 // SO_TRACKER_ACTION_ADD
	trackerDomainMax    = 253
	trackerShortMax     = 63
	trackerFlagsTracker = 0x2 // SO_TRACKER_ATTRIBUTE_FLAGS_TRACKER
	trackerFlagsShort   = 0x4 // SO_TRACKER_ATTRIBUTE_FLAGS_DOMAIN_SHORT
)

// trackerKey is what an entry is found by: the application and the address.
type trackerKey struct {
	app     [16]byte
	family  byte
	address [16]byte
}

// trackerEntry is what the table says of one.
type trackerEntry struct {
	domain, owner string
	flags         uint32
	used          time.Time
}

func sysTrackerAction(p *Process, a []uint64) int64 {
	if !p.hasBoolEntitlement("com.apple.private.ip-domain-table") {
		return -ePERM
	}
	switch int32(a[0]) {
	case trackerAdd:
		return p.trackerAdd(a[1], a[2])
	case 2, 3: // SO_TRACKER_ACTION_DUMP_BY_APP, SO_TRACKER_ACTION_DUMP_ALL
		p.unimplemented("tracker_action's dump of the table of domains", a)
		return -eNOSYS
	}
	return 0
}

// trackerTLV is the value of the first TLV of the type in b, as necp_buffer_find_tlv finds it, and
// whether there is one.
func trackerTLV(b []byte, kind byte) ([]byte, bool) {
	for at := 0; at+5 <= len(b); {
		n := le.Uint32(b[at+1:])
		if uint64(n) > uint64(len(b)-at-5) {
			return nil, false
		}
		if b[at] == kind {
			return b[at+5 : at+5+int(n)], true
		}
		at += 5 + int(n)
	}
	return nil, false
}

// trackerAttribute is tracker_retrieve_attribute: ENOENT where there is none, EINVAL where it is
// not size bytes (where size is given), more than most, or of none.
func trackerAttribute(b []byte, kind byte, size, most int) ([]byte, int64) {
	v, ok := trackerTLV(b, kind)
	switch {
	case !ok:
		return nil, eNOENT
	case size != 0 && len(v) != size, len(v) > most, len(v) == 0:
		return nil, eINVAL
	}
	return v, 0
}

func (p *Process) trackerAdd(buffer, size uint64) int64 {
	switch {
	case buffer == 0 || size == 0:
		return -eINVAL
	case size > 200*1024:
		return -eNOMEM
	case !p.readableAll(buffer, size):
		return -eFAULT
	}
	b := p.read(buffer, size)
	family, errno := trackerAttribute(b, 1, 2, 2)
	if errno != 0 {
		return -errno
	}
	key := trackerKey{family: family[0]}
	addressSize := 0
	switch le.Uint16(family) {
	case domainInternet:
		addressSize = 16
	case domainSix:
		addressSize = 28
	default:
		return -eINVAL
	}
	address, errno := trackerAttribute(b, 2, addressSize, addressSize)
	if errno != 0 {
		return -errno
	}
	if address[1] != family[0] {
		return -eINVAL
	}
	var flags uint32
	if v, errno := trackerAttribute(b, 6, 4, 4); errno == eINVAL {
		return -eINVAL
	} else if errno == 0 {
		flags = le.Uint32(v)
	}
	most := trackerDomainMax
	if flags&trackerFlagsShort != 0 {
		most = trackerShortMax
	}
	app, errno := trackerAttribute(b, 3, 16, 16)
	if errno != 0 {
		return -eINVAL
	}
	domain, errno := trackerAttribute(b, 4, 0, most)
	if errno != 0 {
		return -eINVAL
	}
	var owner []byte
	if flags&trackerFlagsTracker != 0 {
		if owner, errno = trackerAttribute(b, 5, 0, most); errno != 0 {
			return -eINVAL
		}
	}
	// fill_hash_entry: an application, and a sockaddr as long as its family's.
	if [16]byte(app) == ([16]byte{}) || int(address[0]) < addressSize {
		return -eINVAL
	}
	key.app = [16]byte(app)
	if addressSize == 16 {
		copy(key.address[:], address[4:8])
	} else {
		copy(key.address[:], address[8:24])
	}
	if p.m.trackers == nil {
		p.m.trackers = map[trackerKey]*trackerEntry{}
	}
	// A string ends at its first nothing, as the kernel keeps it.
	str := func(v []byte) string {
		if k := bytes.IndexByte(v, 0); k >= 0 {
			v = v[:k]
		}
		return string(v)
	}
	p.m.trackers[key] = &trackerEntry{domain: str(domain), owner: str(owner), flags: flags, used: p.m.clock.now()}
	return 0
}
