package emulator

import "fmt"

// The part of the kernel that tells of the network's traffic (com.apple.network.statistics,
// the kernel's bsd/net/ntstat.c), which symptomsd and nettop ask over a control socket: anyone
// may ask its number and connect, as measured natively of a user and in a virtual machine of
// root (macOS 27.2). A request starts with {what the asker calls it (8 bytes), its kind, its
// length, flags}; one shorter than that is EINVAL. A length that is not the request's own is
// set right and the flags with it taken for none, as the source has it for older programs and
// as measured. What is refused is answered with a message: the same name, the kind 1 (an
// error), what went wrong, and the request after it.
//
// Answered here:
//   - to be told of the system's own numbers (NSTAT_MSG_TYPE_SUBSCRIBE_SYSINFO, 1008): a user
//     is refused (EPERM), and root is answered nothing, as measured. The kernel tells a
//     subscriber of them when it counts them up, which nothing does here, so none ever comes.
//     A program with the entitlement com.apple.private.network.statistics is taken as root is:
//     the privilege is the kernel's to grant by rules in no source, symptomsd has that
//     entitlement and is not root, and it was not measured, as no program made here can carry
//     the entitlement.
//   - a kind there is none of: EINVAL, as measured of 9999.
//
// Every other request stops.
func (p *Process) nstatSend(f *socketFD, data []byte) int64 {
	const subscribe, failed, least = 1008, 1, 16
	if len(data) < least {
		return -eINVAL
	}
	c := f.sock.proto.(*kernControl)
	request := append([]byte(nil), data...)
	if int(le.Uint16(request[12:])) != len(request) {
		le.PutUint16(request[12:], uint16(len(request)))
		le.PutUint16(request[14:], 0)
	}
	var errno uint32
	switch kind := le.Uint32(request[8:]); {
	case kind == subscribe && (p.uid == 0 || p.hasEntitlementAny("com.apple.private.network.statistics")):
		return int64(len(data))
	case kind == subscribe:
		errno = ePERM
	case kind >= 1001 && kind <= 1009:
		p.controlStops(f.sock, fmt.Sprintf("the request %d (%x) to the network's statistics", kind, request), nil)
		return -eNOSYS
	default:
		errno = eINVAL
	}
	answer := append(append([]byte(nil), request[:8]...), le32(failed)...)
	answer = append(answer, le16(uint16(24+len(request)), 0)...)
	answer = append(append(answer, le32(errno, 0)...), request...)
	if c.waiting()+len(answer) > int(c.holds) {
		p.controlStops(f.sock, "more answers from the network's statistics than the socket holds", nil)
		return -eNOSYS
	}
	c.answers = append(c.answers, answer)
	p.socketChanged(f.sock)
	return int64(len(data))
}
