package emulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// DNS name resolution for runs given --network (Config.Network): connects to
// /var/run/mDNSResponder speak Apple's dnssd_ipc protocol (mDNSShared/dnssd_ipc.h, measured on
// macOS 27.2.1), answering connection_request (1), query_request (8, used by libsystem_info's
// getaddrinfo, and by DNSServiceQueryRecord for a record of any kind), addrinfo_request (15), release_request (18), and cancel_request (63) via the
// host's resolver (hostLookup), whose addresses and how long each holds are passed on. Without
// --network, /var/run/mDNSResponder does not exist and libinfo resolves only /etc/hosts. On a
// machine with the network card, where launchd listens there for the release's mDNSResponder (a
// virtual Mac with --identity), it is that which answers, through the card's network's name
// server (localsockets.go), and this stand-in is not used.

const (
	dnssdVersion = 1
	dnssdHdrSize = 28

	dnssdOpConnection = 1
	dnssdOpQuery      = 8
	dnssdOpAddrInfo   = 15
	dnssdOpRelease    = 18
	dnssdOpCancel     = 63

	dnssdReplyQuery    = 68
	dnssdReplyAddrInfo = 72

	dnssdFlagMoreComing          = 0x1
	dnssdFlagAdd                 = 0x2
	dnssdFlagReturnIntermediates = 0x1000

	dnssdProtoIPv4 = 1
	dnssdProtoIPv6 = 2

	dnssdTypeA    = 1
	dnssdTypeAAAA = 28
	dnssdClassIN  = 1

	dnssdErrNoError      = 0
	dnssdErrNoSuchRecord = -65554
)

type dnsConn struct {
	localStream
	shared bool
	closed bool
}

func (p *Process) dnsConnect(s *socket) int64 {
	p.m.ensureEvents()
	end := &socket{
		proto: &dnsConn{localStream: localStream{
			localBase: localBase{name: []byte("/var/run/mDNSResponder"), takes: socketSize},
			sends:     socketSize,
		}},
		pair:   s.pair,
		second: true,
		peer:   s,
	}
	s.peer = end
	s.local().lone = false
	return 0
}

func (d *dnsConn) peerChanged(p *Process, s *socket) {
	p.dnsFeed(s)
}

func (p *Process) dnsFeed(end *socket) {
	d, ok := end.proto.(*dnsConn)
	if !ok || d.closed {
		return
	}
	client := end.peer
	if client == nil || client.cantReceive {
		d.closed = true
		return
	}
	for len(end.data) >= dnssdHdrSize {
		ver := binary.BigEndian.Uint32(end.data[0:4])
		dlen := binary.BigEndian.Uint32(end.data[4:8])
		op := binary.BigEndian.Uint32(end.data[12:16])
		if ver != dnssdVersion || dlen > 65536 {
			d.closed = true
			return
		}
		total := dnssdHdrSize + int(dlen)
		if len(end.data) < total {
			return
		}
		needErrSock := d.shared && op != dnssdOpCancel && op != dnssdOpRelease
		if needErrSock && (len(d.rights) == 0 || d.rights[0].at >= total) {
			// On a shared connection, dnssd_clientstub sends the first total-1 bytes via sendto
			// and the final byte via sendmsg carrying the return-error socketpair end (SCM_RIGHTS).
			return
		}

		var ctxBytes [8]byte
		copy(ctxBytes[:], end.data[16:24])
		regIndex := binary.BigEndian.Uint32(end.data[24:28])
		payload := append([]byte(nil), end.data[dnssdHdrSize:total]...)
		end.data = end.data[total:]

		var errSock *socket
		for len(d.rights) > 0 && d.rights[0].at < total {
			r := d.rights[0]
			d.rights = d.rights[1:]
			for _, f := range r.files {
				if sf, ok := f.(*socketFD); ok {
					if errSock == nil {
						errSock = sf.sock
					}
					if sf.refs--; sf.refs <= 0 && sf.sock != errSock {
						p.socketClosed(sf)
					}
				}
			}
		}
		for i := range d.rights {
			d.rights[i].at -= total
		}

		sendInitErr := func(code int32) {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(code))
			if errSock != nil && errSock.peer != nil {
				peer := errSock.peer
				peer.data = append(peer.data, b[:]...)
				peer.tell(true, false)
				errSock.cantSend = true
				peer.cantSend = true
				p.socketChanged(peer)
				return
			}
			client.data = append(client.data, b[:]...)
			client.tell(true, false)
			p.socketChanged(client)
		}

		if needErrSock {
			// Skip the NUL-terminated return-socket path string prepended by create_hdr
			// (a single 0x00 byte on macOS when using SCM_RIGHTS).
			nul := bytes.IndexByte(payload, 0)
			if nul < 0 {
				sendInitErr(-65540)
				continue
			}
			payload = payload[nul+1:]
		}

		switch op {
		case dnssdOpConnection:
			d.shared = true
			sendInitErr(dnssdErrNoError)
		case dnssdOpQuery:
			// query_request payload: flags(u32), interfaceIndex(u32), fullname(cstr), rrtype(u16), rrclass(u16) [, TLVs...]
			if len(payload) < 13 {
				sendInitErr(-65540)
				continue
			}
			flags := binary.BigEndian.Uint32(payload[0:4])
			iface := binary.BigEndian.Uint32(payload[4:8])
			rest := payload[8:]
			nul := bytes.IndexByte(rest, 0)
			if nul < 0 || len(rest) < nul+5 {
				sendInitErr(-65540)
				continue
			}
			host := string(rest[:nul])
			rrtype := binary.BigEndian.Uint16(rest[nul+1 : nul+3])
			sendInitErr(dnssdErrNoError)
			p.dnsQueryAsync(end, client, dnssdReplyQuery, flags, iface, rrtype, host, ctxBytes, regIndex)
		case dnssdOpAddrInfo:
			// addrinfo_request payload: flags(u32), interfaceIndex(u32), protocol(u32), hostname(cstr) [, TLVs...]
			if len(payload) < 13 {
				sendInitErr(-65540)
				continue
			}
			flags := binary.BigEndian.Uint32(payload[0:4])
			iface := binary.BigEndian.Uint32(payload[4:8])
			proto := binary.BigEndian.Uint32(payload[8:12])
			rest := payload[12:]
			if nul := bytes.IndexByte(rest, 0); nul >= 0 {
				rest = rest[:nul]
			}
			host := string(rest)
			sendInitErr(dnssdErrNoError)
			p.dnsAddrInfoAsync(end, client, flags, iface, proto, host, ctxBytes, regIndex)
		case dnssdOpCancel, dnssdOpRelease:
			// Nothing to reply.
		default:
			sendInitErr(-65544) // kDNSServiceErr_Unsupported
		}
	}
}

type dnsRecord struct {
	rrtype uint16
	rdata  []byte
	err    int32
	ttl    uint32 // how long the host's resolver said the answer holds, in seconds
}

// resolvedAddress is one address the host's resolver found for a name, and for how many seconds
// it said that holds.
type resolvedAddress struct {
	ip  net.IP
	ttl uint32
}

func (p *Process) dnsSendReplies(client *socket, replyOp, iface uint32, host string, ctxBytes [8]byte, regIndex uint32, recs []dnsRecord) {
	canon := host
	if !strings.HasSuffix(canon, ".") {
		canon += "."
	}
	for i, r := range recs {
		cbFlags := uint32(dnssdFlagAdd)
		if i+1 < len(recs) {
			cbFlags |= dnssdFlagMoreComing
		}
		body := make([]byte, 0, 12+len(canon)+1+6+len(r.rdata)+4)
		body = binary.BigEndian.AppendUint32(body, cbFlags)
		body = binary.BigEndian.AppendUint32(body, iface)
		body = binary.BigEndian.AppendUint32(body, uint32(r.err))
		body = append(body, canon...)
		body = append(body, 0)
		body = binary.BigEndian.AppendUint16(body, r.rrtype)
		body = binary.BigEndian.AppendUint16(body, dnssdClassIN)
		body = binary.BigEndian.AppendUint16(body, uint16(len(r.rdata)))
		body = append(body, r.rdata...)
		body = binary.BigEndian.AppendUint32(body, r.ttl)

		var hdr [dnssdHdrSize]byte
		binary.BigEndian.PutUint32(hdr[0:4], dnssdVersion)
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(body)))
		binary.BigEndian.PutUint32(hdr[8:12], 0)
		binary.BigEndian.PutUint32(hdr[12:16], replyOp)
		copy(hdr[16:24], ctxBytes[:])
		binary.BigEndian.PutUint32(hdr[24:28], regIndex)

		client.data = append(client.data, hdr[:]...)
		client.data = append(client.data, body...)
	}
	client.tell(true, false)
	p.socketChanged(client)
}

func (p *Process) dnsQueryAsync(end, client *socket, replyOp, flags, iface uint32, rrtype uint16, host string, ctxBytes [8]byte, regIndex uint32) {
	m := p.m
	if rrtype != dnssdTypeA && rrtype != dnssdTypeAAAA {
		// Another kind of record: as the host's resolver has it (see hostQuery).
		m.dnsActive++
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			recs, err := hostQuery(ctx, strings.TrimSuffix(host, "."), rrtype)
			m.post(func() {
				m.dnsActive--
				d, ok := end.proto.(*dnsConn)
				if !ok || d.closed || client.cantReceive {
					return
				}
				if err != nil || len(recs) == 0 {
					recs = []dnsRecord{{rrtype: rrtype, err: dnssdErrNoSuchRecord}}
				}
				p.dnsSendReplies(client, replyOp, iface, host, ctxBytes, regIndex, recs)
			})
		}()
		return
	}
	m.dnsActive++
	protocols := uint32(dnssdProtoIPv4)
	if rrtype == dnssdTypeAAAA {
		protocols = dnssdProtoIPv6
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		found, err := hostLookup(ctx, strings.TrimSuffix(host, "."), protocols)
		m.post(func() {
			m.dnsActive--
			d, ok := end.proto.(*dnsConn)
			if !ok || d.closed || client.cantReceive {
				return
			}
			var recs []dnsRecord
			if err == nil {
				for _, a := range found {
					if rrtype == dnssdTypeA {
						if ip4 := a.ip.To4(); ip4 != nil {
							recs = append(recs, dnsRecord{rrtype: dnssdTypeA, rdata: ip4, ttl: a.ttl})
						}
					} else if ip6 := a.ip.To16(); ip6 != nil && a.ip.To4() == nil {
						recs = append(recs, dnsRecord{rrtype: dnssdTypeAAAA, rdata: ip6, ttl: a.ttl})
					}
				}
			}
			if len(recs) == 0 {
				recs = append(recs, dnsRecord{rrtype: rrtype, err: dnssdErrNoSuchRecord})
			}
			p.dnsSendReplies(client, replyOp, iface, host, ctxBytes, regIndex, recs)
		})
	}()
}

func (p *Process) dnsAddrInfoAsync(end, client *socket, flags, iface, proto uint32, host string, ctxBytes [8]byte, regIndex uint32) {
	m := p.m
	m.dnsActive++
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		found, err := hostLookup(ctx, strings.TrimSuffix(host, "."), dnssdProtoIPv4|dnssdProtoIPv6)
		m.post(func() {
			m.dnsActive--
			d, ok := end.proto.(*dnsConn)
			if !ok || d.closed || client.cantReceive {
				return
			}
			wantV4 := proto == 0 || proto&dnssdProtoIPv4 != 0
			wantV6 := proto == 0 || proto&dnssdProtoIPv6 != 0
			var v4s, v6s []dnsRecord
			if err == nil {
				for _, a := range found {
					if ip4 := a.ip.To4(); ip4 != nil {
						if wantV4 {
							v4s = append(v4s, dnsRecord{rrtype: dnssdTypeA, rdata: ip4, ttl: a.ttl})
						}
					} else if ip6 := a.ip.To16(); ip6 != nil && wantV6 {
						v6s = append(v6s, dnsRecord{rrtype: dnssdTypeAAAA, rdata: ip6, ttl: a.ttl})
					}
				}
			}
			recs := append(v4s, v6s...)
			if flags&dnssdFlagReturnIntermediates != 0 {
				if wantV4 && len(v4s) == 0 {
					recs = append(recs, dnsRecord{rrtype: dnssdTypeA, err: dnssdErrNoSuchRecord})
				}
				if wantV6 && len(v6s) == 0 {
					recs = append(recs, dnsRecord{rrtype: dnssdTypeAAAA, err: dnssdErrNoSuchRecord})
				}
			} else if len(recs) == 0 {
				if wantV4 {
					recs = append(recs, dnsRecord{rrtype: dnssdTypeA, err: dnssdErrNoSuchRecord})
				} else {
					recs = append(recs, dnsRecord{rrtype: dnssdTypeAAAA, err: dnssdErrNoSuchRecord})
				}
			}
			p.dnsSendReplies(client, dnssdReplyAddrInfo, iface, host, ctxBytes, regIndex, recs)
		})
	}()
}

// hostSourceIP asks the host OS routing table which local IP would reach dst without sending any
// packet on the wire (connected UDP socket). Returns nil if the host has no route to dst.
func hostSourceIP(family byte, dst []byte) net.IP {
	network := "udp4"
	if family == 30 {
		network = "udp6"
	}
	conn, err := net.DialUDP(network, nil, &net.UDPAddr{IP: net.IP(dst), Port: 53})
	if err != nil {
		return nil
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	if family == 30 {
		return addr.IP.To16()
	}
	return addr.IP.To4()
}

// com.apple.dnssd.service XPC Mach service (used by Network.framework / libdns_services when
// --network is enabled). Wire format measured against real macOS 27.2.1's com.apple.dnssd.service.
const (
	dnssdServiceName = "com.apple.dnssd.service"
	xpcMsgW00t       = 0x77303074 // "w00t": XPC connection handshake carrying peer + reply ports
	xpcMsgSend       = 0x10000000
)

type dnssdPort struct {
	listener bool
	reply    *port // client's event port received in the "w00t" handshake
}

func (p *Process) dnssdSend(q *port, m message, body []byte) int64 {
	if q.dnssd.listener && m.id == xpcMsgW00t {
		sent, ok := p.outgoing(m, body)
		if !ok {
			return sendTooSmall
		}
		if len(sent.rights) >= 2 && sent.rights[0].port != nil && sent.rights[1].port != nil {
			peer := sent.rights[0].port
			peer.dnssd = &dnssdPort{reply: sent.rights[1].port}
		}
		if m.bits&0x1F == moveSend {
			p.releaseSend(m.remote)
		}
		return 0
	}
	if !q.dnssd.listener && m.id == xpcMsgSend {
		ports, payload, ok := xpcBody(m.bits, body)
		if !ok {
			return sendTooSmall
		}
		req, err := xpcDecode(payload, ports)
		if err != nil {
			return 0
		}
		if m.local != 0 {
			replyDict := &xpcDictionary{}
			replyDict.set("error", int64(0))
			rbody, _ := xpcEncode(replyDict)
			p.answer(m, xpcReply, migReply{body: rbody}, 0)
		}
		if req.string("command") == "getaddrinfo" {
			qid := req.uint("id")
			params, _ := req.values["params"].(*xpcDictionary)
			var host string
			var protocols uint64
			if params != nil {
				host = params.string("hostname")
				protocols = params.uint("protocols")
			}
			p.dnssdXPCGetAddrInfo(q.dnssd.reply, qid, host, protocols)
		}
		if m.bits&0x1F == moveSend {
			p.releaseSend(m.remote)
		}
		return 0
	}
	if m.bits&0x1F == moveSend {
		p.releaseSend(m.remote)
	}
	return 0
}

func (p *Process) dnssdXPCGetAddrInfo(replyPort *port, qid uint64, host string, protocols uint64) {
	if replyPort == nil || replyPort.dead {
		return
	}
	m := p.m
	m.ensureEvents()
	m.dnsActive++
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		trimmed := strings.TrimSuffix(host, ".")
		found, err := hostLookup(ctx, trimmed, dnssdProtoIPv4|dnssdProtoIPv6)
		m.post(func() {
			m.dnsActive--
			if replyPort.dead {
				return
			}
			canon := host
			if canon != "" && !strings.HasSuffix(canon, ".") {
				canon += "."
			}
			wantV4 := protocols == 0 || protocols&dnssdProtoIPv4 != 0
			wantV6 := protocols == 0 || protocols&dnssdProtoIPv6 != 0
			var v4s, v6s []net.IP
			if err == nil {
				for _, a := range found {
					if ip4 := a.ip.To4(); ip4 != nil {
						if wantV4 {
							v4s = append(v4s, ip4)
						}
					} else if ip6 := a.ip.To16(); ip6 != nil && wantV6 {
						v6s = append(v6s, ip6)
					}
				}
			}
			var results []any
			addRecord := func(rtype uint64, rdata []byte, recErr int64, negReason int64) {
				d := &xpcDictionary{}
				d.set("flags", uint64(dnssdFlagAdd))
				d.set("error", recErr)
				d.set("interface_index", uint64(0))
				d.set("rclass", uint64(dnssdClassIN))
				d.set("cname_update", []any{})
				d.set("rdata", rdata)
				if recErr != 0 {
					d.set("negative_reason", negReason)
				}
				d.set("rname", canon)
				d.set("rtype", rtype)
				if recErr == 0 {
					d.set("rprotocol", uint64(1))
				} else {
					d.set("rprotocol", uint64(0))
				}
				results = append(results, d)
			}
			for _, ip := range v4s {
				addRecord(dnssdTypeA, ip, 0, 0)
			}
			for _, ip := range v6s {
				addRecord(dnssdTypeAAAA, ip, 0, 0)
			}
			if wantV4 && len(v4s) == 0 {
				addRecord(dnssdTypeA, []byte{}, dnssdErrNoSuchRecord, 2)
			}
			if wantV6 && len(v6s) == 0 {
				addRecord(dnssdTypeAAAA, []byte{}, dnssdErrNoSuchRecord, 3)
			}
			ev := &xpcDictionary{}
			ev.set("id", qid)
			ev.set("results", results)
			ev.set("error", int64(0))
			evBody, _ := xpcEncode(ev)
			bits := uint32(moveSend) << 8
			post(replyPort, machMessage{
				data: append(header(bits, uint32(24+len(evBody)), 0, xpcMsgSend), evBody...),
			})
		})
	}()
}
