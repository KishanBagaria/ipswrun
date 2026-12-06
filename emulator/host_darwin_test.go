package emulator

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// TestHostAddrInfoReplies holds the reading of the host's resolver's answers to the shape
// measured of macOS 27.2.1's mDNSResponder for a name that is another name's: the chain of
// names (CNAME, 5) as a batch of its own, ended, and the addresses in a later batch.
func TestHostAddrInfoReplies(t *testing.T) {
	be := binary.BigEndian
	reply := func(flags uint32, failed int32, kind uint16, rdata []byte, ttl uint32) []byte {
		body := be.AppendUint32(nil, flags)
		body = be.AppendUint32(body, 0)
		body = be.AppendUint32(body, uint32(failed))
		body = append(body, "www.icloud.com.\x00"...)
		body = be.AppendUint16(body, kind)
		body = be.AppendUint16(body, dnssdClassIN)
		body = be.AppendUint16(body, uint16(len(rdata)))
		body = append(body, rdata...)
		body = be.AppendUint32(body, ttl)
		head := be.AppendUint32(nil, dnssdVersion)
		head = be.AppendUint32(head, uint32(len(body)))
		head = be.AppendUint32(head, 0)
		head = be.AppendUint32(head, dnssdReplyAddrInfo)
		head = append(head, make([]byte, 12)...)
		return append(head, body...)
	}
	const more, add = dnssdFlagMoreComing, dnssdFlagAdd
	cname := []byte("\x07www-cdn\x06icloud\x03com\x00")
	var stream []byte
	stream = append(stream, reply(more|add, 0, 5, cname, 3994)...)
	stream = append(stream, reply(add, 0, 5, cname, 4502)...)
	stream = append(stream, reply(more|add, 0, dnssdTypeA, []byte{146, 88, 61, 9}, 27)...)
	stream = append(stream, reply(add, 0, dnssdTypeA, []byte{146, 88, 61, 18}, 27)...)
	found, err := hostAddrInfoReplies(bytes.NewReader(stream), dnssdTypeA)
	if err != nil || len(found) != 2 || !found[0].ip.Equal(net.IPv4(146, 88, 61, 9)) || found[1].ttl != 27 {
		t.Errorf("after the names: %v, %v; want both addresses", found, err)
	}

	stream = append(reply(more|add, 0, 5, cname, 290), reply(add, dnssdErrNoSuchRecord, dnssdTypeAAAA, nil, 143)...)
	if found, err := hostAddrInfoReplies(bytes.NewReader(stream), dnssdTypeAAAA); err != nil || len(found) != 0 {
		t.Errorf("none of the newer family: %v, %v; want none and no error", found, err)
	}

	if found, err := hostAddrInfoReplies(bytes.NewReader(reply(add, 0, 5, cname, 290)), dnssdTypeA); err == nil {
		t.Errorf("names alone, then the end: %v; want an error, the question not answered", found)
	}
}
