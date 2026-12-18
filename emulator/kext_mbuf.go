package emulator

// The kernel's packet buffers (mbuf_t), as a network driver sees them through the BSD KPI
// (kpi_mbuf.h): it allocates them for what it receives, fills them and hands them to its
// interface (ifnet_input), and takes what its interface sends from them. An mbuf is opaque to a
// kext, so one here is the host's, its data in the kernel's memory, where a device reads and
// writes it (mbuf_data_to_physical); the kernel's own mbufs cannot be made here, their zones and
// caches being the kernel's (zalloc's per-processor caches, which only a booted kernel has).
//
// An mbuf is an address nothing is mapped at, so a kernel function given one that is not
// answered here faults on it and is named.
//
// What each call does is xnu's (bsd/kern/kpi_mbuf.c and uipc_mbuf.c, a release behind); the
// sizes of an mbuf's own data and of the clusters are the kernel's, read from it.

const kextMbufBase uint64 = 0x0000_0053_0000_0000

const (
	mbufExt       = 0x0001 // M_EXT: its data is a cluster
	mbufPkthdr    = 0x0002 // M_PKTHDR
	mbufFlagsMask = 0x7cff // the flags a kext may see (mbuf_flags_mask: EXT .. MCAST, FRAG .. HASFCS)
	mbufFixed     = 0x0001 // those it may not change itself (mbuf_cflags_mask: EXT)

	mbufTypeFree = 0 // MT_FREE
	mbufTypeData = 1 // MT_DATA

	mbufCluster    = 2048  // MCLBYTES
	mbufBigCluster = 4096  // MBIGCLBYTES
	mbuf16K        = 16384 // M16KCLBYTES

	mbufCsumRequestMask   = 0x1067      // CSUM_IP, TCP, UDP, TCPIPV6, UDPIPV6, PARTIAL (mbuf_valid_csum_request_flags)
	mbufCsumPerformedMask = 0x1f00      // CSUM_IP_CHECKED, IP_VALID, DATA_VALID, PSEUDO_HDR, PARTIAL (mbuf_valid_csum_performed_flags)
	mbufTSORequestMask    = 0x0030_0000 // CSUM_TSO_IPV4, CSUM_TSO_IPV6 (mbuf_valid_tso_request_flags)
	mbufVLANValid         = 0x0001_0000 // CSUM_VLAN_TAG_VALID
)

type kextMbuf struct {
	buf, size uint64 // where its data may be: its own, or a cluster's
	off, len  uint64 // its data: from buf+off, len bytes (m_data, m_len)
	flags     uint32
	typ       uint32
	next      uint64 // the next of its chain (m_next)
	nextpkt   uint64 // the next packet's first (m_nextpkt)

	// Its packet header's, where it has one (M_PKTHDR).
	pktLen    uint64
	rcvif     uint64
	header    uint64
	csumFlags uint32
	csumData  uint32
	vlan      uint16
	segSize   uint32 // tx_seg_size
}

// mbufSizes are the kernel's: the data an mbuf holds of its own, with and without a packet
// header, and the most a packet's data in mbufs of their own can be (MINCLSIZE), what
// mbuf_get_mlen, mbuf_get_mhlen and mbuf_get_minclsize return.
func (k *kextHost) mbufSizes() (mlen, mhlen, minclsize uint64) {
	if k.mbufMLen == 0 {
		for _, f := range []string{"_mbuf_get_mlen", "_mbuf_get_mhlen", "_mbuf_get_minclsize"} {
			if k.symByName[f] == 0 {
				stopKind(StopUnimplemented, "kext an mbuf is made, and the kernel's %s, which says how much data one holds, is not among its symbols\n%s", f, k.backtrace())
			}
		}
		k.mbufMLen = k.call(k.symByName["_mbuf_get_mlen"]) & 0xFFFFFFFF
		k.mbufMHLen = k.call(k.symByName["_mbuf_get_mhlen"]) & 0xFFFFFFFF
		k.mbufMinCl = k.call(k.symByName["_mbuf_get_minclsize"]) & 0xFFFFFFFF
	}
	return k.mbufMLen, k.mbufMHLen, k.mbufMinCl
}

// newMbuf is an mbuf of the type, with a packet header or not, its data its own (m_get,
// m_gethdr: mbuf_init).
func (k *kextHost) newMbuf(typ uint32, pkthdr bool) uint64 {
	mlen, mhlen, _ := k.mbufSizes()
	m := &kextMbuf{typ: typ, size: mlen}
	if pkthdr {
		m.flags, m.size = mbufPkthdr, mhlen
	}
	m.buf = k.mallocZero(m.size)
	if k.mbufs == nil {
		k.mbufs = map[uint64]*kextMbuf{}
	}
	k.mbufNext++
	at := kextMbufBase + k.mbufNext<<8
	k.mbufs[at] = m
	return at
}

// attachCluster gives the mbuf a cluster of that size for its data (m_mclget and its kin).
func (k *kextHost) attachCluster(at, size uint64) {
	m := k.mbufs[at]
	k.free(m.buf)
	m.buf, m.size, m.off = k.mallocZero(size), size, 0
	m.flags |= mbufExt
}

// mbufAt is the mbuf a kext hands a call, which stops the run at one that is none of these.
func (k *kextHost) mbufAt(at uint64, call string) *kextMbuf {
	m := k.mbufs[at]
	if m == nil {
		stopKind(StopUnimplemented, "kext %s of %#x, which is not an mbuf the host made\n%s", call, at, k.backtrace())
	}
	return m
}

// freeMbuf is m_free: the mbuf and its data are given back, and the next of its chain is
// returned.
func (k *kextHost) freeMbuf(at uint64) uint64 {
	m := k.mbufAt(at, "m_free")
	k.free(m.buf)
	delete(k.mbufs, at)
	return m.next
}

// freeChain is m_freem: each mbuf of a chain.
func (k *kextHost) freeChain(at uint64) {
	for at != 0 {
		at = k.freeMbuf(at)
	}
}

// mbufBytes is the chain's data, mbuf by mbuf (what m_copydata reads of it all).
func (k *kextHost) mbufBytes(at uint64) []byte {
	var out []byte
	for at != 0 {
		m := k.mbufAt(at, "mbuf_copydata")
		out = append(out, k.read(m.buf+m.off, m.len)...)
		at = m.next
	}
	return out
}

// kpiMbufGet is mbuf_get(how, type, &mbuf), and mbuf_gethdr: an mbuf, with no packet header or
// with one.
func kpiMbufGet(k *kextHost)    { kpiMbufMake(k, false) }
func kpiMbufGetHdr(k *kextHost) { kpiMbufMake(k, true) }

func kpiMbufMake(k *kextHost, pkthdr bool) {
	at := k.newMbuf(uint32(k.x(1)), pkthdr)
	k.write(k.x(2), le64(at))
	k.setX(0, 0)
}

// kpiMbufGetPacket is mbuf_getpacket(how, &mbuf): a packet's first mbuf with a 2 KiB cluster
// (m_getpacket_how).
func kpiMbufGetPacket(k *kextHost) {
	at := k.newMbuf(mbufTypeData, true)
	k.attachCluster(at, mbufCluster)
	k.write(k.x(1), le64(at))
	k.setX(0, 0)
}

// kpiMbufMclget is mbuf_mclget(how, type, &mbuf): a 2 KiB cluster for the mbuf, which is made if
// there is none.
func kpiMbufMclget(k *kextHost) {
	p := k.x(2)
	if p == 0 {
		k.setX(0, eINVAL)
		return
	}
	at := k.u64(p)
	if at == 0 {
		at = k.newMbuf(uint32(k.x(1)), false)
		k.write(p, le64(at))
	}
	k.mbufAt(at, "mbuf_mclget")
	k.attachCluster(at, mbufCluster)
	k.setX(0, 0)
}

// kpiMbufAllocPacket is mbuf_allocpacket(how, packetlen, &maxchunks, &mbuf): a packet of mbufs
// that holds that many bytes, in as few segments as m_allocpacket_internal makes it of, which
// is said back in maxchunks, and too many for one asked for (ENOBUFS).
func kpiMbufAllocPacket(k *kextHost) {
	packetLen, chunksAt, out := k.x(1), k.x(2), k.x(3)
	if packetLen == 0 {
		k.setX(0, eINVAL)
		return
	}
	_, mhlen, minclsize := k.mbufSizes()
	var bufSize uint64
	switch {
	case packetLen <= minclsize:
		bufSize = packetLen
	case packetLen <= mbufCluster:
		bufSize = mbufCluster
	case packetLen <= mbufBigCluster:
		bufSize = mbufBigCluster
	default:
		bufSize = mbuf16K
	}
	maxChunks := uint64(0)
	if chunksAt != 0 {
		maxChunks = uint64(k.u32(chunksAt))
	}
	var segs uint64
	switch {
	case bufSize <= mhlen:
		segs = 1
	case bufSize <= minclsize && maxChunks == 1:
		bufSize, segs = mbufCluster, 1
	case bufSize <= minclsize:
		segs = 2
	default:
		segs = (packetLen-1)/bufSize + 1
	}
	if chunksAt != 0 {
		if maxChunks != 0 && segs > maxChunks {
			k.write(chunksAt, le32(uint32(segs)))
			k.setX(0, eNOBUFS)
			return
		}
		k.write(chunksAt, le32(uint32(segs)))
	}
	first := k.newMbuf(mbufTypeData, true)
	switch {
	case bufSize <= mhlen:
	case bufSize <= minclsize:
		k.mbufs[first].next = k.newMbuf(mbufTypeData, false)
	default:
		// Each segment a cluster of the size, but the last, which is of the smallest that
		// holds what is left over.
		resid := packetLen % bufSize
		if packetLen <= bufSize {
			resid = 0
		}
		last := uint64(0)
		for i := range segs {
			at := first
			if i > 0 {
				at = k.newMbuf(mbufTypeData, false)
				k.mbufs[last].next = at
			}
			size := bufSize
			if i == segs-1 && resid > 0 {
				size = mbufCluster
				switch {
				case resid > mbufBigCluster:
					size = mbuf16K
				case resid > mbufCluster:
					size = mbufBigCluster
				}
			}
			k.attachCluster(at, size)
			last = at
		}
	}
	k.write(out, le64(first))
	k.setX(0, 0)
}

// kpiMbufFree is mbuf_free(mbuf): the mbuf, its chain's next returned.
func kpiMbufFree(k *kextHost) { k.setX(0, k.freeMbuf(k.x(0))) }

// kpiMbufFreem is mbuf_freem(mbuf): the chain.
func kpiMbufFreem(k *kextHost) {
	if at := k.x(0); at != 0 {
		k.freeChain(at)
	}
}

// kpiMbufFreemList is mbuf_freem_list(mbuf): each packet of the list, how many returned.
func kpiMbufFreemList(k *kextHost) {
	n := uint64(0)
	for at := k.x(0); at != 0; n++ {
		next := k.mbufAt(at, "mbuf_freem_list").nextpkt
		k.freeChain(at)
		at = next
	}
	k.setX(0, n)
}

func kpiMbufData(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_data")
	k.setX(0, m.buf+m.off)
}

func kpiMbufLen(k *kextHost) { k.setX(0, k.mbufAt(k.x(0), "mbuf_len").len) }

// kpiMbufMaxLen is mbuf_maxlen(mbuf): how much data it may hold, from where its data may start.
func kpiMbufMaxLen(k *kextHost) { k.setX(0, k.mbufAt(k.x(0), "mbuf_maxlen").size) }

func kpiMbufSetLen(k *kextHost) { k.mbufAt(k.x(0), "mbuf_setlen").len = k.x(1) & 0xFFFFFFFF }

// kpiMbufSetData is mbuf_setdata(mbuf, data, len): its data where it may be, else EINVAL.
func kpiMbufSetData(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_setdata")
	data, n := k.x(1), k.x(2)
	if data < m.buf || data+n > m.buf+m.size {
		k.setX(0, eINVAL)
		return
	}
	m.off, m.len = data-m.buf, n
	k.setX(0, 0)
}

func kpiMbufNext(k *kextHost)    { k.setX(0, k.mbufAt(k.x(0), "mbuf_next").next) }
func kpiMbufNextPkt(k *kextHost) { k.setX(0, k.mbufAt(k.x(0), "mbuf_nextpkt").nextpkt) }

// kpiMbufSetNext is mbuf_setnext(mbuf, next): EINVAL for a next that is a packet of a list.
func kpiMbufSetNext(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_setnext")
	if next := k.x(1); next != 0 {
		if n := k.mbufAt(next, "mbuf_setnext"); n.nextpkt != 0 || n.typ == mbufTypeFree {
			k.setX(0, eINVAL)
			return
		}
	}
	m.next = k.x(1)
	k.setX(0, 0)
}

func kpiMbufSetNextPkt(k *kextHost) { k.mbufAt(k.x(0), "mbuf_setnextpkt").nextpkt = k.x(1) }

func kpiMbufFlags(k *kextHost) {
	k.setX(0, uint64(k.mbufAt(k.x(0), "mbuf_flags").flags&mbufFlagsMask))
}

// kpiMbufSetFlags is mbuf_setflags(mbuf, flags): EINVAL for flags that would change EXT, or
// that are not a kext's. One that gives an mbuf a packet header or takes its away (m_reinit)
// stops the run.
func kpiMbufSetFlags(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_setflags")
	flags := uint32(k.x(1))
	if (flags^m.flags)&mbufFixed != 0 || flags&^mbufFlagsMask != 0 {
		k.setX(0, eINVAL)
		return
	}
	if (flags^m.flags)&mbufPkthdr != 0 {
		stopKind(StopUnimplemented, "kext mbuf_setflags gives an mbuf a packet header or takes its away (m_reinit), which is not modelled\n%s", k.backtrace())
	}
	m.flags = flags | m.flags&^mbufFlagsMask
	k.setX(0, 0)
}

func kpiMbufPkthdrLen(k *kextHost) { k.setX(0, k.mbufAt(k.x(0), "mbuf_pkthdr_len").pktLen) }

func kpiMbufPkthdrSetLen(k *kextHost) {
	k.mbufAt(k.x(0), "mbuf_pkthdr_setlen").pktLen = min(k.x(1), 0x7FFFFFFF)
}

func kpiMbufPkthdrRcvif(k *kextHost) { k.setX(0, k.mbufAt(k.x(0), "mbuf_pkthdr_rcvif").rcvif) }

func kpiMbufPkthdrSetRcvif(k *kextHost) {
	k.mbufAt(k.x(0), "mbuf_pkthdr_setrcvif").rcvif = k.x(1)
	k.setX(0, 0)
}

func kpiMbufPkthdrSetHeader(k *kextHost) {
	k.mbufAt(k.x(0), "mbuf_pkthdr_setheader").header = k.x(1)
}

// kpiMbufCopyData is mbuf_copydata(mbuf, off, len, out): that much of the chain's data from
// off, EINVAL where the chain is shorter.
func kpiMbufCopyData(k *kextHost) {
	at, off, n, out := k.x(0), k.x(1), k.x(2), k.x(3)
	if off >= 0x7FFFFFFF || n >= 0x7FFFFFFF {
		k.setX(0, eINVAL)
		return
	}
	if out == 0 || n == 0 {
		k.setX(0, 0)
		return
	}
	for off > 0 {
		if at == 0 {
			k.setX(0, eINVAL)
			return
		}
		m := k.mbufAt(at, "mbuf_copydata")
		if off < m.len {
			break
		}
		off -= m.len
		at = m.next
	}
	for n > 0 {
		if at == 0 {
			k.setX(0, eINVAL)
			return
		}
		m := k.mbufAt(at, "mbuf_copydata")
		c := min(m.len-off, n)
		k.write(out, k.read(m.buf+m.off+off, c))
		n, out, off, at = n-c, out+c, 0, m.next
	}
	k.setX(0, 0)
}

// kpiMbufDataToPhysical is mbuf_data_to_physical(ptr): where a device reaches the data, which
// is where a kext does here.
func kpiMbufDataToPhysical(k *kextHost) {}

// kpiMbufCopyPkthdr is mbuf_copy_pkthdr(dest, src): src's packet header, which it must have,
// copied to dest, which takes one.
func kpiMbufCopyPkthdr(k *kextHost) {
	dst, src := k.mbufAt(k.x(0), "mbuf_copy_pkthdr"), k.mbufAt(k.x(1), "mbuf_copy_pkthdr")
	if src.flags&mbufPkthdr == 0 {
		k.setX(0, eINVAL)
		return
	}
	dst.flags = dst.flags&mbufExt | src.flags&^mbufExt
	dst.pktLen, dst.rcvif, dst.header = src.pktLen, src.rcvif, src.header
	dst.csumFlags, dst.csumData, dst.vlan, dst.segSize = src.csumFlags, src.csumData, src.vlan, src.segSize
	k.setX(0, 0)
}

func kpiMbufGetCsumRequested(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_get_csum_requested")
	k.write(k.x(1), le32(m.csumFlags&mbufCsumRequestMask))
	if v := k.x(2); v != 0 {
		k.write(v, le32(m.csumData))
	}
	k.setX(0, 0)
}

func kpiMbufSetCsumPerformed(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_set_csum_performed")
	m.csumFlags = m.csumFlags&0xFFFF0000 | uint32(k.x(1))&mbufCsumPerformedMask
	m.csumData = uint32(k.x(2))
	k.setX(0, 0)
}

// kpiMbufGetTSORequested is mbuf_get_tso_requested(mbuf, &request, &mss).
func kpiMbufGetTSORequested(k *kextHost) {
	at, req, mss := k.x(0), k.x(1), k.x(2)
	m := k.mbufAt(at, "mbuf_get_tso_requested")
	if m.flags&mbufPkthdr == 0 || req == 0 || mss == 0 {
		k.setX(0, eINVAL)
		return
	}
	r := m.csumFlags & mbufTSORequestMask
	k.write(req, le32(r))
	if r != 0 {
		k.write(mss, le32(m.segSize))
	}
	k.setX(0, 0)
}

func kpiMbufGetVLANTag(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_get_vlan_tag")
	if m.csumFlags&mbufVLANValid == 0 {
		k.setX(0, eNXIO)
		return
	}
	k.write(k.x(1), le16(m.vlan))
	k.setX(0, 0)
}

func kpiMbufSetVLANTag(k *kextHost) {
	m := k.mbufAt(k.x(0), "mbuf_set_vlan_tag")
	m.csumFlags |= mbufVLANValid
	m.vlan = uint16(k.x(1))
	k.setX(0, 0)
}

// hookMbufs answers the mbuf KPI.
func (k *kextHost) hookMbufs() {
	for name, h := range map[string]kextKPIHandler{
		"_mbuf_get": kpiMbufGet, "_mbuf_gethdr": kpiMbufGetHdr, "_mbuf_getpacket": kpiMbufGetPacket,
		"_mbuf_mclget": kpiMbufMclget, "_mbuf_allocpacket": kpiMbufAllocPacket,
		"_mbuf_free": kpiMbufFree, "_mbuf_freem": kpiMbufFreem, "_mbuf_freem_list": kpiMbufFreemList,
		"_mbuf_data": kpiMbufData, "_mbuf_len": kpiMbufLen, "_mbuf_maxlen": kpiMbufMaxLen,
		"_mbuf_setlen": kpiMbufSetLen, "_mbuf_setdata": kpiMbufSetData,
		"_mbuf_next": kpiMbufNext, "_mbuf_nextpkt": kpiMbufNextPkt, "_mbuf_setnext": kpiMbufSetNext,
		"_mbuf_setnextpkt": kpiMbufSetNextPkt, "_mbuf_flags": kpiMbufFlags, "_mbuf_setflags": kpiMbufSetFlags,
		"_mbuf_pkthdr_len": kpiMbufPkthdrLen, "_mbuf_pkthdr_setlen": kpiMbufPkthdrSetLen,
		"_mbuf_pkthdr_rcvif": kpiMbufPkthdrRcvif, "_mbuf_pkthdr_setrcvif": kpiMbufPkthdrSetRcvif,
		"_mbuf_pkthdr_setheader": kpiMbufPkthdrSetHeader, "_mbuf_copydata": kpiMbufCopyData,
		"_mbuf_data_to_physical": kpiMbufDataToPhysical, "_mbuf_copy_pkthdr": kpiMbufCopyPkthdr,
		"_mbuf_get_csum_requested": kpiMbufGetCsumRequested, "_mbuf_set_csum_performed": kpiMbufSetCsumPerformed,
		"_mbuf_get_tso_requested": kpiMbufGetTSORequested,
		"_mbuf_get_vlan_tag":      kpiMbufGetVLANTag, "_mbuf_set_vlan_tag": kpiMbufSetVLANTag,
	} {
		k.patchSymbol(name, h)
	}
}
