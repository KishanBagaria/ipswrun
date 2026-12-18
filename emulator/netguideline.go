package emulator

// sysNetQoSGuideline returns whether to use background transfer algorithms
// (bsd/netinet/in_tclass.c). There is no primary interface without --network.
func sysNetQoSGuideline(p *Process, a []uint64) int64 {
	if a[0] == 0 || uint32(a[1]) != 16 {
		return -eINVAL
	}
	q := p.read(a[0], 16) // struct net_qos_param
	var xflags, eflags uint64
	dual := false
	if o := p.m.outside(); o != nil && o.card != nil {
		xflags, eflags = p.xflagsNow(o.card), p.eflagsNow(o.card)
	} else if o != nil {
		dual = o.four && o.six
		flags := func(request uint32) (uint64, bool) {
			var asked [32]byte
			copy(asked[:16], o.name)
			errno, ok := hostInterfaceIoctl(!o.four, request, asked[:], nil, 0)
			return p.interfaceBits(o.name, request, le.Uint64(asked[16:])), ok && errno == 0
		}
		var ok bool
		xflags, ok = flags(getXFlags)
		if ok && dual {
			eflags, ok = flags(getEFlags)
		}
		if !ok {
			p.unimplemented("net_qos_guideline without primary interface flags", a)
			return -eNOSYS
		}
	}
	return transferGuideline(le.Uint64(q), le.Uint32(q[8:]), dual, xflags, eflags)
}

// limit(unmeasured): Low Internet and cost restrictions follow XNU for the guest's single outside interface. Delegated interface flags are unavailable.
func transferGuideline(size uint64, flags uint32, dual bool, xflags, eflags uint64) int64 {
	const expensive, uplink, constrained = 1, 2, 4
	low := uint64(0x20) // IFXF_LOW_INTERNET_DL
	if flags&uplink != 0 {
		low = 0x10 // IFXF_LOW_INTERNET_UL
	}
	switch {
	case xflags&low != 0:
		return 1
	case dual && eflags&0x4000 != 0: // both primary interfaces expensive
		return int64(truth(flags&expensive == 0))
	case dual && xflags&(0x200|0x8000) != 0: // both constrained or ultra constrained
		return int64(truth(flags&constrained == 0))
	default:
		return int64(truth(size >= 5*1024*1024))
	}
}
