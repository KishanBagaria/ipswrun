package emulator

import (
	"bytes"
	"net/netip"
)

// sysNecpMatchPolicy is the one-shot lookup in bsd/net/necp_client.c. Unlike
// necp_client_action, it returns a struct necp_aggregate_result, not TLVs.
func sysNecpMatchPolicy(p *Process, a []uint64) int64 {
	if a[0] == 0 || a[1] == 0 || a[1] > 1024 || a[2] == 0 {
		return -eINVAL
	}
	params := p.read(a[0], a[1])
	for _, proc := range p.m.procs {
		for _, f := range proc.fds {
			if s, ok := f.(*necpSession); ok && len(s.policies) != 0 {
				p.unimplemented("necp_match_policy with policies in a session", a)
				return -eNOSYS
			}
		}
	}

	// With no policies, only the route and the kernel's own exceptions can
	// affect the result. XNU ignores unknown parameters and stops parsing at
	// a truncated TLV, keeping the last valid value of each address.
	var local, remote netip.Addr
	var bound string
	var flags uint32
	for len(params) >= 5 {
		kind, size := params[0], le.Uint32(params[1:])
		params = params[5:]
		if size > uint32(len(params)) {
			break
		}
		v := params[:size]
		params = params[size:]
		switch kind {
		case 250: // NECP_CLIENT_PARAMETER_FLAGS
			if len(v) >= 4 {
				flags = le.Uint32(v)
			}
		case 9: // NECP_CLIENT_PARAMETER_BOUND_INTERFACE
			if len(v) > 0 && len(v) <= 24 {
				name, _, _ := bytes.Cut(v[:len(v)-1], []byte{0})
				if string(name) == "lo0" {
					bound = "lo0"
				} else if o := p.m.outside(); o != nil && string(name) == o.name {
					bound = o.name
				}
			}
		case 12, necpClientParamRemoteAddr:
			if len(v) < 29 { // packed prefix byte and sockaddr union
				continue
			}
			var addr netip.Addr
			switch {
			case v[1] == 16 && v[2] == domainInternet:
				addr = netip.AddrFrom4([4]byte(v[5:9]))
			case v[1] == 28 && v[2] == domainSix:
				addr = netip.AddrFrom16([16]byte(v[9:25]))
			default:
				continue
			}
			if kind == 12 {
				local = addr
			} else {
				remote = addr
			}
		}
	}

	// limit(unmeasured): The no-policy result, loopback exception and entitlement checks follow XNU necp_application_find_policy_match_internal. A booted Mac has its own policies and agents.
	const noMatch = 1    // NECP_KERNEL_POLICY_ID_NO_MATCH
	var result [688]byte // measured on macOS 27.2.1
	le.PutUint32(result[20:], noMatch)
	loopback := func(ip netip.Addr) bool {
		if ip.Is4In6() { // necp_addr_is_loopback matches only ::ffff:127.0.0.1
			return ip.Unmap().As4() == [4]byte{127, 0, 0, 1}
		}
		return ip.IsLoopback()
	}
	if bound == "lo0" || loopback(local) || loopback(remote) {
		le.PutUint32(result[24:], noMatch)
		if p.hasBoolEntitlement("com.apple.developer.media-device-discovery-extension") {
			le.PutUint32(result[:], necpPolicyResultDrop)
		} else {
			le.PutUint32(result[:], necpPolicyResultPass)
			le.PutUint32(result[16:], 1) // lo0
		}
	} else {
		if p.m.outside() != nil {
			p.unimplemented("necp_match_policy requiring an outside route lookup", a)
			return -eNOSYS
		}
		multicast := !remote.Is4In6() && (remote.IsMulticast() || remote == netip.AddrFrom4([4]byte{255, 255, 255, 255}))
		if !p.platform && (p.hasBoolEntitlement("com.apple.developer.on-demand-install-capable") ||
			multicast && p.platformID == 2 && p.sdk>>16 >= 14 && !p.hasBoolEntitlement("com.apple.developer.networking.multicast")) {
			le.PutUint32(result[:], necpPolicyResultDrop)
			le.PutUint32(result[24:], noMatch)
		}
		listener := flags&8 != 0 && local.IsValid() && !local.IsUnspecified()
		if !listener && p.m.multicastRoute && netip.MustParsePrefix("224.0.0.0/24").Contains(remote) {
			le.PutUint32(result[16:], 1)
		}
	}
	p.write(a[2], result[:])
	return 0
}
