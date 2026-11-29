package emulator

import (
	"encoding/hex"
	"strings"
)

// The machine's network interfaces, as the kernel lists them to a program that asks by sysctl
// {CTL_NET, PF_ROUTE, 0, family, NET_RT_IFLIST or NET_RT_IFLIST2, index}: what getifaddrs,
// if_nametoindex and ifconfig read. There is one, the loopback (lo0, the interface 1), with the
// three addresses a Mac that has just started has on it (127.0.0.1, ::1 and fe80::1), as
// measured on macOS 27.2 in a machine just started and on macOS 27.2.1
// (tests/kernel/sockets/ifaces.c). The messages are those bytes, but for what counts:
//
// How many packets and bytes have passed is said as none, nothing here counting packets, where
// a Mac's loopback has carried some by the time a program can ask. When the interface last
// changed is the second after the one the machine came up in, as measured of the machine just
// started, and whole.
//
// The groups the interface listens to (NET_RT_IFLIST2 only) are the five the kernel joins by
// itself, the same on both machines measured; the two of mDNSResponder (224.0.0.251 and
// ff02::fb), which a Mac has once that has started, are not there, nothing here having joined.
//
// As measured: a family other than 0 leaves out the addresses of the other families, and one
// that no address has leaves the interface alone; an interface there is not is nothing, in no
// bytes; the third number is not looked at; with no room for all of it, it is ENOMEM with
// nothing written and a length of 0; other than six numbers is EINVAL (five and seven were
// measured), and to write is EPERM (as a user; as root it was not measured, and stops).

const (
	netRouteList  = 3 // NET_RT_IFLIST
	netRouteList2 = 6 // NET_RT_IFLIST2
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

const loopbackName = "14120100 18030000 6c6f3000 00000000 00000000" // a sockaddr_dl: the interface 1, of the loopback's kind, "lo0"

var (
	// An if_msghdr and its if_data, and an if_msghdr2 and its if_data64, with nothing counted
	// and no time yet.
	loopbackInterface  = unhex("8400050e 10000000 49800000 01000000 18000000 04000000 00400000" + strings.Repeat("00", 72) + "ff009002 00000000 00000000" + loopbackName)
	loopbackInterface2 = unhex("b4000512 10000000 49800000 01000000 00000000 00010000 00000000 00000000 18000000 04000000 00400000" + strings.Repeat("00", 116) + loopbackName)
	// Its addresses, each an ifa_msghdr with the mask, the address and the address again.
	loopbackAddress4 = unhex("3c00050c a4000000 01000000 01000000 00000000 05020000 ff000000 10020000 7f000001 00000000 00000000 10020000 7f000001 00000000 00000000")
	loopbackAddress6 = [][]byte{
		unhex("6800050c a4000000 01000000 01000000 00000000 1c1e0000 00000000 ffffffff ffffffff ffffffff ffffffff 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000"),
		unhex("5000050c a4000000 00010000 01000000 00000000 1c1e0000 00000000 ffffffff ffffffff 00000000 00000000 00000000 1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000 00000000"),
	}
	// The groups it listens to, each an ifma_msghdr2 with the interface's name and the group,
	// those of the newer domain with the interface's number in them as the kernel keeps it.
	loopbackGroup   = "30000000 00000000 01000000 01000000" + loopbackName
	loopbackGroups6 = [][]byte{
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000002 ffb44ca8 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff010001 00000000 00000000 00000001 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000000 00000001 00000000"),
		unhex("44000513" + loopbackGroup + "1c1e0000 00000000 ff020001 00000000 00000001 ff000001 00000000"),
	}
	loopbackGroup4 = unhex("38000513" + loopbackGroup + "10020000 e0000001 00000000 00000000")
)

// sysctlInterfaces answers the list of interfaces, in the older messages or the newer.
func (p *Process) sysctlInterfaces(mib []int32, oldp, oldlenp, newp uint64, a []uint64) int64 {
	switch {
	case len(mib) != 6:
		return -eINVAL
	case newp != 0 && p.uid != 0:
		return -ePERM
	case newp != 0:
		p.unimplemented("sysctl of the list of network interfaces written to as root", a)
		return -eNOSYS
	}
	family, newer, index := mib[3], mib[4] == netRouteList2, mib[5]
	var list []byte
	if index == 0 || index == 1 {
		changed := uint32(p.m.clock.boot.Unix() + 1)
		if newer {
			list = append(list, loopbackInterface2...)
			le.PutUint32(list[152:], changed)
		} else {
			list = append(list, loopbackInterface...)
			le.PutUint32(list[88:], changed)
		}
		if family == 0 || family == domainInternet {
			list = append(list, loopbackAddress4...)
		}
		if family == 0 || family == domainSix {
			for _, address := range loopbackAddress6 {
				list = append(list, address...)
			}
		}
		if newer && (family == 0 || family == domainSix) {
			for _, group := range loopbackGroups6 {
				list = append(list, group...)
			}
		}
		if newer && (family == 0 || family == domainInternet) {
			list = append(list, loopbackGroup4...)
		}
	}
	switch {
	case oldlenp == 0:
		return 0
	case oldp == 0:
		p.write(oldlenp, le64(uint64(len(list))))
		return 0
	case le.Uint64(p.read(oldlenp, 8)) < uint64(len(list)):
		p.write(oldlenp, le64(0))
		return -eNOMEM
	}
	p.write(oldp, list)
	p.write(oldlenp, le64(uint64(len(list))))
	return 0
}
