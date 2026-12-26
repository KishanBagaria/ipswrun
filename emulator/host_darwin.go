package emulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const clockUptimeRaw = 8

// uc_ctl is variadic, and on Apple arm64 variadic arguments travel on the stack, never in
// registers: the six placeholders fill the remaining integer registers so that the value lands
// where the callee looks for it.
var ucCtl struct {
	set func(uc uintptr, control uint32, _, _, _, _, _, _ uintptr, value uintptr) int32
	get func(uc uintptr, control uint32, _, _, _, _, _, _ uintptr, value *int32) int32
}

func ctlSet(uc uintptr, control uint32, value uintptr) int32 {
	return ucCtl.set(uc, control, 0, 0, 0, 0, 0, 0, value)
}

func ctlGet(uc uintptr, control uint32, value *int32) int32 {
	return ucCtl.get(uc, control, 0, 0, 0, 0, 0, 0, value)
}

// From the host's libSystem.
var host struct {
	memcpy     func(to unsafe.Pointer, from, size uintptr) uintptr
	uptimeNsec func(clock int32) uint64
}

func init() {
	for _, s := range []symbol{
		{purego.RTLD_DEFAULT, "memcpy", &host.memcpy},
		{purego.RTLD_DEFAULT, "clock_gettime_nsec_np", &host.uptimeNsec},
	} {
		addr, err := purego.Dlsym(s.library, s.name)
		if err != nil {
			panic("libSystem has no " + s.name)
		}
		purego.RegisterFunc(s.function, addr)
	}
}

func hostSymbols() []symbol { return nil }

// hostPage copies memory of this process: the host's own commpage, which the guest's libsystem
// expects at the same address.
func hostPage(addr uint64, size int) []byte {
	out := make([]byte, size)
	host.memcpy(unsafe.Pointer(&out[0]), uintptr(addr), uintptr(size))
	return out
}

// uptimeNanos is nanoseconds of uptime, not counting sleep (mach_absolute_time's clock).
func uptimeNanos() uint64 { return host.uptimeNsec(clockUptimeRaw) }

// The host is the guest's own kind of system: its errno numbers and lseek's whence are the guest's.
func guestErrno(errno syscall.Errno) int64 { return int64(errno) }

// hostSocketErrno is what the host's kernel says went wrong with a socket as a Mac says it:
// it is one.
func hostSocketErrno(errno syscall.Errno) (int64, bool) { return int64(errno), true }

func hostUDPDisconnect(fd int) error {
	if _, _, err := syscall.Syscall(unix.SYS_DISCONNECTX, uintptr(fd), 0, 0); err != 0 {
		return err
	}
	return nil
}

// hostKeepIdle is the host's option for after how long a connection that is quiet is asked
// whether the other is still there.
const (
	hostKeepIdle = syscall.TCP_KEEPALIVE
	hostFIONREAD = 0x4004667f // _IOR('f', 127, int)
)

// hostConnectTime tells a socket of the host's for how many seconds at most a connection may be
// on its way (TCP_CONNECTIONTIMEOUT). False if the host cannot be told.
func hostConnectTime(fd, seconds int) bool {
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, 0x20, seconds) == nil
}

func hostWhence(whence int) int { return whence }

func mtimeSeconds(st *syscall.Stat_t) int64 { return st.Mtimespec.Sec }

// utimeOmit is UTIME_OMIT: a date utimensat leaves as it is.
const utimeOmit = -2

// hostTimes are a host file's times of access and change, in nanoseconds.
func hostTimes(st *syscall.Stat_t) (access, change int64) {
	return st.Atimespec.Nano(), st.Mtimespec.Nano()
}

// fileTimes are a host file's four times, in nanoseconds: when it was last read, written and
// changed, and when it was made.
func fileTimes(st *syscall.Stat_t) [4]int64 {
	return [4]int64{st.Atimespec.Nano(), st.Mtimespec.Nano(), st.Ctimespec.Nano(), st.Birthtimespec.Nano()}
}

// hostDirList is the names of an open directory in the host's order, as Go's Readdirnames
// gives them (no "." or "..", nor a name of no file), and the inode and kind (DT_*) the host's
// listing has by each, read from its start in one pass by the host's own getdirentries64, which
// Go has no call for: its libraries read a directory by opening it again by name, which one that
// may not be searched does not let them.
func hostDirList(f *os.File) ([]string, map[string]listedEntry, error) {
	if _, err := f.Seek(0, 0); err != nil {
		return nil, nil, err
	}
	var names []string
	kinds := map[string]listedEntry{}
	pooled := dirListBuffers.Get().(*[]byte)
	defer dirListBuffers.Put(pooled)
	buf := *pooled
	for {
		var position int64
		n, _, errno := syscall.Syscall6(344, f.Fd(), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&position)), 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return names, kinds, &os.PathError{Op: "getdirentries64", Path: f.Name(), Err: errno}
		}
		if int(n) <= 0 || int(n) > len(buf) {
			return names, kinds, nil
		}
		for b := buf[:n]; len(b) >= 21; { // a dirent: number, position, its length, its name's, kind, name
			length, named := int(le.Uint16(b[16:])), int(le.Uint16(b[18:]))
			if length < 21 || length > len(b) || 21+named > length {
				return names, kinds, nil
			}
			if name := string(b[21 : 21+named]); name != "." && name != ".." && le.Uint64(b) != 0 {
				names = append(names, name)
				kinds[name] = listedEntry{Ino: le.Uint64(b), Kind: b[20]}
			}
			b = b[length:]
		}
	}
}

// setFileTimes sets an open host file's times of access and change, in nanoseconds.
func setFileTimes(fd int, access, change int64) error {
	// fsetattrlist returns the errno needed to distinguish a host that
	// denies explicit times from an I/O failure. The attributes are
	// packed in bit order, modification before access (vfs_attrlist.c).
	list := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_MODTIME | unix.ATTR_CMN_ACCTIME}
	spec := [2]syscall.Timespec{syscall.NsecToTimespec(change), syscall.NsecToTimespec(access)}
	if _, _, e := syscall.Syscall6(unix.SYS_FSETATTRLIST, uintptr(fd), uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&spec)), unsafe.Sizeof(spec), 0, 0); e != 0 {
		return e
	}
	return nil
}

// hostTCPInfo is what the host's kernel says of a TCP socket of its own (TCP_INFO or
// TCP_CONNECTION_INFO), in at most so many bytes: a Mac's, which is what a guest is to be told.
func hostTCPInfo(fd, option, size int) []byte {
	b, n := make([]byte, size), uint32(size)
	if _, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.IPPROTO_TCP, uintptr(option), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0); errno != 0 {
		return nil
	}
	return b[:n]
}

// hostNecpInterface is what the host's kernel says of one of its interfaces to a client of the
// network's policy (necp_client_action, NECP_CLIENT_ACTION_COPY_INTERFACE), or nil.
func hostNecpInterface(index uint32) []byte {
	fd, _, errno := syscall.Syscall(501, 0, 0, 0) // necp_open
	if errno != 0 {
		return nil
	}
	defer syscall.Close(int(fd))
	b := make([]byte, 116)
	if _, _, errno := syscall.Syscall6(502, fd, 9, uintptr(unsafe.Pointer(&index)), 4, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); errno != 0 {
		return nil
	}
	return b
}

// hostInterfaceList is the host kernel's own list of one of its interfaces (sysctl {CTL_NET,
// PF_ROUTE, 0, family, NET_RT_IFLIST or NET_RT_IFLIST2, index}), with the interface's hardware
// address taken out of each message that names it: an interface's message has the name after
// its header, and a group's (RTM_NEWMADDR2) after 20 bytes.
func hostInterfaceList(family int, newer bool, index int) []byte {
	mib := [6]int32{4, 17, 0, int32(family), 3, int32(index)}
	if newer {
		mib[4] = 6
	}
	var n uintptr
	if _, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 6, 0, uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 || n == 0 {
		return nil
	}
	b := make([]byte, n+n/2)
	n = uintptr(len(b))
	if _, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), 6, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 {
		return nil
	}
	b = b[:n]
	for at := 0; at+4 <= len(b); {
		size := int(b[at]) | int(b[at+1])<<8
		if size < 4 || at+size > len(b) {
			return nil
		}
		name := -1
		switch b[at+3] {
		case 0x0e: // RTM_IFINFO
			name = 112
		case 0x12: // RTM_IFINFO2
			name = 160
		case 0x13: // RTM_NEWMADDR2
			name = 20
		}
		// A sockaddr_dl: its length, AF_LINK, the interface's number, its kind, and how long its
		// name, its address and its selector are, then the name and the address.
		if m := b[at : at+size]; name >= 0 && name+8 <= size && m[name+1] == 18 {
			from, to := name+8+int(m[name+5]), name+8+int(m[name+5])+int(m[name+6])
			if to > size || to > name+int(m[name]) {
				return nil
			}
			clear(m[from:to])
			m[name+6] = 0 // and it has none: an address of nothing would be one made up
		}
		at += size
	}
	return b
}

// hostInterfaceIoctl asks the host's kernel of one of its interfaces by a datagram socket of
// the domain, the request being a Mac's own; list, if given, is where a request that has a
// list is to put it, and where is at which byte of the request its pointer is. The host's errno, negated,
// and whether the host could be asked.
func hostInterfaceIoctl(six bool, request uint32, asked, list []byte, where int) (int64, bool) {
	domain := syscall.AF_INET
	if six {
		domain = syscall.AF_INET6
	}
	fd, err := syscall.Socket(domain, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return 0, false
	}
	defer syscall.Close(fd)
	if list != nil {
		*(*unsafe.Pointer)(unsafe.Pointer(&asked[where])) = unsafe.Pointer(&list[0])
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(request), uintptr(unsafe.Pointer(&asked[0])))
	runtime.KeepAlive(list)
	return -int64(errno), true
}

// hostLookup asks the host's own resolver for the addresses of a name, of the older family
// (1), the newer (2) or both (3), and for how long each holds. The resolver is mDNSResponder,
// asked by its socket as Apple's dnssd_ipc.h has it (an addrinfo_request, 15, answered by 72),
// each family by a connection of its own so that the end of one's answers is known.
func hostLookup(ctx context.Context, name string, protocols uint32) ([]resolvedAddress, error) {
	type answer struct {
		found []resolvedAddress
		err   error
	}
	var asked []chan answer
	for _, protocol := range []uint32{dnssdProtoIPv4, dnssdProtoIPv6} {
		if protocols&protocol == 0 {
			continue
		}
		answers := make(chan answer, 1)
		asked = append(asked, answers)
		go func() {
			found, err := hostLookupFamily(ctx, name, protocol)
			answers <- answer{found, err}
		}()
	}
	var found []resolvedAddress
	var failed error
	for _, answers := range asked {
		a := <-answers
		found = append(found, a.found...)
		if a.err != nil {
			failed = a.err
		}
	}
	if len(found) != 0 {
		return found, nil
	}
	return nil, failed
}

func hostLookupFamily(ctx context.Context, name string, protocol uint32) ([]resolvedAddress, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", "/var/run/mDNSResponder")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if until, ok := ctx.Deadline(); ok {
		conn.SetDeadline(until)
	}
	be := binary.BigEndian
	body := be.AppendUint32(nil, dnssdFlagReturnIntermediates)
	body = be.AppendUint32(body, 0) // any interface
	body = be.AppendUint32(body, protocol)
	body = append(append(body, name...), 0)
	request := be.AppendUint32(nil, dnssdVersion)
	request = be.AppendUint32(request, uint32(len(body)))
	request = be.AppendUint32(request, 0)
	request = be.AppendUint32(request, dnssdOpAddrInfo)
	request = append(request, make([]byte, 12)...) // the context and the index, which are the asker's own
	if _, err := conn.Write(append(request, body...)); err != nil {
		return nil, err
	}
	var taken [4]byte
	if _, err := io.ReadFull(conn, taken[:]); err != nil {
		return nil, err
	}
	if refused := int32(be.Uint32(taken[:])); refused != 0 {
		return nil, fmt.Errorf("the host's resolver refused the question: %d", refused)
	}
	asked := uint16(dnssdTypeA)
	if protocol == dnssdProtoIPv6 {
		asked = dnssdTypeAAAA
	}
	return hostAddrInfoReplies(conn, asked)
}

// hostQuery asks the host's own mDNSResponder for the records of one type of a name, of the
// Internet's class (a query_request, 8, answered by 68), with kDNSServiceFlagsReturnIntermediates
// so that their being none is said too, and gives them as it answered them: each record's data
// as it came, and for how long it holds. The names it is another name for are not given, a
// guest that asks without that flag not being told of them either.
func hostQuery(ctx context.Context, name string, rrtype uint16) ([]dnsRecord, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", "/var/run/mDNSResponder")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if until, ok := ctx.Deadline(); ok {
		conn.SetDeadline(until)
	}
	be := binary.BigEndian
	body := be.AppendUint32(nil, dnssdFlagReturnIntermediates)
	body = be.AppendUint32(body, 0) // any interface
	body = append(append(body, name...), 0)
	body = be.AppendUint16(body, rrtype)
	body = be.AppendUint16(body, dnssdClassIN)
	request := be.AppendUint32(nil, dnssdVersion)
	request = be.AppendUint32(request, uint32(len(body)))
	request = be.AppendUint32(request, 0)
	request = be.AppendUint32(request, dnssdOpQuery)
	request = append(request, make([]byte, 12)...) // the context and the index, which are the asker's own
	if _, err := conn.Write(append(request, body...)); err != nil {
		return nil, err
	}
	var taken [4]byte
	if _, err := io.ReadFull(conn, taken[:]); err != nil {
		return nil, err
	}
	if refused := int32(be.Uint32(taken[:])); refused != 0 {
		return nil, fmt.Errorf("the host's resolver refused the question: %d", refused)
	}
	var found []dnsRecord
	answered := false
	for {
		var header [dnssdHdrSize]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return nil, err
		}
		size := be.Uint32(header[4:])
		if be.Uint32(header[12:]) != dnssdReplyQuery || size > 1<<16 {
			return nil, fmt.Errorf("the host's resolver answered with something else")
		}
		reply := make([]byte, size)
		if _, err := io.ReadFull(conn, reply); err != nil {
			return nil, err
		}
		// Flags, interface, error, the name and its 0, type, class, length, the data, seconds.
		if len(reply) < 12 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		flags, failed := be.Uint32(reply), int32(be.Uint32(reply[8:]))
		end := bytes.IndexByte(reply[12:], 0)
		if end < 0 || len(reply) < 12+end+1+6 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		rest := reply[12+end+1:]
		kind, length := be.Uint16(rest), int(be.Uint16(rest[4:]))
		if len(rest) < 6+length+4 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		data, seconds := rest[6:6+length], be.Uint32(rest[6+length:])
		if kind == rrtype {
			answered = true
			if failed == 0 && flags&dnssdFlagAdd != 0 {
				found = append(found, dnsRecord{rrtype: kind, rdata: append([]byte(nil), data...), ttl: seconds})
			}
		}
		if answered && flags&dnssdFlagMoreComing == 0 {
			return found, nil
		}
	}
}

// hostAddrInfoReplies reads the host's mDNSResponder's answers (72) to an addrinfo_request for
// one type of address, asked with kDNSServiceFlagsReturnIntermediates, until they are all there.
func hostAddrInfoReplies(conn io.Reader, asked uint16) ([]resolvedAddress, error) {
	be := binary.BigEndian
	var found []resolvedAddress
	answered := false
	for {
		var header [dnssdHdrSize]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return nil, err
		}
		size := be.Uint32(header[4:])
		if be.Uint32(header[12:]) != dnssdReplyAddrInfo || size > 1<<16 {
			return nil, fmt.Errorf("the host's resolver answered with something else")
		}
		reply := make([]byte, size)
		if _, err := io.ReadFull(conn, reply); err != nil {
			return nil, err
		}
		// Flags, interface, error, the name and its 0, type, class, length, the address, seconds.
		if len(reply) < 12 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		flags, failed := be.Uint32(reply), int32(be.Uint32(reply[8:]))
		end := bytes.IndexByte(reply[12:], 0)
		if end < 0 || len(reply) < 12+end+1+6 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		rest := reply[12+end+1:]
		kind, length := be.Uint16(rest), int(be.Uint16(rest[4:]))
		if len(rest) < 6+length+4 {
			return nil, fmt.Errorf("the host's resolver answered too little")
		}
		address, seconds := rest[6:6+length], be.Uint32(rest[6+length:])
		if failed == 0 && flags&dnssdFlagAdd != 0 && (kind == dnssdTypeA && length == 4 || kind == dnssdTypeAAAA && length == 16) {
			found = append(found, resolvedAddress{ip: net.IP(address), ttl: seconds})
		}
		if kind == asked {
			answered = true
		}
		// The names the asked one is another name for (CNAME) come first, as a batch of their
		// own whose end is no answer: on macOS 27.2.1 the addresses came up to 120ms after it.
		// The question is answered once a batch ends that held the asked type, as an address or
		// as there being none (-65554), which every lookup measured ended with.
		if answered && flags&dnssdFlagMoreComing == 0 {
			return found, nil
		}
	}
}

// Open only the link itself beneath an anchored directory. Root.OpenFile
// adds O_NOFOLLOW, which conflicts with Darwin's O_SYMLINK.
func hostSyncLink(link *symlinkFD, cmd uint64) (error, bool) {
	parent, err := beneathOpen(link.root, filepath.Dir(link.rel))
	if err != nil {
		return err, false
	}
	defer parent.Close()
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(link.rel), unix.O_SYMLINK|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err, false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFLNK || hostFileOf(&st) != link.lockID {
		return err, false
	}
	return hostCacheControl(fd, cmd, false), true
}

// Only the scalar caching controls and the two sync operations reach here.
func hostCacheControl(fd int, cmd uint64, on bool) error {
	if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(cmd), uintptr(truth(on))); err != 0 {
		return err
	}
	return nil
}

func hostReadAdvice(fd int, advice []byte) error {
	if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), 44, uintptr(unsafe.Pointer(&advice[0]))); err != 0 {
		return err
	}
	return nil
}

// XNU pipe_stat leaves st_dev zero for anonymous pipes.
func hostNamedFIFO(_ int, st *syscall.Stat_t) (bool, error) {
	return st.Dev != 0, nil
}

// The Darwin fstore_t contains only fixed-width integers, no guest pointers.
func hostPreallocate(fd int, request []byte) error {
	if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_PREALLOCATE, uintptr(unsafe.Pointer(&request[0]))); err != 0 {
		return err
	}
	return nil
}

// hostPunchHole deallocates [off, off+n) of f's blocks (F_PUNCHHOLE), which then read as zeros.
func hostPunchHole(f *os.File, off, n int64) error {
	err := hostPunchRange(int(f.Fd()), off, n)
	runtime.KeepAlive(f)
	return err
}

func hostPunchRange(fd int, off, n int64) error {
	arg := struct {
		flags, reserved uint32
		offset, length  int64
	}{offset: off, length: n}
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), 99, uintptr(unsafe.Pointer(&arg))); e != 0 {
		return e
	}
	return nil
}

// hostFullSync is F_FULLFSYNC of f: its data on the medium.
func hostFullSync(f *os.File) error {
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_FULLFSYNC, 0); e != 0 {
		return e
	}
	return nil
}

// hostSetMade sets when the file of a name in an open directory was made, as setattrlist does
// (setattrlistat with ATTR_CMN_CRTIME), of a symbolic link's own if it is not followed.
func hostSetMade(dir *os.File, name string, at time.Time, follow bool) error {
	path, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	list := [24]byte{0: 5, 5: 0x2} // ATTR_BIT_MAP_COUNT, and ATTR_CMN_CRTIME (0x200) of the common ones
	spec := syscall.NsecToTimespec(at.UnixNano())
	var options uintptr
	if !follow {
		options = 1 // FSOPT_NOFOLLOW
	}
	if _, _, errno := syscall.Syscall6(524, dir.Fd(), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&list[0])), uintptr(unsafe.Pointer(&spec)), unsafe.Sizeof(spec), options); errno != 0 {
		return errno
	}
	return nil
}

// fspecread_t holds only flags, padding and two fixed-width offsets.
func hostSpeculativeRead(fd int, hint []byte) error {
	if _, _, err := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), 101, uintptr(unsafe.Pointer(&hint[0]))); err != 0 {
		return err
	}
	return nil
}

// hostChipName is the host's chip as its kernel names it (machdep.cpu.brand_string, "Apple M3
// Max"), or "" if it does not say.
func hostChipName() string {
	name, err := unix.Sysctl("machdep.cpu.brand_string")
	if err != nil {
		return ""
	}
	return name
}
