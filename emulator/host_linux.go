package emulator

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// uc_ctl is variadic; the System V calling conventions pass its arguments like any others.
var ucCtl struct {
	set func(uc uintptr, control uint32, value uintptr) int32
	get func(uc uintptr, control uint32, value *int32) int32
}

func ctlSet(uc uintptr, control uint32, value uintptr) int32 { return ucCtl.set(uc, control, value) }
func ctlGet(uc uintptr, control uint32, value *int32) int32  { return ucCtl.get(uc, control, value) }

func hostSymbols() []symbol { return nil }

// commpageRows is what is not zero in the two commpages of an Apple silicon Mac (macOS 27.2),
// in rows of 16 bytes: a Linux host has no commpage of its own to give the guest, of macOS or of
// iOS. The per-boot random values at 0x320 are left out. setupCommpage replaces the clock fields.
var commpageRows = []struct {
	addr  uint64
	bytes string
}{
	{commPage + 0x000, "\x63\x6f\x6d\x6d\x70\x61\x67\x65\x20\x36\x34\x2d\x62\x69\x74\x00"},
	{commPage + 0x010, "\xc8\x7f\x10\xa7\x97\xef\xff\x87\x00\x00\x00\x00\x00\x00\x03\x00"},
	{commPage + 0x020, "\xc8\x7f\x10\xa7\x0e\x0e\x80\x00\x00\x00\x00\x00\x00\x00\x00\x03"},
	{commPage + 0x030, "\x00\x00\x00\x00\x10\x10\x10\x0e\x00\x00\x00\x00\x20\x00\x00\x00"},
	{commPage + 0x080, "\x32\x58\x01\x72\x00\x00\x00\x00\x62\xce\xdc\x1f\x88\xfe\xff\xff"},
	{commPage + 0x090, "\x03\x01\x01\x00\x00\x00\x00\x00\x9f\x31\x23\xe0\x77\x01\x00\x00"},
	{commPage + 0x0a0, "\x16\x10\xc7\x30\xeb\x5f\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	{commPage + 0x0c0, "\xd8\x5c\xc2\x20\x05\x0e\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"},
	{commPage + 0x0d0, "\x00\x00\x10\x30\x30\x00\x10\x20\x00\x00\x10\x30\x20\x00\x10\x20"},
	{commPage + 0x100, "\x00\x00\x00\x00\x09\x00\x00\x00\x00\x00\x00\x00\x03\x01\x00\x00"},
	{commPage + 0x110, "\x00\x00\x30\x30\x20\x00\x10\x20\x00\x00\x10\x30\x20\x00\x10\x20"},
	{commPage + 0x120, "\xac\xc9\xc0\x20\x05\x0e\x00\x00\x37\xe1\xfd\x6a\x00\x00\x00\x00"},
	{commPage + 0x130, "\xc8\xe2\x1b\x7f\xcf\x1e\x66\x49\xa4\x01\x3b\xf5\xb2\x00\x00\x00"},
	{commPage + 0x140, "\x00\x36\x6e\x01\x00\x00\x00\x00\xfc\xff\xff\xff\xff\xff\xff\xff"},
	{commPage + 0x160, "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	{commPage + 0x180, "\x45\x3d\x42\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	{commPage + 0x200, "\x00\x00\x00\x00\x01\x01\x01\x01\x01\x01\x02\x02\x02\x02\x02\x02"},
	{commPageRO + 0x020, "\x00\x00\x00\x00\x0e\x0e\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
	{commPageRO + 0x030, "\x00\x00\x00\x00\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00\x00"},
}

// hostPage is a page of the recorded commpage.
func hostPage(addr uint64, size int) []byte {
	out := make([]byte, size)
	for _, row := range commpageRows {
		if row.addr >= addr && row.addr < addr+uint64(size) {
			copy(out[row.addr-addr:], row.bytes)
		}
	}
	return out
}

// uptimeNanos is nanoseconds of uptime, not counting suspend: the clock Unicorn's counter runs on.
func uptimeNanos() uint64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// darwinErrno maps the Linux errno numbers that mean something else, or nothing, on Darwin.
// Those up to 34 (ERANGE) are the same on both but for EAGAIN.
var darwinErrno = map[syscall.Errno]int64{
	syscall.EAGAIN: 35, syscall.EDEADLK: 11, syscall.ENAMETOOLONG: 63, syscall.ENOLCK: 77, syscall.ENOSYS: eNOSYS,
	syscall.ENOTEMPTY: 66, syscall.ELOOP: 62, syscall.ENODATA: eNOATTR, syscall.EOVERFLOW: 84, syscall.EILSEQ: 92,
	syscall.ENOTSUP: eNOTSUP, syscall.ENOBUFS: 55, syscall.ETIMEDOUT: 60, syscall.ESTALE: 70, syscall.EDQUOT: 69,
}

// socketErrno is what Linux says went wrong with a socket of the Internet's, by what it
// means, as the number a Mac has for it.
var socketErrno = map[syscall.Errno]int64{
	syscall.EPERM: 1, syscall.EINTR: eINTR, syscall.EACCES: eACCES, syscall.EINVAL: eINVAL, syscall.EPIPE: ePIPE,
	syscall.EADDRINUSE: eADDRINUSE, syscall.EADDRNOTAVAIL: eADDRNOTAVAIL, syscall.ENETDOWN: 50, syscall.ENETUNREACH: 51,
	syscall.ENETRESET: 52, syscall.ECONNABORTED: eCONNABORTED, syscall.ECONNRESET: eCONNRESET, syscall.ENOBUFS: 55,
	syscall.ENOTCONN: eNOTCONN, syscall.ETIMEDOUT: eTIMEDOUT, syscall.ECONNREFUSED: eCONNREFUSED, syscall.EHOSTDOWN: 64,
	syscall.EHOSTUNREACH: eHOSTUNREACH, syscall.EAFNOSUPPORT: eAFNOSUPPORT, syscall.EMSGSIZE: eMSGSIZE, syscall.EDESTADDRREQ: eDESTADDRREQ,
}

// hostSocketErrno is what the host's kernel says went wrong with a socket as a Mac says it.
// False for what there is no word of here.
func hostSocketErrno(errno syscall.Errno) (int64, bool) {
	said, ok := socketErrno[errno]
	return said, ok
}

// Linux disconnects datagrams with AF_UNSPEC, releasing automatically
// assigned ports, including bind(..., 0). Rebind the host socket to the
// wildcard with its previous port so the peer can still send replies.
// The guest port stays reserved throughout.
func hostUDPDisconnect(fd int) error {
	local, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	var sa unix.RawSockaddr
	if _, _, err := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); err != 0 {
		return err
	}
	// Once explicitly rebound to a nonzero port, subsequent
	// disconnects preserve that port.
	current, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	switch a := local.(type) {
	case *unix.SockaddrInet4:
		if current.(*unix.SockaddrInet4).Port != 0 {
			return nil
		}
		a.Addr = [4]byte{}
	case *unix.SockaddrInet6:
		if current.(*unix.SockaddrInet6).Port != 0 {
			return nil
		}
		a.Addr, a.ZoneId = [16]byte{}, 0
	}
	return unix.Bind(fd, local)
}

// hostKeepIdle is the host's option for after how long a connection that is quiet is asked
// whether the other is still there.
const (
	hostKeepIdle = unix.TCP_KEEPIDLE
	hostFIONREAD = unix.TIOCINQ // FIONREAD by the name this host's headers give it
)

// hostConnectTime tells a socket of the host's for how many seconds at most a connection may be
// on its way, which Linux has no option for that gives up as a Mac's kernel does: false.
func hostConnectTime(fd, seconds int) bool { return false }

func guestErrno(errno syscall.Errno) int64 {
	if mapped, ok := darwinErrno[errno]; ok {
		return mapped
	}
	if errno > syscall.ERANGE {
		return 5 // EIO
	}
	return int64(errno)
}

// hostWhence is lseek's whence for the host: SEEK_HOLE and SEEK_DATA (3 and 4 on Darwin) are the
// other way round on Linux.
func hostWhence(whence int) int {
	switch whence {
	case 3:
		return unix.SEEK_HOLE
	case 4:
		return unix.SEEK_DATA
	}
	return whence
}

func mtimeSeconds(st *syscall.Stat_t) int64 { return int64(st.Mtim.Sec) }

// utimeOmit is UTIME_OMIT: a date utimensat leaves as it is.
const utimeOmit = (1 << 30) - 2

// hostTimes are a host file's times of access and change, in nanoseconds.
func hostTimes(st *syscall.Stat_t) (access, change int64) {
	return st.Atim.Nano(), st.Mtim.Nano()
}

// fileTimes are a host file's four times, in nanoseconds: when it was last read, written and
// changed, and for when it was made, which this host's stat does not say, when it was written.
func fileTimes(st *syscall.Stat_t) [4]int64 {
	return [4]int64{st.Atim.Nano(), st.Mtim.Nano(), st.Ctim.Nano(), st.Mtim.Nano()}
}

// hostDirList is the names of an open directory in the host's order, as Go's Readdirnames
// gives them (no "." or "..", nor a name of no file), and the inode and kind (DT_*) the host's
// listing has by each, read from its start in one pass.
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
		n, err := syscall.ReadDirent(int(f.Fd()), buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return names, kinds, &os.PathError{Op: "getdents64", Path: f.Name(), Err: err}
		}
		if n <= 0 {
			return names, kinds, nil
		}
		for b := buf[:n]; len(b) >= 19; { // a dirent: number, position, its length, kind, name up to a zero
			length := int(le.Uint16(b[16:]))
			if length < 19 || length > len(b) {
				return names, kinds, nil
			}
			name, _, _ := bytes.Cut(b[19:length], []byte{0})
			if s := string(name); s != "." && s != ".." && le.Uint64(b) != 0 {
				names = append(names, s)
				kinds[s] = listedEntry{Ino: le.Uint64(b), Kind: b[18]}
			}
			b = b[length:]
		}
	}
}

// setFileTimes sets an open host file's times of access and change, in nanoseconds.
func setFileTimes(fd int, access, change int64) error {
	return unix.UtimesNanoAt(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), []unix.Timespec{unix.NsecToTimespec(access), unix.NsecToTimespec(change)}, 0)
}

// hostTCPInfo is what a Mac's kernel says of a TCP socket, which this host has no word for.
func hostTCPInfo(fd, option, size int) []byte { return nil }

// hostNecpInterface and hostInterfaceList are what a Mac's kernel says of its interfaces to a
// policy client and in its list, which this host has no word for.
func hostNecpInterface(index uint32) []byte                      { return nil }
func hostInterfaceList(family int, newer bool, index int) []byte { return nil }

// hostInterfaceIoctl would ask a Mac's kernel of an interface by a Mac's own request.
func hostInterfaceIoctl(six bool, request uint32, asked, list []byte, where int) (int64, bool) {
	return 0, false
}

// hostLookup asks the host's resolver for the addresses of a name. It does not say how long
// they hold, and each is said to hold a minute.
// hostQuery would ask the host for records other than addresses, which this host's resolver is
// not asked for: there are said to be none.
func hostQuery(ctx context.Context, name string, rrtype uint16) ([]dnsRecord, error) {
	return nil, nil
}

func hostLookup(ctx context.Context, name string, protocols uint32) ([]resolvedAddress, error) {
	network := "ip"
	switch protocols {
	case dnssdProtoIPv4:
		network = "ip4"
	case dnssdProtoIPv6:
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, network, name)
	var found []resolvedAddress
	for _, ip := range ips {
		found = append(found, resolvedAddress{ip: ip, ttl: 60})
	}
	return found, err
}

// Linux O_PATH descriptors for symlinks cannot be synced.
func hostSyncLink(*symlinkFD, uint64) (error, bool) { return nil, false }

// limit(diverge): Linux uses fsync for both Darwin sync modes and keeps cache and direct I/O flags in guest state only.
func hostCacheControl(fd int, cmd uint64, on bool) error {
	switch cmd {
	case 51, 85:
		return syscall.Fsync(fd)
	case 45:
		advice := unix.FADV_RANDOM
		if on {
			advice = unix.FADV_NORMAL
		}
		return unix.Fadvise(fd, 0, 0, advice)
	}
	return nil
}

func hostReadAdvice(fd int, advice []byte) error {
	n := le.Uint32(advice[8:])
	if n == 0 {
		return nil
	} // Linux interprets zero as the rest of the file.
	return unix.Fadvise(fd, int64(le.Uint64(advice)), int64(n), unix.FADV_WILLNEED)
}

// Anonymous Linux pipes live on pipefs. A named FIFO lives on the
// filesystem containing its directory entry, even after an unlink.
func hostNamedFIFO(fd int, _ *syscall.Stat_t) (bool, error) {
	var fs unix.Statfs_t
	err := unix.Fstatfs(fd, &fs)
	return fs.Type != unix.PIPEFS_MAGIC, err
}

// limit(diverge): Linux fallocate starts at the logical end, lacks APFS placement and contiguity guarantees and can reuse a prior reservation.
func hostPreallocate(fd int, request []byte) error {
	length := int64(le.Uint64(request[16:]))
	if length == 0 {
		return nil
	}
	if le.Uint32(request[4:]) != 3 || length < 0 {
		return syscall.EINVAL
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if err := unix.Fallocate(fd, unix.FALLOC_FL_KEEP_SIZE, st.Size, length); err != nil {
		return err
	}
	le.PutUint64(request[24:], uint64(length))
	return nil
}

// The guest checks APFS alignment and clips the range to EOF first.
func hostPunchRange(fd int, off, n int64) error {
	return unix.Fallocate(fd, unix.FALLOC_FL_KEEP_SIZE|unix.FALLOC_FL_PUNCH_HOLE, off, n)
}

// hostPunchHole is not offered on Linux, whose hole punching is not F_PUNCHHOLE's.
func hostPunchHole(f *os.File, off, n int64) error { return syscall.ENOTSUP }

// hostFullSync is fsync of f.
func hostFullSync(f *os.File) error { return f.Sync() }

// hostSetMade sets when a file was made, which Linux gives no way to do.
func hostSetMade(*os.File, string, time.Time, bool) error { return errors.ErrUnsupported }

func hostSpeculativeRead(fd int, hint []byte) error {
	off, n := int64(le.Uint64(hint[8:])), int64(le.Uint64(hint[16:]))
	start := off &^ (pageSize - 1)
	if n += off - start; n == 0 {
		return nil
	} // Linux treats zero as the entire file.
	return unix.Fadvise(fd, start, n, unix.FADV_WILLNEED)
}

// hostChipName is "": a Linux host's processor is named in no form a Mac's would be.
func hostChipName() string { return "" }
