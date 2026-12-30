// Package emulator is a minimal user-mode Darwin "kernel" for arm64e on Unicorn.
//
// It starts a macOS or iOS build's own /usr/lib/dyld the way XNU would, lets it map that build's
// dyld shared cache, and pages cache contents in on first touch. What differs between the two
// (where anonymous memory goes, what the system says of itself) follows the platform the cache
// was built for. System calls and Mach traps are
// implemented just far enough for libSystem, CoreFoundation, Foundation, the Objective-C and
// Swift runtimes, Security, SQLite, libdispatch and XPC to run, as one process or as several that
// send each other Mach messages (see Machine); anything unimplemented stops the run with a
// message rather than guessing.
package emulator

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"

	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

const (
	pageSize = dyldcache.PageSize
	// blockSize is how much memory comes in at once when a page of it is first touched: a fault
	// of each page is slow under an emulated CPU. Which page of it was touched is kept (along);
	// memory of no file comes in a page at a time, as a Mac's does (see faultPage).
	blockSize = 16 * pageSize
	commPage  = 0xFFFFFC000
	// arm/cpu_capabilities.h and mach/arm/vm_param.h. Verified against
	// vm_reserved_regions in the macOS 11–27 and iOS 14–27 kernelcaches.
	commPageNest = 0xFC0000000
	gpuStart     = 0x1000000000
	gpuEnd       = 0x7000000000
	// commPageDiagnostic is where in the commpage the word is that says what programs log for
	// diagnosticd (_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG).
	commPageDiagnostic = 0x104
	commPageRO         = 0xFFFFF4000
	pageTables         = 0x0F0000000000
	vaLimit            = 1 << 44 // the emulated core's physical address size; identity mapped
	tbiMask            = 1<<56 - 1
	stackTop           = 0x170000000
	stackSize          = 8 << 20
	exeBase            = 0x100000000
	dyldBase           = 0x120000000
	// Anonymous mappings grow up from here, clear of anything the guest places itself: from 2 TB
	// on macOS, and on iOS from 16 GB, above the largest shared region, as iOS's Objective-C
	// runtime keeps a class's data pointer in 39 bits.
	heapBase    = 0x20000000000
	heapBaseIOS = 0x400000000
	deviceID    = 0x1000004

	// GuestHome is the emulated user's home directory on macOS, and GuestHomeIOS on iOS, as
	// HomeOf says; it is backed by Config.Home on the host.
	GuestHome    = "/Users/emu"
	GuestHomeIOS = "/var/mobile"
	// GuestExe is the path a guest executable of the host's has inside the guest. One of the
	// build's own is at its path there.
	GuestExe = "/emu/guest"
	// GuestHooks is the directory the libraries of the run's hooks are in inside the guest, each
	// by its own name.
	GuestHooks     = "/emu/hooks/"
	guestDyld      = "/usr/lib/dyld"
	cryptex        = "/System/Volumes/Preboot/Cryptexes/OS"
	cryptexLink    = "/System/Cryptexes/OS"
	appCryptex     = "/System/Volumes/Preboot/Cryptexes/App"
	appCryptexLink = "/System/Cryptexes/App"
	exeInode       = 0x5105F2A
	dyldInode      = 0x5105F2B
	cacheInode     = 0x5105F30

	// The machine a guest sees, however it asks, the pid of the first process, and the user every
	// process that is not root's runs as.
	guestPID           = 4242
	guestUID           = 501
	guestGID           = 20
	guestMemory        = 8 << 30
	cpuARM64           = 0x100000C
	cpuSubtypeARM64All = 0
	cpuSubtypeARM64E   = 2
)

var le = binary.LittleEndian

func align(n, a uint64) uint64 { return (n + a - 1) &^ (a - 1) }

// str is a C string.
func str(s string) []byte { return append([]byte(s), 0) }

func le32(values ...uint32) []byte {
	out := make([]byte, 0, 4*len(values))
	for _, v := range values {
		out = le.AppendUint32(out, v)
	}
	return out
}

func le16(values ...uint16) []byte {
	out := make([]byte, 0, 2*len(values))
	for _, v := range values {
		out = le.AppendUint16(out, v)
	}
	return out
}

func le64(values ...uint64) []byte {
	out := make([]byte, 0, 8*len(values))
	for _, v := range values {
		out = le.AppendUint64(out, v)
	}
	return out
}

// thin returns the arm64 slice of a (possibly fat) Mach-O with the first of the given CPU subtypes
// that it has.
func thin(data []byte, subtypes ...types.CPUSubtype) ([]byte, error) {
	slice, _, err := thinSlice(data, subtypes...)
	return slice, err
}

// thinSlice returns the matching arm64 slice of a (possibly fat) Mach-O and its byte offset in data.
func thinSlice(data []byte, subtypes ...types.CPUSubtype) ([]byte, uint64, error) {
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if errors.Is(err, macho.ErrNotFat) {
		// One of another processor's alone is no slice of this one's: a Mac without Rosetta
		// does not run it (EBADARCH, "bad CPU type in executable", as measured of an x86_64
		// program of the release's own in a virtual machine).
		if len(data) >= 8 && le.Uint32(data) == machHeader64 && types.CPU(le.Uint32(data[4:])) != cpuARM64 {
			return nil, 0, errors.New("a Mach-O of another processor's, with no arm64 slice")
		}
		return data, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	size := uint64(len(data))
	for _, subtype := range subtypes {
		for _, a := range fat.Arches {
			if a.CPU == cpuARM64 && a.SubCPU&types.CpuSubtypeMask == subtype && a.Offset64 <= size && a.Size64 <= size-a.Offset64 {
				return data[a.Offset64 : a.Offset64+a.Size64], a.Offset64, nil
			}
		}
	}
	return nil, 0, errors.New("no matching arm64 slice in fat Mach-O")
}

type regionKind uint8

const (
	zeroRegion     regionKind = iota // anonymous memory
	fileRegion                       // a private copy of data, or of file from off, read on first touch
	cacheRegion                      // dyld shared cache pages, rebased on first touch
	sharedRegion                     // shared from off is memory of the host's, which other mappings of it share (see shared.go)
	reservedRegion                   // permanent VM_MEMORY_GUARD entry, with no underlying VM object
)

// region is a reserved range of guest address space; its pages reach Unicorn on first touch.
type region struct {
	ioKit      bool   // alternate accounting for an IOMemoryDescriptor mapping
	userWires  uint16 // nested user mlock requests on this map entry
	fileMap    bool   // mmap of a private file, distinct from the executable and its BSS
	vmID       uint32 // identity of the backing object, retained across protection splits
	noRead     bool   // it may never be read (max_protection lacks VM_PROT_READ)
	readOnly   bool   // it may never be written: shared memory with a name that was opened to read only
	noRun      bool   // it may never be run: System V shared memory
	copied     bool   // a copy of the process was made that shares it, which mach_vm_region says of both from then on
	forked     bool   // a copy of the process was made that has a copy of it, or it is that copy: to be copied when written, which madvise(MADV_ZERO) is refused for
	start, end uint64
	kind       regionKind
	data       []byte
	file       dyldcache.File
	shared     *sharedMemory
	mapsFile   hostFile // the host file a private mapping (fileMap) is a copy of, which keeps it in use (see openonce.go)
	off        uint64
	name       string
	deny       uint32 // what of protAll its pages may not be accessed for (mprotect)
	// What mach_vm_region says besides (see vmregion.go): how far into what it maps the region
	// starts, that memory of no file has been touched and so has something of its own to be
	// that far into, and how it was said it would be read (madvise).
	into     uint64
	touched  bool
	behavior uint32
	// How a copy of the process has it, where the process has said (minherit): one more than
	// VM_INHERIT_SHARE (0), COPY (1) or NONE (2), and 0 where it has not (see inherit.go).
	inherits uint8
	// Memory made to be emptied, and whether it may be now (see taskkeeps.go).
	purgeable  bool
	debugEmpty bool
	volatile   uint32
	// What the memory was said to be for when it was made (a VM_MEMORY_ tag of mmap's or
	// vm_allocate's), which mach_vm_region says back.
	tag uint8
}

func (r *region) prot() uint32 { return protAll &^ r.deny }

// The pmap nests two readable data pages inside a VM range with no
// protection. Ordinary loads and copyin see them, VM queries see the guard.
func commPageData(addr uint64) bool {
	base := addr &^ (pageSize - 1)
	return base == commPage || base == commPageRO
}

func (r *region) accessProt(addr uint64) uint32 {
	if r.kind == reservedRegion && commPageData(addr) {
		return protRead
	}
	return r.prot()
}

func (r *region) maxProt() uint32 {
	m := uint32(protAll)
	if r.noRead {
		m &^= 1
	}
	if r.readOnly {
		m &^= 2
	}
	if r.noRun {
		m &^= 4
	}
	return m
}

func (r *region) setMaxProt(max uint32) {
	r.noRead = max&1 == 0
	r.readOnly = max&2 == 0
	r.noRun = max&4 == 0
}

// denied is what a protection does not allow, as a region keeps it.
func denied(prot uint32) uint32 { return protAll &^ (prot & protAll) }

// stop is the panic value that ends a run: the guest did something the emulator cannot carry on
// from. fault is the panic value for a system call touching unmapped guest memory, which the
// call reports to the guest as EFAULT.
type (
	stop struct {
		message string
		kind    StopKind
		call    string
		where   string
		proc    *Process

		// errno, of a read of the release's files that failed (see readfail.go), is what the
		// system call it was made in fails with; the run stops only if none was.
		errno int64
	}
	fault struct{ message string }
)

func stopf(format string, args ...any) { panic(stop{message: fmt.Sprintf(format, args...)}) }

// stopKind is stopf for a stop whose remedy differs from the rest.
func stopKind(kind StopKind, format string, args ...any) {
	panic(stop{message: fmt.Sprintf(format, args...), kind: kind})
}

// StopKind tells apart the stops a caller can do something about.
type StopKind int

const (
	StopOther         StopKind = iota
	StopUnimplemented          // a system call or Mach trap the emulator has no handler for
	StopTimeout                // the run's deadline passed while the guest was still executing
	StopNoCache                // the restore image gave no dyld shared cache; Cause says why
	StopIdle                   // every thread waits for a Mach message nothing in the process will send
	StopCanceled               // the run's context was done; Cause says why
)

// StopError reports why a guest could not run to completion.
type StopError struct {
	Message   string
	Kind      StopKind
	Cause     error  // what led to it, when something else did
	Process   string // the process that stopped, and its pid, when one did
	PID       uint32
	Call      string // the call that is not implemented, and where it was made from
	Where     string
	Backtrace []string // symbolized
}

func (e *StopError) Error() string { return e.Message }
func (e *StopError) Unwrap() error { return e.Cause }

// SystemFile is what Config.System knows about a guest path.
type SystemFile struct {
	File dyldcache.File // a regular file, read as the guest reads or touches it
	Dir  bool
	// Real, of a directory or file reached through symbolic links, is its path without them: where
	// it is, as F_GETPATH and statfs say (measured on macOS 27.3).
	Real string
	// ReadDir lists the directory's entries when Dir is true and the volume backs it.
	ReadDir func() ([]string, error)
	// Link, of a directory the path's last part only links to, is that symbolic link's text: what
	// lstat and readlink see.
	Link string
	// Inode is what the volume's own record of it says of who owns it and what they may do, if
	// the volume backs it; LinkInode is the same of the symbolic link, where Link is set.
	Inode, LinkInode *Inode
	// Leads, of a symbolic link to what is not on the volume or may not be read there, is the
	// guest path it leads to; Link and LinkInode are then set, and neither Dir nor File.
	Leads string
}

// Inode carries the metadata of a release file, link or directory.
type Inode struct {
	ObjectID uint64 // APFS object number, zero for synthetic or archive entries
	Links    uint32 // number of hard links for a non-directory APFS inode
	Cryptex  bool   // the number belongs to a cryptex (SystemOS, or AppOS if App), independently of the path used to reach it
	App      bool
	Mode     uint16
	UID, GID uint32
	Flags    uint32   // those it carries beside its mode (st_flags)
	Times    [4]int64 // when it was last read, written, changed and made, in nanoseconds since 1970; none if not known
	// Mark is the class of storage it is marked with (the attribute com.apple.rootless), if Marked.
	Mark   string
	Marked bool
}

// Config describes the machine the guests run on.
type Config struct {
	Backend  Backend          // CPU backend (default BackendAuto: Hypervisor.framework / KVM when available, else Unicorn)
	CPUs     int              // number of virtual CPUs (0 or 1 = single core; >1 = parallel vCPUs on Hypervisor/KVM)
	Unicorn  string           // path of the verified libunicorn (see EnsureUnicorn), used when Backend resolves to BackendUnicorn
	Cache    *dyldcache.Cache // the build's dyld shared cache
	CacheDir string           // guest directory the cache files appear in
	Home     string           // host directory behind the guest's home (see HomeOf)
	Data     string           // host directory the machine's own state is kept in (--data), if any
	DataBase string           // a read-only one beneath it (--data-base), whose state the machine starts from
	Mounts   []Mount          // more host directories the guests may change (see CheckMounts)
	Dyld     []byte           // the build's /usr/lib/dyld
	Drivers  []Driver         // the kernel's services, which guests reach through IOKit: none unless given
	Hooks    []Hook           // libraries of the host's that dyld loads into programs of a name (see Hook)
	// Stdout and Stderr, if not nil, are given what the first guest writes to its standard output
	// and error as it writes it, and none of it is kept (Process.Stdout). What the other guests
	// write is always kept.
	Stdout, Stderr io.Writer
	// Stdin is what the guests have at standard input (see Run.Stdin).
	Stdin io.Reader
	// Launch, if not nil, finds the build's own provider of a Mach service that is looked up and
	// that no guest provides, for launchd to start: nil if the build has none. system says the
	// one who asks is root, and sees only the daemons.
	Launch func(service string, system bool) (*Guest, error)
	// Resolve an already launched job by any of its services, even if a
	// different name or its socket originally selected it.
	restart func(service string, system bool) (*Guest, error)
	// Agent, if not nil, finds the build's agent of a label, for launchd to start when it is
	// asked to by the label: known is whether an agent has the label, and the guest is nil for
	// one the run does not have launchd start.
	Agent func(label string) (g *Guest, known bool, err error)
	// AppService, if not nil, finds the service bundle of the type Application that a process
	// finds by the images it told launchd it loaded, for launchd to start one of for it alone
	// (see serviceBundles): nil if those images carry none of that name.
	AppService func(images []string, service string) (*Guest, error)
	// Extension, if not nil, is the job launchd makes of an app extension that a manager of
	// processes submits: by the path of its program and what the manager says of its service.
	// A nil guest is an extension that is not known, and the word says why.
	Extension func(path string, service *xpcDictionary) (*Guest, string, error)
	// Submitted is the job launchd makes of an app a manager of processes gives it whole
	// (routine 1000), from what the manager says of it; and why not, if it makes none.
	Submitted func(plist *xpcDictionary) (*Guest, string, error)
	// SocketJobs are the build's jobs that launchd is to listen at sockets for from the start,
	// and start when one is connected or sent to; nil for none.
	SocketJobs    func() ([]SocketJob, error)
	launchService func(name, protocol string) (uint16, bool, error) // TCP and UDP service names from the release
	// MatchJobs selects jobs for I/O Registry and publisher launch events.
	MatchJobs func() ([]MatchJob, error)
	// AtLoad selects RunAtLoad, StartInterval, StartCalendarInterval and KeepAlive jobs when the first program starts.
	AtLoad func() ([]LoadedJob, error)
	// LoginWindow is whether the run has the login window (com.apple.loginwindow is selected), at
	// which a user logs in: the agents of the Aqua session are loaded then (see Machine.load).
	LoginWindow bool
	allAtLoad   func() ([]LoadedJob, error) // unfiltered, to rebind jobs selected when saving a snapshot
	// PathJobs selects jobs with PathState, QueueDirectories, WatchPaths, StartOnMount or OtherJobEnabled conditions.
	PathJobs func() ([]PathJob, error)
	// HostSpecialPort, if not nil, resolves a launchd HostSpecialPort number declared in the
	// build's launchd plists to its Mach service name.
	HostSpecialPort func(which uint32) (string, error)
	// ServiceOwner, if not nil, says whose a Mach service is by the build's launchd plists,
	// whether or not anything here starts that job.
	ServiceOwner func(service string) (ServiceOwner, error)
	// JobByLabel, if not nil, is the build's daemon of a label, or that the label is an agent's.
	JobByLabel  func(label string) (daemon *Job, agent bool, err error)
	jobsByLabel jobLookup
	jobEnv      []string // base environment for dynamically submitted launchd jobs
	// Program reads a program of the build for a guest to start, whatever of the system volume
	// guests may read: nil for a path with no file, and true for a directory.
	Program func(path string) (image []byte, dir bool, err error)
	// DeviceTree reads the device's flattened device tree, which is what the I/O Registry holds;
	// with none, the registry is not there to ask. It is read when a guest first asks.
	DeviceTree func() ([]byte, error)
	// TXM reads the Trusted Execution Monitor the device boots with (txm.go); nil where there is none.
	TXM func() ([]byte, error)
	// SPTM reads the Secure Page Table Monitor the device boots with, as TXM does.
	SPTM func() ([]byte, error)
	// ChipBoard is the chip and board the device tree's /chosen is given (chip-id and board-id),
	// zero for one not known.
	ChipBoard func() (chip, board uint32, err error)
	// Identity is what makes the device itself, made up and kept with its data volume (see
	// identity.go); nil leaves it out, as no restore image has a device's.
	Identity *Identity
	// KernelCache returns the release's unpacked kernelcache (MH_FILESET on macOS 11+ / iOS 16+)
	// for lazy real-kext execution. Nil when no kernelcache is attached.
	KernelCache func() ([]byte, error)
	// TrustCaches are the release's lists of the code its kernel takes on trust, each under the
	// restore image's key for it; with none, whether code is on them cannot be said. They are
	// read when a guest first asks.
	TrustCaches func() (map[string][]byte, error)
	// KernelReading is what read makes of the release's kernel and the extensions it starts
	// with, unpacked, which is where the sandbox profiles the kernel has by name are. It may be
	// kept between runs under the name, which says what the reading is and how it is made. It
	// is asked for when a guest first asks for a profile the release has no file for; with
	// none, the kernel has no profile by name.
	KernelReading func(name string, read func(kernelcache []byte) ([]byte, error)) ([]byte, error)
	// System serves read-only files from the build's system volume; a lookup failure stops the run.
	System     func(path string) (SystemFile, error)
	systemPath func(uint64) (string, error) // reverse APFS lookup before guest visibility checks
	// Passwd lazily reads the release's template passwd or master.passwd file (nil if unavailable).
	Passwd      func(master bool) ([]byte, error)
	OS          map[string]string // "version", "build" and "release" reported by sysctl
	Trace       bool              // print every system call to stderr
	TraceFilter TraceConfig       // optional scoped or ring-buffered tracing (see trace.go)
	// Survey answers a system call or Mach trap nothing implements with an error (ENOSYS,
	// KERN_INVALID_ARGUMENT) instead of stopping the run, so that one run finds them all.
	Survey bool
	// Network lets a guest connect beyond the machine, by sockets of the host's (see
	// outbound.go). Without it the machine is one with no network: there is no way to any address
	// but its own, as a Mac with no interface but the loopback says (see tcpNowhere).
	Network bool
	// Disk is a raw disk image that is the machine's disk, where it has one (see Run.Disk).
	Disk string
	// RestoreDisk supplies the read-only system image sectors. The caller
	// keeps the backing image open for the machine's lifetime.
	RestoreDisk *io.SectionReader
	// Input is what is done at the machine's keyboard and trackpad, and when (see Run.Input).
	Input []InputEvent
	// Live is where the run's display is served as it runs (see Run.Live).
	Live string
	// Window gives the run's display a window of the host's (see Run.Window).
	Window bool
	// Terminal, if non-nil, attaches the main guest's controlling terminal (/dev/ttys000) to the
	// host terminal (see hosttty.go).
	Terminal *HostTerminal
	// SkipSettle exits as soon as the main guest finishes without sending SIGTERM to background
	// daemons or waiting for them (safe when home/data/mounts are ephemeral: nothing they would
	// still write is kept). What was sent beyond the machine and not yet taken by the host is
	// still waited for.
	SkipSettle bool
	// FastClock warps the virtual clock directly to the next timer deadline whenever every guest
	// thread is idle/sleeping, eliminating real wall-clock waits during long sleeps or timers.
	FastClock bool
	// Stop configures early event-driven stop conditions (see stopcond.go).
	Stop StopConditions
}

// responsibleToken identifies the process responsible for a process (Quarantine 180/182): set to
// self when launched by launchd and inherited across fork, spawn, and exec unless disclaimed.
type responsibleToken struct {
	uid, gid, pid, version uint32
	unique                 uint64
}

// Process is one emulated process.
type Process struct {
	m       *Machine
	pid     uint32
	uid     uint32 // the user it runs as, and its group
	gid     uint32
	groups  []uint32 // the others it is in besides gid (see Process.inGroup)
	listed  []uint32 // every group it is in as setgroups or initgroups gave them, if either did (see setGroups)
	name    string   // of its executable, which is what the process is called
	label   string   // what it is called in traces and diagnostics: its name, with its pid if another has the name
	uc      engine
	cache   *dyldcache.Cache
	dyld    []byte
	mounts  []mounted // the home among them; longest guest path first
	cwd     string    // canonical current working directory
	exe     []byte    // the guest executable
	path    string    // where the guest finds it: only this process does, and no other finds it there
	exePath string    // and where it is on the host, or what it is called if it is not a file there
	// What the executable's code signature says of it, if it has one: the name it was signed
	// under, and the entitlements it was signed with, as a property list and as DER.
	identity, entitlements string
	entitlementsDER        []byte
	// And what the kernel keeps of the signature: that there is one, its code directory's flags,
	// its team, whether it is one of the system's own (its code directory names a platform) and
	// the hash of the code directory, in hexadecimal.
	signed, platform bool
	signedFlags      uint32
	extraCSFlags     uint32 // sticky flags set via csops CS_OPS_SET_STATUS
	platformID       uint32 // Mach-O LC_BUILD_VERSION / LC_VERSION_MIN_* platform ID (PROC_PIDPLATFORMINFO)
	sdk              uint32 // Mach-O LC_BUILD_VERSION / LC_VERSION_MIN_* SDK version (proc_sdk)
	textOff          uint64 // byte offset of the active Mach-O slice within a fat executable (CS_OPS_PIDOFFSET)
	team, cdhash     string
	signature        []byte           // the signature as it is in the file: the region its load command gives (CS_OPS_BLOB)
	qtnID            []byte           // raw quarantine identifier bytes set via Quarantine 87, read by Quarantine 84
	qtnFlags         uint64           // quarantine flags set via Quarantine 87, read by Quarantine 84
	cpumonFatal      bool             // the CPU monitor is to end the task when it fires (proc_rlimit_control CPUMON_MAKE_FATAL); it never fires here (limits.md, Throttling)
	networkUUID      [16]byte         // p_responsible_uuid for delegated NECP attribution
	responsible      responsibleToken // responsible process audit identity, inherited across fork/spawn/exec
	sandboxNote      string           // what the process noted of itself for its sandbox's reports (Sandbox 3)
	sandboxRefs      map[uint32]bool  // per-process retained sandbox reference handles (Sandbox 28/29/2)
	nextSandboxRef   uint32           // monotonic counter for sandboxRefs handles (1-based)
	system           func(path string) (SystemFile, error)
	os               map[string]string
	trace            bool
	survey           bool
	vaultPassed      bool // the call being answered is one a user may make of a data vault (see describe)

	regions                                     []*region // sorted by start
	sharedFileRegions                           int       // regions through which this process can observe a host write
	mapped                                      map[uint64]pageSource
	endResident                                 uint64 // its resident size as its memory was given back, once it ended (see ended.go)
	dirs                                        taskDirectories
	internalPages, externalPages, reusablePages pageLedger
	footprint                                   physicalMemory
	leafPages                                   map[uint64]uint16
	along                                       map[uint64]struct{} // the pages that came in with another touched beside them, not known to be touched (see mincore.go)
	pageWise                                    bool                // the process has asked mincore (see mincorePageWise)
	brk                                         uint64

	fds      map[uint64]fd
	nextPort uint32

	exited     bool
	exitedDone bool
	mcRRThread int
	// inKextRPC is true while this process's single CPU engine (p.uc) is paused inside a
	// synchronous kext->userland Mach RPC to another daemon; the process cannot be re-entered
	// until the RPC returns.
	inKextRPC   bool
	early       bool  // it exited while the guest the run is for was still running
	taskName    *port // its task as those who may only name it have it (see machTaskNameForPid)
	taskInspect *port // and as those who may look at it have it (see tasktoken.go)
	becoming    bool  // it is becoming another program, and closing what that one is not to have
	// Stopped by a signal until SIGCONT comes (see stops.go): by which, whether its parent has
	// been told by wait4, and that SIGCONT was sent it and its parent not told.
	stopped, stopTold, continued bool
	stopSignal                   uint64
	pastEnd                      bool                                 // the fault being taken is of a page past the end of a mapped file
	pageFailed                   string                               // the fault being taken is of a page of a file that could not be read: why
	controlt                     bool                                 // its session's terminal is its own to use (see terminals.go): since it took one, or by coming of one that had
	detached                     bool                                 // it had launchd move it to the background's session (see routineSession)
	demanded                     bool                                 // launchd started this job from its plist
	socketsTaken                 map[string]bool                      // the sockets of its plist it has asked launchd for, by name
	legacyStopping               bool                                 // StopJob keeps the registration after exit
	legacyKillAt                 time.Time                            // retained after exit for RemoveJob only
	plist                        *Job                                 // what its launchd plist says of it, of a job started from one
	events                       map[string]map[string]*xpcDictionary // the events a job of launchd's set itself on each stream, by name: nil for one it took away (see launchd.go)
	bootstrapNames               map[string]bool                      // the names it gave ports of its own with launchd (bootstrap_register)
	bootstraps                   map[string]*xpcDictionary            // what it gave its connections to its own domain's services (routine 710), by name
	loginPrompt                  bool                                 // it is in the domain launchd made for the login window's prompt (see routineLoginPrompt)
	initialDomain                bootstrapKind                        // inherited with the bootstrap port across fork and exec
	domain                       *userDomain                          // of bootstrapOtherUser: which user's domain
	userSession                  bool                                 // the login window had launchd move it to the domain of the user it logged in (see routineLoginPrompt)
	systemSession                bool                                 // launchd started it in the System session rather than a user's (see routineUserSessions)
	eventPorts                   map[string]*service                  // receive ports checked in by event stream name
	eventTokens                  map[string]map[string]uint64         // subscriber tokens by stream and name
	eventPolls                   map[string]carried                   // pending publisher replies by stream
	eventDirty                   map[string]bool                      // streams changed since enumeration
	streamsAsked                 map[string]bool                      // the streams of events it has asked launchd for (see jobAttrs)
	coalitions                   [2]uint64                            // the coalitions it is in, of each kind (see newCoalition)
	systemAudit                  bool                                 // belongs to launchd's initial audit session rather than the user's login session (inherited across fork/exec)
	aio                          []*aioEntry                          // what it asked to be done behind its back and has not taken back (see aio.go)
	auditAsid                    uint32                               // the audit session it put itself in, if it did (see sysSetauditAddr)
	auditMasks                   [2]uint32                            // its audit masks, as root is told them
	exitCode                     int
	exitWhole                    uint32          // all of the status it left with, which waitid says more of than the low byte
	endSignal                    int             // the signal that ended it, if one did (see signals.go)
	pending                      []pendingSignal // the signals no thread has taken yet
	execSignals                  uint32          // pending bits from retired threads, visible only after exec
	guestFault                   *pendingSignal  // the fault the thread that has the CPU just made, on its way out of the hook
	crash                        string          // of a process a fault ended: what it was, and where
	crashInfo                    []CrashMessage  // of a process a crash ended: what its images said of it (crashinfo.go)
	endReason                    string          // why it said it ends (abort_with_payload, terminate_with_payload of itself)
	endSignalWith                int             // the signal it was sent with endReason, which it is the crash of if it ends it
	itimer                       intervalTimer   // the timer that sends it SIGALRM, if it set one
	fault                        string
	faultKind                    StopKind // of the stop that set fault, carried out of the hook it happened in
	faultCall, faultWhere        string   // call name and caller location carried out of the hook
	checkProt                    bool     // enforce region read/write protections in Process.read and Process.write during syscalls
	resume                       bool

	// Threads: see threads.go.
	threads    []*thread
	current    *thread
	nextThread int
	yield      bool // the running thread offered its turn
	inCall     bool // a BSD system call is being answered, by the name calling (see bsd)
	calling    string
	pathWalk       // what the call being answered found as it walked its paths (see files.go)
	searching  int // how deep in finding whether directories may be searched (see searchable)
	waits      uint64
	semaphores map[uint32]int
	handoffs   map[uint64]mutexHandoff // mutexes unlocked for a waiter that had not arrived
	oldMutexes bool
	conds      map[uint64]*condvar // condition variables with pending kernel preposts
	kqueues    map[uint64]*kqueue
	rwlocks    map[uint64]*rwlock
	names      map[uint32]*right // the port rights it holds, by the name it has for each (see ports.go)
	named      map[*port]uint32  // the name it has for a port it can receive from or send to
	// What serve keeps of a process between two servings that nothing stirred it between: that
	// it is still, the queues it had in the order they are served in, those of them that are
	// looked at while it is still, and the ports of its own whose timers were set.
	still bool
	// quiet is a process the sweep need not look at before quietUntil: nothing has touched it
	// since the sweep last did (it has not had the turn, been stirred or signalled, had a
	// thread made, woken, ended or suspended), and nothing of it is looked at each time. What
	// the sweep found then stands: when its next timer or wait is due, and whether a thread
	// of it waits for what nothing brings.
	quiet      bool
	quietUntil time.Time
	quietStuck bool
	served     []*kqueue
	lively     []*kqueue
	timerPorts []*port
	// armed is the timers (mk_timer) that were armed while it held their receive rights, or
	// whose receive rights it was given while they were: those of its own that may be armed
	// (see fireTimers), and some that are no longer.
	armed map[*port]struct{}

	// The files its kqueues watch, while it has done nothing since they were looked for and
	// no watch was made (see vnodeWatches).
	vnodes      []*vnodeWatch
	vnodesKnown bool
	vnodesMade  uint64

	eventData       uint64      // where a kevent says a message it did not deliver is
	ignored         map[int]int // kevent filters nothing emulates, and how many changes each was sent
	sigactions      [numSignals]sigAction
	rlimits         map[uint64][2]uint64 // what setrlimit changed, by resource: {soft, hard}
	cmask           uint32               // umask, once changed (cmaskSet)
	cmaskSet        bool
	nice            int64                // setpriority's, of the process
	darwinBG        bool                 // setpriority(PRIO_DARWIN_PROCESS, 0/self, PRIO_DARWIN_BG) (TASK_POLICY_INTERNAL)
	caClientWork    bool                 // it has made the work interval of an application's drawing, which is made once (see workintervals.go)
	darwinBGExt     bool                 // setpriority(PRIO_DARWIN_PROCESS, other, PRIO_DARWIN_BG) (TASK_POLICY_EXTERNAL)
	kind            uint32               // the kind of process it was started as (posix_spawn's process type), handed on (see sysSetpriority)
	kindUnknown     string               // why its kind is not known, where it is not
	managed         bool                 // a manager of processes said it manages it (memorystatus_control 16)
	images          []string             // the images it told launchd it loaded (routine 800), whose Application services it may connect to
	appServices     map[string]*service  // the services of its own launchd domain (pid/<pid>): Application service bundles, by name
	appClient       *Process             // the process an Application service bundle's process was started for
	appInstance     string               // and which of its client's instances of the service it is, if the client names them; of a daemon that has instances, which it is (see instanceService)
	appInstances    []*Process           // and those started for this one, which end with it
	sfiManaged      bool                 // TASK_POLICY_SFI_MANAGED
	role            int32                // the role it has before the user (PRIO_DARWIN_ROLE)
	iopolicies      map[[2]uint32]uint32 // iopolicysys's, by {scope, type}
	threadStart     uint64               // libpthread's entry points, and what it said of a pthread
	wqThread        uint64
	wqPending       []uint64 // the priorities of work queue thread requests no thread could be had for (servePending)
	wqOpen          bool
	wqAllowSigmask  uint32
	pthreadSize     uint64
	tsdOffset       uint64
	portOffset      uint64
	dispatchQOffset uint64

	log          notes
	unknown      map[unknownMIG]int // how often each was sent
	missing      []*missingCall     // in the order first made
	oids         []string
	sysctls      map[string]any
	stdout       strings.Builder
	stderr       strings.Builder
	usage        usage            // what the process has used of the machine (see usage.go)
	charged      [2]time.Duration // how much of that, as the user and in the kernel, has been counted as a thread's (see charge)
	childrenUsed used             // what the children it has waited for used, and theirs
	childUsage   childUsage       // proc_pid_rusage includes automatically reaped children as well
	exitTicks    uint64           // ri_proc_exit_abstime for a zombie

	// Of a process another started (see spawn.go): which, and whether that one has been told
	// how it ended. ppid is 1, launchd, for a guest of the run's own. stdio is the process whose
	// standard output and error it writes to: itself, or the one it was started under.
	parent     *Process
	vforkDone  func() // wakes parent thread suspended in vfork once child exits or execs
	groupOrder uint64
	pgroup     uint32    // the group it is in, if not one of its own
	session    uint32    // the session it is in, if not one of its own
	execed     bool      // it was started as, or has become, another program than its parent
	began      time.Time // when it was made, by the machine's clock
	startedAt  time.Time // the same, by the time of day (p_start, as against Mach time's ps_start)
	// The port its own task may be read by (task_read_for_pid of itself), while it has a right
	// to it.
	taskRead   *port
	policy     taskPolicy // what it asked of how it is run (see taskpolicy.go)
	target     *thread    // of a request to a thread's port: the thread
	asked      message    // the request to a port of the kernel's that is being answered
	registered [3]carried // the ports it keeps for whoever asks (see kernelports.go)
	msynced    []hostFile // the files whose pages the msync being answered wrote out
	control    procControl
	dirtying   dirtyTracking // what it told the kernel of having work in hand (see procctl.go)
	fdRoom     int           // how many places its table of descriptors has (see procs.go)
	lineage                  // what tells it from every other process there has been (see lineage.go)
	task       *port         // the task's own port, while the process has a right to it (see kernelports.go)
	// Where what it was started with begins, which is the top of its stack from the program's path
	// up, and how many arguments, as the kernel keeps them for whoever asks (kern.procargs2).
	started     uint64
	argc        uint32
	ppid        uint32
	reaped      bool
	stdio       *Process
	cloexec     map[uint64]bool       // the descriptors a program it starts is not to have
	guards      map[uint64]uint32     // the flags of the guard on each descriptor that has one, of those fileport_makeport looks at (see fileports.go)
	guardVals   map[uint64]uint64     // guard identifier values for guarded descriptors (validated by guarded_writev_np/guarded_ftruncate_np)
	special     map[int32]specialPort // the special ports it has set (see taskkeeps.go)
	excPorts    map[int]excAction     // per-exception-type handlers set by task_set_exception_ports
	restartable []restartable         // the stretches of its code a thread is put back in, once registered
	ring        *reclaimRing          // the ring for memory to be given back later, if it has asked for one (see reclaim.go)
	clofork     map[uint64]bool       // the descriptors a copy of it, and a program it starts, are not to have (O_CLOFORK; see noFork)
	attached    [shmEach]attachment   // where it has System V shared memory in (see sysvshm.go)
	semUndo     []semUndo             // what is to be undone of System V semaphores when it ends (see sysvsem.go)
	cpu         cpuTimes              // its timers of the time it runs, and the limit on that (see cputimers.go)
	sugid       bool                  // its program's file raised whom it acts as, or a setuid-family call changed credentials (issetugid)
	privexec    bool                  // per-process p_debugger flag toggled by setprivexec(2)
	raising     *Owner                // of the program it last looked for to run: whom its file would make it (see program)
	others      *otherIDs             // the user and group it really is and has saved, where they are not the ones it acts as (see bsd.go)
	itself      *identity             // whom the process is, kept aside while a call is made by a thread that has taken another's place (see threadidentity.go)
	profile     sandboxProfile
	regRules    *classMap   // decoded lazily from the applied sandbox profile
	extensions  *extensions // the sandbox extensions it holds, if it has put a profile on (see sandboxext.go)

	cacheDir   string
	cachePaths map[string]dyldcache.File
	inodes     map[string]uint64
	slide      uint64 // of the shared region, once dyld maps the cache into it
	slideSet   bool
	imageInfo  [2]uint64 // address and size of dyld's __all_image_info, for TASK_DYLD_INFO

	// dumpSymbols are the symbols of the images the host loaded, once a thread dump has read them.
	dumpSymbols map[string]*machoSymbols

	bootTold uint64 // kern.boottime in microseconds, as the process's commpage says it (see tellBoot)
}

// unknownMIG is a Mach message nothing handles, and the return address of its sender.
type unknownMIG struct {
	id, port uint32
	lr       uint64
}

// missingCall is a system call or Mach trap with no handler that a survey let the guest carry on
// from: how often it was made, and the return address of the first caller.
type missingCall struct {
	name  string // "syscall 2 fork", "mach trap 90 mach_wait_until"
	count int
	lr    uint64
}

// unimplemented is what a call with no handler comes to: the end of the run, or under a survey
// a count, and true for the caller to answer the guest with an error.
func (p *Process) unimplemented(name string, args []uint64) bool {
	lr := p.uc.reg(regLR)
	if !p.survey {
		where := p.where(lr)
		panic(stop{
			message: fmt.Sprintf("unimplemented %s(%s) from %s", name, hexArgs(args[:min(6, len(args))]), where),
			kind:    StopUnimplemented,
			call:    name,
			where:   where,
			proc:    p,
		})
	}
	i := slices.IndexFunc(p.missing, func(m *missingCall) bool { return m.name == name })
	if i < 0 {
		i = len(p.missing)
		p.missing = append(p.missing, &missingCall{name: name, lr: lr})
	}
	p.missing[i].count++
	p.note("%s(%s) is not implemented", name, hexArgs(args[:min(6, len(args))]))
	return true
}

// Unimplemented lists what the guest asked for that the emulator does not implement and answered
// with an error: system calls and Mach traps (only a survey gets past those) and Mach messages.
// It is empty when there were none.
func (p *Process) Unimplemented() string {
	var out []string
	for _, m := range p.missing {
		out = append(out, fmt.Sprintf("  %4d× %s, first from %s", m.count, m.name, p.where(m.lr)))
	}
	var messages []string
	for u, count := range p.unknown {
		messages = append(messages, fmt.Sprintf("  %4d× mach message %d to port %#x from %s", count, u.id, u.port, p.where(u.lr)))
	}
	for filter, count := range p.ignored {
		messages = append(messages, fmt.Sprintf("  %4d× kevent filter %d: its events never happen", count, filter))
	}
	slices.Sort(messages)
	return strings.Join(append(out, messages...), "\n")
}

// guard turns the panics the emulator uses for control flow into an error.
func guard(err *error) {
	if r := recover(); r != nil {
		if *err = stopErr(r); *err == nil {
			panic(r)
		}
	}
}

// guard is guard for a run of the machine, whose stops also say which process made them and where.
func (m *Machine) guard(err *error) {
	if r := recover(); r != nil {
		var proc *Process
		if *err, proc = stopErrProc(r); *err == nil {
			panic(r)
		}
		m.enrichStopError(*err, proc)
	}
}

// stopErr is the error a stop or fault panic stands for, and nil for any other panic.
func stopErr(r any) error {
	err, _ := stopErrProc(r)
	return err
}

func stopErrProc(r any) (error, *Process) {
	switch r := r.(type) {
	case stop:
		return &StopError{Message: r.message, Kind: r.kind, Call: r.call, Where: r.where}, r.proc
	case fault:
		return &StopError{Message: r.message}, nil
	}
	return nil, nil
}

// user is who every guest that is not root's runs as, and owns every file of the home and the
// mounts: on macOS the user emu, of the group staff, and on iOS mobile, as on an iPhone.
type user struct {
	name, home, shell string
	uid, gid          uint32
}

var (
	macUser = user{name: "emu", home: GuestHome, shell: "/bin/zsh", uid: guestUID, gid: guestGID}
	iosUser = user{name: "mobile", home: GuestHomeIOS, shell: "/bin/sh", uid: guestUID, gid: guestUID}
)

// userOf is the user of a platform's builds.
func userOf(platform dyldcache.Platform) user {
	if platform.Embedded() {
		return iosUser
	}
	return macUser
}

// HomeOf is the guest's home directory on a platform: GuestHome, or GuestHomeIOS.
func HomeOf(platform dyldcache.Platform) string { return userOf(platform).home }

// heapStart is where anonymous mappings start for a process of the platform's.
func heapStart(platform dyldcache.Platform) uint64 {
	if platform.Embedded() {
		return heapBaseIOS
	}
	return heapBase
}

// newProcess gives the machine a process with a stack, the commpage and the MMU set up, ready for
// load.
func (m *Machine) newProcess(executable string, exe []byte, path string) (p *Process, err error) {
	cfg := m.cfg
	m.started++
	p = &Process{m: m, fdRoom: fdRoomAtFirst, pid: guestPID + m.started - 1, uid: m.user.uid, gid: m.user.gid, name: filepath.Base(executable), label: filepath.Base(executable), path: path, mounts: m.mounts, cwd: "/", cache: cfg.Cache, dyld: m.dyld, exe: exe, exePath: executable,
		system: cfg.System, os: cfg.OS, trace: cfg.Trace, survey: cfg.Survey,
		mapped: map[uint64]pageSource{}, brk: heapStart(cfg.Cache.Platform), nextPort: 0x1003, unknown: map[unknownMIG]int{}, semaphores: map[uint32]int{}, handoffs: map[uint64]mutexHandoff{}, conds: map[uint64]*condvar{}, kqueues: map[uint64]*kqueue{}, rwlocks: map[uint64]*rwlock{},
		names: map[uint32]*right{}, named: map[*port]uint32{}, ignored: map[int]int{},
		fds:      map[uint64]fd{0: m.stdinFile(), 1: &stdioFile{host: 1}, 2: &stdioFile{host: 2}},
		cacheDir: cfg.CacheDir, cachePaths: map[string]dyldcache.File{}, inodes: map[string]uint64{path: exeInode, guestDyld: dyldInode}}
	p.usage.wakes.Last = m.clock.ticks()
	p.ppid, p.stdio, p.cloexec, p.clofork = launchdPID, p, map[uint64]bool{}, map[uint64]bool{}
	p.startedAt, p.began = m.clock.wallAndNow()
	// The first of the three ports a task keeps is the port it finds launchd by, which launchd
	// keeps for whatever it starts and a process hands down: as measured (macOS 27.2) of a
	// user's program started from a shell, of root's, and of a daemon launchd started. libxpc
	// has a program that is launchd's own to run (xpcproxy) find launchd by it, on an iPhone
	// too, where it was not measured.
	p.registered[0] = p.takeIn(bootstrapPort, copySend)
	cacheName := cfg.Cache.Name
	if cacheName == "" {
		cacheName = CacheName
	}
	for suffix, f := range cfg.Cache.Files {
		p.cachePaths[cfg.CacheDir+"/"+cacheName+suffix] = f
	}
	for i, path := range slices.Sorted(maps.Keys(p.cachePaths)) {
		p.inodes[path] = cacheInode + uint64(i)
	}
	if p.uc, err = newEngine(m.backend, p); err != nil {
		return nil, err
	}
	// The initial thread starts at user-interactive QoS (threadctl.c).
	p.current = &thread{port: mainThreadPort, ctx: p.uc.newContext(), control: threadControl{Class: 6}}
	p.nameThread(p.current, mainThreadPort)
	p.threads = []*thread{p.current}
	created := p
	defer func() {
		if err != nil {
			created.Close()
			p = nil
		}
	}()
	defer guard(&err)
	p.uc.setReg(regCPACREL1, 3<<20)
	p.addRegion(&region{start: stackTop - stackSize, end: stackTop, name: "stack"})
	p.reserveVM()
	p.setupCommpage()
	if err := p.setupMMU(); err != nil {
		return nil, err
	}
	// Two processes of one program are told apart by their pids.
	for _, other := range m.procs {
		if other.label == p.label {
			p.label = fmt.Sprintf("%s.%d", p.label, p.pid)
		}
	}
	m.groupSeq++
	p.groupOrder = m.groupSeq
	m.procs = append(m.procs, p)
	return p, nil
}

// Close releases the engine and any host files the guest left open.
func (p *Process) Close() { p.m.thread.do(p.close) }

func (p *Process) close() {
	if p.uc == nil {
		return
	}
	p.forgetRegistered()
	for _, t := range p.threads {
		if t.ctx != 0 {
			p.uc.freeContext(t.ctx)
			t.ctx = 0
		}
	}
	for n, f := range p.fds {
		switch td := f.(type) {
		case *hostFileFD:
			p.hostClose(td)
		case *shmFile:
			td.release()
		}
		delete(p.fds, n)
	}
	p.uc.close()
	p.uc = nil
}

// Label is what the process is called in traces and diagnostics: the name of its executable.
func (p *Process) Label() string { return p.label }

// PID returns the process's guest PID.
func (p *Process) PID() uint32 { return p.pid }

// Path returns the process's guest executable path.
func (p *Process) Path() string { return p.path }

// ExitCode is the guest's exit status; ok is false if it never exited.
func (p *Process) ExitCode() (code int, ok bool) {
	if p.endSignal != 0 { // as a shell reports a program that a signal ended
		return 128 + p.endSignal, p.exited
	}
	return p.exitCode, p.exited
}

// LeftEarly reports whether a guest that was started beside the main one exited before it did:
// not when it was asked to, at the end, but while it may still have been needed.
func (p *Process) LeftEarly() bool { return p.early }

// OnDemand reports whether the process is a daemon or an agent of the release's that launchd
// started from its plist.
func (p *Process) OnDemand() bool { return p.demanded }

// Stdout is everything the guest wrote to file descriptor 1.
func (p *Process) Stdout() string { return p.output().stdout.String() }

// output is the process that holds what p wrote: itself, unless it is a program put in the
// place of the one that was started (execve), which goes on writing where that one did.
func (p *Process) output() *Process {
	if p.parent == nil {
		return p.stdio
	}
	return p
}

// Stderr is everything the guest wrote to file descriptor 2.
func (p *Process) Stderr() string { return p.output().stderr.String() }

// MappedPages is the number of guest pages that were actually touched.
func (p *Process) MappedPages() int { return len(p.mapped) }

// ---- memory ----

func (p *Process) addRegion(r *region) *region {
	i := sort.Search(len(p.regions), func(i int) bool { return p.regions[i].start >= r.start })
	p.regions = slices.Insert(p.regions, i, r)
	if r.shared != nil {
		r.shared.retain()
		if r.shared.file != nil {
			p.sharedFileRegions++
		}
	}
	return r
}

// regionFrom is the region an address is in, or the first above it.
func (p *Process) regionFrom(addr uint64) *region {
	if i := sort.Search(len(p.regions), func(i int) bool { return p.regions[i].end > addr }); i < len(p.regions) {
		return p.regions[i]
	}
	return nil
}

func (p *Process) findRegion(addr uint64) *region {
	i := sort.Search(len(p.regions), func(i int) bool { return p.regions[i].start > addr }) - 1
	if i >= 0 && addr < p.regions[i].end {
		return p.regions[i]
	}
	return nil
}

func (p *Process) overlaps(start, end uint64) []*region {
	var out []*region
	for _, r := range p.regions {
		if r.start < end && start < r.end {
			out = append(out, r)
		}
	}
	return out
}

func (p *Process) isMapped(addr uint64) bool {
	_, ok := p.mapped[addr/pageSize]
	return ok
}

func (p *Process) unmap(start, end uint64) {
	for _, r := range p.overlaps(start, end) {
		if r.kind == reservedRegion {
			// vm_map_delete clips permanent entries but leaves them in place.
			lo, hi := max(start, r.start), min(end, r.end)
			p.split(lo)
			p.split(hi)
			continue
		}
		i := slices.Index(p.regions, r)
		p.regions = slices.Delete(p.regions, i, i+1)
		if r.ioKit {
			n := min(end, r.end) - max(start, r.start)
			p.footprint.IOKit -= n
			p.footprint.Total.Debit += n
		}
		if r.start < start {
			head := *r
			head.end = start
			p.addRegion(&head)
		}
		if r.end > end {
			tail := *r
			tail.start, tail.off, tail.into = end, r.off+(end-r.start), r.into+(end-r.start)
			p.addRegion(&tail)
		}
		if r.shared != nil {
			defer r.shared.releaseBy(p) // once the engine no longer maps it
		}
	}
	p.discardPages(start, end)
}

// discardPages removes resident translations without changing the VM map.
func (p *Process) discardPages(start, end uint64) {
	if n := (end - start) / pageSize; n < uint64(len(p.along)) {
		for a := start; a < end; a += pageSize {
			delete(p.along, a/pageSize)
		}
	} else {
		for page := range p.along {
			if page >= start/pageSize && page < end/pageSize {
				delete(p.along, page)
			}
		}
	}
	if end <= start {
		return
	}
	// Each run of resident pages goes in one unmapping. The pages are start's and each a page on
	// below end, at start's offset in its page. A range of more pages than are resident (an
	// allocator's reservation of gigabytes, made at every process's start) is walked by what is
	// resident in it rather than by its pages.
	first, offset := start/pageSize, start%pageSize
	last := first + (end-start)/pageSize
	if (end-start)%pageSize != 0 {
		last++
	}
	var resident []uint64
	if last-first > uint64(len(p.mapped)) {
		for page := range p.mapped {
			if page >= first && page < last {
				resident = append(resident, page)
			}
		}
		slices.Sort(resident)
	} else {
		for page := first; page < last; page++ {
			if _, ok := p.mapped[page]; ok {
				resident = append(resident, page)
			}
		}
	}
	if start < commPage+pageSize && end > commPageRO {
		resident = slices.DeleteFunc(resident, func(page uint64) bool { return commPageData(page * pageSize) })
	}
	for i := 0; i < len(resident); {
		j := i + 1
		for j < len(resident) && resident[j] == resident[j-1]+1 {
			j++
		}
		p.usage.peak = max(p.usage.peak, len(p.mapped)) // before it has fewer
		for _, page := range resident[i:j] {
			p.removePage(page)
		}
		p.uc.memUnmap(resident[i]*pageSize+offset, (resident[j-1]+1-resident[i])*pageSize)
		i = j
	}
}

type allocation struct {
	addr      uint64
	fixed     bool
	mask      uint64
	kind      regionKind
	data      []byte
	file      dyldcache.File // instead of data: read from off as pages are touched
	shared    *sharedMemory  // instead of either: the mapping is this memory, from off
	off       uint64
	name      string
	keepOther bool   // a fixed request fails instead of replacing what is there
	deny      uint32 // see region
}

// alloc reserves guest address space; false when a fixed request cannot be honored.
func (p *Process) alloc(size uint64, a allocation) (uint64, bool) {
	if size > vaLimit {
		return 0, false
	}
	size = align(size, pageSize)
	var start uint64
	if a.fixed {
		if a.addr&tbiMask+size > vaLimit {
			return 0, false
		}
		start = a.addr &^ (pageSize - 1)
		if fixedInReservation(a.addr, size) || a.keepOther && len(p.overlaps(start, start+size)) > 0 {
			return 0, false
		}
		if a.shared != nil { // held while what is there goes, which may be the only mapping of it
			defer a.shared.retain().release()
		}
		p.unmap(start, start+size)
	} else {
		// Past all that was placed anywhere before, and past what was since put at a place of
		// its own choosing beyond that (memory mapped where it was asked to be, or grown where
		// it is), which nothing placed anywhere may lie on.
		start = align(p.brk, max(a.mask+1, pageSize))
		for taken := p.overlaps(start, start+size+pageSize); len(taken) != 0; taken = p.overlaps(start, start+size+pageSize) {
			start = align(taken[len(taken)-1].end+pageSize, max(a.mask+1, pageSize))
		}
		if start+size+pageSize > vaLimit || start+size < start { // more than there are addresses for: none is had, and what is had after is not put past them
			return 0, false
		}
		p.brk = start + size + pageSize
	}
	p.addRegion(&region{start: start, end: start + size, kind: a.kind, data: a.data, file: a.file, shared: a.shared, off: a.off, name: a.name, deny: a.deny})
	return start, true
}

// split makes at, if it is inside a region, the start of one.
func (p *Process) split(at uint64) {
	if r := p.findRegion(at); r != nil && r.start < at {
		tail := *r
		tail.start, tail.off, tail.into = at, r.off+(at-r.start), r.into+(at-r.start)
		r.end = at
		p.addRegion(&tail)
	}
}

// forbidden says what stands in the way of the pages of [start, end) being used as prot, by the
// first that does in the order of their addresses, as measured: 0 for nothing, 1 for a page
// that is no memory, 2 for memory that may never be used so.
func (p *Process) forbidden(start, end uint64, prot uint32) int {
	for a := start; a < end; {
		r := p.findRegion(a)
		switch {
		case r == nil:
			return 1
		case prot&1 != 0 && r.noRead || prot&2 != 0 && r.readOnly || prot&4 != 0 && r.noRun:
			return 2
		}
		a = r.end
	}
	return 0
}

// protect gives the pages of [start, end) the protection prot (of protAll), as mprotect does;
// false if any of them is not mapped. Pages Unicorn has get it now, the others when touched.
func (p *Process) protect(start, end uint64, prot uint32) bool {
	for a := start; a < end; {
		r := p.findRegion(a)
		if r == nil || r.kind == reservedRegion && prot != 0 {
			return false
		}
		a = r.end
	}
	// PROT_NONE is already in force. The nested data pages keep their
	// separate read-only translations, even on a partial protection change.
	if reservedAddress(start) && end <= gpuEnd {
		return true
	}
	if !reservedAddress(start) {
		p.split(start)
	}
	if !reservedAddress(end) {
		p.split(end)
	}
	for _, r := range p.overlaps(start, end) {
		if r.kind != reservedRegion {
			r.deny = denied(prot)
		}
	}
	for a := start; a < end; {
		if reservedAddress(a) {
			a = gpuEnd
			continue
		}
		if !p.isMapped(a) {
			a += pageSize
			continue
		}
		b := a
		effective := p.pageProt(a/pageSize, prot)
		for b < end && p.isMapped(b) && p.pageProt(b/pageSize, prot) == effective {
			b += pageSize
		}
		p.uc.memProtect(a, b-a, effective)
		a = b
	}
	if !p.uc.nativeMMU() {
		p.uc.forgetTranslations() // a native engine's memProtect forgets what it changed
	}
	return true
}

// materialize gives Unicorn the 16-page block around addr, filled from the region's backing.
// cachePage names a page of a shared cache as the processes that have it at one slide read it.
type cachePage struct {
	cache       *dyldcache.Cache
	addr, slide uint64
}

// cachePages is what the shared cache has for n bytes of whole pages at a, which is in it. A
// page is read from the build once for the machine and kept as it was read: the processes of a
// machine have the cache at one slide, as a Mac's do, and what one of them has touched the
// next mostly touches too, where to read it again is to open and check a megabyte of the
// build's image for each. What a process then writes there is its own, and not kept.
func (p *Process) cachePages(a, n uint64) []byte {
	m, key := p.m, cachePage{p.cache, a - p.slide, p.slide}
	kept := true
	for o := uint64(0); o < n && kept; o += pageSize {
		_, kept = m.cachePages[cachePage{key.cache, key.addr + o, key.slide}]
	}
	if kept && n == pageSize {
		return m.cachePages[key]
	}
	if kept {
		data := make([]byte, 0, n)
		for o := uint64(0); o < n; o += pageSize {
			data = append(data, m.cachePages[cachePage{key.cache, key.addr + o, key.slide}]...)
		}
		return data
	}
	data, err := away(m.clock, func() ([]byte, error) { return p.cache.Page(key.addr, n, key.slide) })
	if err != nil {
		stopf("shared cache page %#x: %v", key.addr, err)
	}
	if m.cachePages == nil {
		m.cachePages = map[cachePage][]byte{}
	}
	for o := uint64(0); o+pageSize <= uint64(len(data)); o += pageSize {
		page := cachePage{key.cache, key.addr + o, key.slide}
		// A partial miss can reread a page already backed by a frame.
		if _, held := m.cacheFrames[page]; !held {
			m.cachePages[page] = data[o : o+pageSize : o+pageSize]
		}
	}
	return data
}

// frameSharer is an engine whose address spaces can point at one frame together (vmEngine).
type frameSharer interface {
	newFrame(data []byte) (ipa uint64, contents []byte)
	releaseFrame(ipa uint64)
	memMapFrames(addr uint64, frames []uint64, prot uint32)
}

// shareCachePages maps the pages of the shared cache from a to b, which the process may not
// write, to the frames the machine keeps for them: one frame for each page however many
// processes have it, as a Mac's processes have the shared region's. Nothing of it is seen by
// the guests: what they are told of their memory comes from the regions and the pages they
// have (p.mapped), not from the frames. A page that is made writable gets a frame of its own
// first (ownLocked). It says whether the engine can share frames.
func (p *Process) shareCachePages(a, b uint64, prot uint32) bool {
	fs, ok := p.uc.(frameSharer)
	if !ok {
		return false
	}
	m := p.m
	if m.cacheFrames == nil {
		m.cacheFrames, m.framer = map[cachePage]uint64{}, fs
	}
	frames := make([]uint64, 0, (b-a)/pageSize)
	var data []byte
	for o := a; o < b; o += pageSize {
		key := cachePage{p.cache, o - p.slide, p.slide}
		ipa, ok := m.cacheFrames[key]
		if !ok {
			if data == nil {
				data = p.cachePages(a, b-a)
			}
			// The machine holds this immutable frame until Close. Reuse its
			// bytes for later private faults instead of retaining the read buffer.
			ipa, m.cachePages[key] = fs.newFrame(data[min(o-a, uint64(len(data))):min(o-a+pageSize, uint64(len(data)))])
			m.cacheFrames[key] = ipa
		}
		frames = append(frames, ipa)
	}
	fs.memMapFrames(a, frames, prot)
	return true
}

func (p *Process) materialize(addr uint64) bool { return p.faultPage(addr, false) }

func (p *Process) faultPage(addr uint64, writing bool) bool {
	return p.pageIn(p.findRegion(addr), addr, writing)
}

func (p *Process) pageIn(r *region, addr uint64, writing bool) bool {
	p.pageFailed = ""
	if r == nil || r.kind == reservedRegion {
		return false
	}
	b0 := r.start + (addr-r.start)/blockSize*blockSize
	b1 := min(b0+blockSize, r.end)
	anon := anonymousAt(r, addr)
	if r.kind == fileRegion && r.file == nil && !anon {
		// An initialized segment and its anonymous tail may share a region.
		// A file fault must not populate the following BSS pages.
		b1 = min(b1, r.start+align(uint64(len(r.data))-r.off, pageSize))
	}
	source := anonymousPage
	if r.kind == cacheRegion || r.kind == fileRegion && !anon && (r.fileMap || r.file != nil || p.regionFilePath(r) != "") {
		source = privateFilePage
		// An initial store faults directly into internal memory.
		if writing && r.deny&protWrite == 0 {
			source = copiedFilePage
		}
	}
	if !r.touched && r.data == nil && r.file == nil && r.shared == nil {
		// Memory of no file gets something of its own to be when it is first touched, which
		// starts where the region then does: as measured (tests/kernel/memory/vmregion.c).
		r.touched, r.into = true, 0
		p.m.vmObject(r)
	}
	if r.kind == sharedRegion {
		// Of a mapped file, only the pages the file has: one past its last faults (see
		// mappedfiles.go). And no further than the memory there is.
		limit := uint64(len(r.shared.data))
		if mf := p.m.mappedOwner(r.shared); mf != nil {
			limit = mf.valid()
			source = sharedFilePage
		}
		if r.off+(addr&^(pageSize-1)-r.start) >= limit {
			p.pastEnd = true
			return false
		}
		b1 = min(b1, r.start+(limit-r.off))
	}
	if r.shared != nil && r.shared.owner != nil {
		source = ownedPage
		if r.shared.owner.task == nil {
			source = namedPage
		}
	} else if r.ioKit {
		source = ioKitPage
	} else if r.purgeable {
		source = purgeablePage
		if r.volatile != 0 {
			source = volatilePage
		}
	}
	if r.kind == sharedRegion && r.shared.references != nil {
		// Each fault records exactly the page touched, including a zero
		// read through an alias before the first mincore call.
		r.shared.references[(r.off+addr-r.start)/pageSize] = true
		b0 = addr &^ (pageSize - 1)
		b1 = min(b0+pageSize, r.end)
	} else if source == namedPage || source == ownedPage || r.fileMap || r.ioKit || r.purgeable || source == copiedFilePage || r.kind == fileRegion && anon ||
		source == anonymousPage {
		// Memory of no file comes in a page at a time, as a Mac's does: a page of it that is
		// here is one that was touched (see mincore.go).
		b0 = addr &^ (pageSize - 1)
		b1 = min(b0+pageSize, r.end)
	}
	// A fault, if it brings anything in: a major one if that is read from a file of the build.
	before, read := len(p.mapped), false
	defer func() {
		if len(p.mapped) > before {
			p.usage.fault(read, len(p.mapped))
			// Demand-paging in new pages is forward progress (e.g., dyld/libSystem startup),
			// not a tight compute spin loop; reset the spin counter so Hypervisor's 1 ms wall
			// quantum doesn't prematurely preempt a starting child under host load.
			p.cpu.spun = 0
		}
	}()
	page := addr &^ (pageSize - 1)
	for a := b0; a < b1; {
		if p.isMapped(a) {
			a += pageSize
			continue
		}
		b := a
		for b < b1 && !p.isMapped(b) {
			b += pageSize
		}
		// What a file's pages hold is read before they are the process's: a read that fails
		// leaves them out (see readfail.go).
		var fileData []byte
		if r.kind == fileRegion && r.file != nil {
			o := r.off + (a - r.start)
			var err error
			fileData, err = away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(o), int64(b-a)) })
			if err != nil && page >= a && page < b && b-a > pageSize {
				// The pages read along with the one touched are left for faults of their own.
				a, b, b1, o = page, page+pageSize, page+pageSize, r.off+(page-r.start)
				fileData, err = away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(o), int64(b-a)) })
			}
			switch {
			case err != nil && page >= a && page < b:
				p.pageFailed = fmt.Sprintf("page in %s: %v", r.name, err)
				return false
			case err != nil && a > page: // only pages read along after the one touched: no more are
				return true
			case err != nil: // only pages read along before it
				a = b
				continue
			}
		}
		for c := a; c < b; c += pageSize {
			if source == namedPage || source == ownedPage {
				r.shared.owner.fault(p, r.off+(c-r.start), writing)
			}
			src := source
			if r.kind == sharedRegion && source == anonymousPage && r.shared.reusable[(r.off+c-r.start)/pageSize] {
				src = reusablePage // made reusable through another mapping (see reuseShared)
			}
			p.enterPage(c/pageSize, src)
			if c/pageSize == addr/pageSize {
				delete(p.along, c/pageSize)
			} else {
				if p.along == nil {
					p.along = map[uint64]struct{}{}
				}
				p.along[c/pageSize] = struct{}{}
			}
		}
		prot := p.pageProt(a/pageSize, r.prot())
		if r.kind == sharedRegion {
			o := r.off + (a - r.start)
			p.uc.memMapHost(a, r.shared.data, o, b-a, prot)
			a = b
			continue
		}
		// Even in writable cache regions a read maps clean pages read-only.
		// The first store takes a private frame when writeFilePage lifts the barrier.
		if r.kind == cacheRegion && prot&protWrite == 0 && p.shareCachePages(a, b, prot) {
			read = true
			a = b
			continue
		}
		// What the pages hold is put in them before they are mapped (see memMapData).
		var data []byte
		switch r.kind {
		case cacheRegion:
			read = true
			data = p.cachePages(a, b-a)
		case fileRegion:
			if o := r.off + (a - r.start); r.file != nil {
				read, data = true, fileData
			} else if o < uint64(len(r.data)) {
				data = r.data[o:min(o+(b-a), uint64(len(r.data)))]
			}
		}
		p.uc.memMapData(a, b-a, data, prot)
		a = b
	}
	return true
}

func (p *Process) unmapped(addr uint64, size int, abort memoryAbort) (ok bool) {
	defer p.hookGuard(func() { ok = false })
	if !p.m.multiCore() {
		p.usage.enter(p.m.clock, true)
		defer p.usage.enter(p.m.clock, false)
	}
	// handle_user_abort looks up an untagged address but preserves
	// FAR, including the tag, for the exception and the signal.
	last := addr + uint64(size) - 1
	for {
		va := addr & tbiMask
		r := p.findRegion(va)
		// A disallowed first touch faults before paging in the data.
		// In particular its ESR is still a translation fault.
		if r != nil && pageAccess(r.prot())&abort.access() == 0 {
			return p.protectionFault(addr, size, abort)
		}
		if !p.pageIn(r, va, abort.access() == protWrite) {
			break
		}
		if addr/pageSize == last/pageSize {
			return true
		}
		addr = last &^ (pageSize - 1)
	}
	p.fault = fmt.Sprintf("unmapped access %#x size %d", addr, size)
	p.guestFault = &pendingSignal{sig: sigSegv, code: codeNotMapped, addr: addr, fault: true, excCode: kernInvalidAddress}
	if p.pastEnd { // a page past the end of a mapped file: SIGBUS, as measured
		p.fault = fmt.Sprintf("access past the end of a mapped file %#x size %d", addr, size)
		p.guestFault = &pendingSignal{sig: sigBus, code: codeNoAccess, addr: addr, fault: true, excCode: kernMemoryError}
	}
	if why := p.pageFailed; why != "" { // a page that could not be read: SIGBUS (see readfail.go)
		p.fault = fmt.Sprintf("%s at %#x size %d", why, addr, size)
		p.guestFault = &pendingSignal{sig: sigBus, code: codeNoAccess, addr: addr, fault: true, excCode: kernMemoryError}
		p.readFailed(why, "SIGBUS")
	}
	p.guestFault.esr = abort.syndrome(p, addr)
	p.pastEnd, p.pageFailed = false, ""
	return false
}

// protected is an access the page's protection does not allow: the end of the run, as a fault
// would be the end of the process with no handler for its signal.
func (p *Process) protected(addr uint64, size int, abort memoryAbort) bool {
	defer p.hookGuard(nil)
	page := (addr & tbiMask) / pageSize
	if abort.access() == protWrite && p.writeFilePage(page) {
		// Unicorn must leave its translated block before retrying
		// a store after the protection hook changes a mapping.
		if uc, ok := p.uc.(*unicornEngine); ok {
			p.resume = true
			uc.stop()
			if p.mapped[page] == writableSharedFilePage {
				// Returning true lets Unicorn retry against a stale host
				// pointer before leaving the block. Resume at the store.
				uc.retrySharedWrite = true
				return false
			}
		}
		return true
	}
	if !p.uc.nativeMMU() {
		// Unicorn represents PROT_NONE as a protected mapping. ARM64
		// instead faults on an invalid leaf descriptor.
		if r := p.findRegion(addr & tbiMask); r != nil && r.accessProt(addr&tbiMask) == 0 {
			abort = abort&^63 | fscTranslation | 3
		}
	}
	return p.protectionFault(addr, size, abort)
}

func (p *Process) protectionFault(addr uint64, size int, abort memoryAbort) bool {
	what := map[uint32]string{protWrite: "write to", protRead: "read of", protExec: "instruction fetch from"}[abort.access()]
	p.fault = fmt.Sprintf("%s protected memory %#x size %d (%s)", what, addr, size, p.where(addr))
	p.guestFault = &pendingSignal{sig: sigBus, code: codeNoAccess, addr: addr, fault: true, excCode: kernProtFailure, esr: abort.syndrome(p, addr)}
	return false
}

func (p *Process) invalid() bool {
	defer p.hookGuard(nil)
	pc := p.uc.reg(regPC)
	insn := p.u32(pc)
	p.fault = fmt.Sprintf("invalid instruction %08x at %s", insn, p.where(pc))
	p.instructionFault(pc, insn)
	return false
}

// hookGuard keeps panics from unwinding through Unicorn: the run stops with the message instead.
func (p *Process) hookGuard(after func()) {
	r := recover()
	if r == nil {
		return
	}
	switch r := r.(type) {
	case stop:
		p.fault, p.faultKind, p.faultCall, p.faultWhere = r.message, r.kind, r.call, r.where
	case fault:
		p.fault = r.message
	default:
		p.fault = fmt.Sprintf("emulator bug: %v\n%s", r, debug.Stack())
	}
	p.uc.stop()
	if after != nil {
		after()
	}
}

const (
	protRead  = 1
	protWrite = 2
	protExec  = 4
)

// pageAccess is what a page of protection prot may be touched for: an arm64 page table has no
// page that may be written and not read, so one that may be written may be read, as measured
// (macOS 27.3: a mapping of PROT_WRITE alone, of no file or of a file, private or shared, reads
// and takes atomic operations).
func pageAccess(prot uint32) uint32 {
	if prot&protWrite != 0 {
		prot |= protRead
	}
	return prot
}

func (p *Process) ensure(addr, n uint64) {
	p.ensureProt(addr, n, false)
}

func (p *Process) ensureProt(addr, n uint64, writing bool) {
	for a := addr &^ (pageSize - 1); a < addr+max(n, 1); a += pageSize {
		if p.checkProt {
			if r := p.findRegion(a); r != nil {
				if writing && r.deny&protWrite != 0 {
					panic(fault{fmt.Sprintf("kernel write to read-only guest memory %#x", a)})
				}
				if !writing && pageAccess(r.accessProt(a))&protRead == 0 {
					panic(fault{fmt.Sprintf("kernel read of inaccessible guest memory %#x", a)})
				}
			}
		}
		if !p.isMapped(a) && !p.faultPage(a, writing) {
			if why := p.pageFailed; why != "" { // EFAULT (see readfail.go)
				p.pageFailed, p.pastEnd = "", false
				p.readFailed(why, "EFAULT")
				panic(fault{fmt.Sprintf("kernel access to guest memory %#x: %s", a, why)})
			}
			panic(fault{fmt.Sprintf("kernel access to unmapped guest memory %#x", a)})
		}
	}
}

// readableAll says whether every page of [addr, addr+n) is mapped and readable (not PROT_NONE).
func (p *Process) readableAll(addr, n uint64) bool {
	if n == 0 {
		return true
	}
	addr &= tbiMask
	if n > vaLimit || addr+n > vaLimit {
		return false
	}
	end := addr + n
	for at := addr &^ (pageSize - 1); at < end; {
		r := p.findRegion(at)
		if r == nil || pageAccess(r.accessProt(at))&protRead == 0 {
			return false
		}
		if r.kind == reservedRegion {
			at += pageSize
		} else {
			at = r.end
		}
	}
	return true
}

func (p *Process) read(addr, n uint64) []byte {
	if n == 0 {
		return nil
	}
	addr &= tbiMask
	if n > vaLimit || addr+n > vaLimit {
		panic(fault{fmt.Sprintf("kernel access to guest memory %#x+%#x", addr, n)})
	}
	data := make([]byte, n)
	p.readInto(data, addr)
	return data
}

// readInto fills dst with the guest memory at addr.
func (p *Process) readInto(dst []byte, addr uint64) {
	if len(dst) == 0 {
		return
	}
	addr &= tbiMask
	if n := uint64(len(dst)); n > vaLimit || addr+n > vaLimit {
		panic(fault{fmt.Sprintf("kernel access to guest memory %#x+%#x", addr, n)})
	}
	p.ensureProt(addr, uint64(len(dst)), false)
	if err := p.uc.memReadInto(addr, dst); err != nil {
		panic(fault{fmt.Sprintf("kernel read of guest memory %#x: %v", addr, err)})
	}
}

func (p *Process) write(addr uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	addr &= tbiMask
	if addr+uint64(len(data)) > vaLimit {
		panic(fault{fmt.Sprintf("kernel access to guest memory %#x+%#x", addr, len(data))})
	}
	p.ensureProt(addr, uint64(len(data)), true)
	for page := addr / pageSize; page <= (addr+uint64(len(data))-1)/pageSize; page++ {
		p.writeFilePage(page)
	}
	p.uc.memWrite(addr, data)
}

// copyWithin is p.write(to, p.read(from, n)) where the two do not overlap, done page to page by
// a native engine instead of through a buffer of n bytes; false, having written nothing that
// was not already the same, where it cannot be (the caller then does it the slow way).
func (p *Process) copyWithin(to, from, n uint64) bool {
	e, native := p.uc.(*vmEngine)
	from, to = from&tbiMask, to&tbiMask
	if !native || n == 0 || n > vaLimit || from+n > vaLimit || to+n > vaLimit || !(to+n <= from || from+n <= to) {
		return false
	}
	p.ensureProt(from, n, false)
	p.ensureProt(to, n, true)
	for page := to / pageSize; page <= (to+n-1)/pageSize; page++ {
		p.writeFilePage(page)
	}
	return e.memCopy(to, from, n)
}

// cstr is a string a system call was given, read as a path is: without the prefix that says
// how a path is to be looked for, if it begins with one (see resolveprefix.go).
func (p *Process) cstr(addr uint64) string { return p.unprefixed(p.written(addr)) }

// written is a string of the guest's memory as it is written there.
func (p *Process) written(addr uint64) string {
	const limit = 4096
	var out []byte
	for len(out) < limit {
		at := addr + uint64(len(out))
		chunk := p.read(at, min(256, pageSize-at&(pageSize-1)))
		if i := bytes.IndexByte(chunk, 0); i >= 0 {
			out = append(out, chunk[:i]...)
			break
		}
		out = append(out, chunk...)
	}
	return strings.ToValidUTF8(string(out), "�")
}

func (p *Process) u32(addr uint64) uint32 { return le.Uint32(p.read(addr, 4)) }
func (p *Process) u64(addr uint64) uint64 { return le.Uint64(p.read(addr, 8)) }

// setupMMU identity-maps the low 16 TB with 1 GB blocks so the core applies top-byte-ignore like
// a real user process; pages still fault in lazily underneath.
func (p *Process) setupMMU() error {
	if p.uc.nativeMMU() {
		return nil // the hardware-virtualization engine keeps its own Stage-1 tables
	}
	const l0, n = uint64(pageTables), uint64(vaLimit >> 39)
	size := align((n+2)*4096, pageSize)
	p.uc.memMap(l0, size, protAll)
	p.addRegion(&region{start: l0, end: l0 + size, name: "pagetables"})
	for a := l0; a < l0+size; a += pageSize {
		p.mapped[a/pageSize] = untrackedPage
	}
	top := make([]uint64, n)
	for i := range top {
		top[i] = (l0 + uint64(i+1)*4096) | 3
		blocks := make([]uint64, 512)
		for j := range blocks {
			blocks[j] = (uint64(i)*512+uint64(j))<<30 | 1<<10 | 3<<8 | 1
		}
		p.uc.memWrite(l0+uint64(i+1)*4096, le64(blocks...))
	}
	p.uc.memWrite(l0, le64(top...))
	// Non-secure EL1 with nothing trapping to EL2/EL3 (page walks and pacga need both), then the
	// translation registers, which guest code has to write for the core to pick the regime up.
	p.uc.setCPReg(1, 1, 3, 6, 0, 1|1<<10|3<<16) // SCR_EL3: NS, RW, API, APK
	p.uc.setCPReg(1, 1, 3, 4, 0, 1<<31|3<<40)   // HCR_EL2: RW, API, APK
	stub := l0 + size - 4096
	values := []uint64{
		0xFF, // MAIR_EL1
		l0,   // TTBR0_EL1
		16 | 1<<8 | 1<<10 | 3<<12 | 1<<23 | 4<<32 | 1<<37, // TCR_EL1: 48-bit VA, 44-bit PA, 4K, TBI0
		0xC50838 | 1, // SCTLR_EL1: MMU on, pointer-auth keys off
	}
	// msr mair_el1, x0; msr ttbr0_el1, x1; msr tcr_el1, x2; isb; msr sctlr_el1, x3; isb
	code := []uint32{0xD518A200, 0xD5182001, 0xD5182042, 0xD5033FDF, 0xD5181003, 0xD5033FDF}
	p.uc.memWrite(stub, le32(code...))
	for i, v := range values {
		p.setX(i, v)
	}
	if err := p.uc.start(stub, stub+4*uint64(len(code)), 0); err != nil {
		return fmt.Errorf("MMU setup: %w", err)
	}
	for i := range values {
		p.setX(i, 0)
	}
	return nil
}

// amx says whether an instruction is one of Apple's matrix coprocessor (AMX), which every Apple
// chip of a supported release has and Unicorn does not: 0x00201000, its operation in bits 5 to 9
// and its operand register or immediate in bits 0 to 4.
func amx(instruction uint32) bool { return instruction&^0x3FF == 0x00201000 }

func reservedAddress(addr uint64) bool { return addr >= commPageNest && addr < gpuEnd }

// Match alloc's page truncation. Even an empty fixed entry inside a
// reservation would split the map and could change the guard's attributes.
func fixedInReservation(addr, size uint64) bool {
	start := addr & tbiMask &^ (pageSize - 1)
	return start < gpuEnd && (start >= commPageNest || size > commPageNest-start)
}

// XNU vm_map_exec reserves two permanent entries. Neither reservation
// requires allocating pages, including the GPU's 384 GiB address range.
func (p *Process) reserveVM() {
	reserve := func(start, end uint64, name string) {
		p.addRegion(&region{start: start, end: end, name: name, kind: reservedRegion,
			deny: protAll, noRead: true, readOnly: true, noRun: true, tag: 31}) // VM_MEMORY_GUARD
	}
	reserve(commPageNest, gpuStart, "commpage nesting")
	reserve(gpuStart, gpuEnd, "GPU Carveout")
}

func (p *Process) setupCommpage() {
	for _, base := range []uint64{commPage, commPageRO} {
		page := hostPage(base, pageSize)
		if base == commPage {
			clear(page[0x120:0x148]) // no timeofday fast path: forces the syscall
			// The clock is the machine's (see clock) and nothing else: no offset (the host's own,
			// or that of the Mac a Linux host's page was taken from, would put mach_absolute_time
			// anywhere, before zero included), no time asleep, no approximate time.
			clear(page[0x88:0x90]) // TIMEBASE_OFFSET
			clear(page[0x98:0xB0]) // CONT_TIMEBASE, BOOTTIME_USEC, CONT_HW_TIMEBASE
			p.bootTold = uint64(p.m.clock.bootTime().UnixMicro())
			le.PutUint64(page[commPageBoottime-commPage:], p.bootTold) // see tellBoot
			clear(page[0xC0:0xD0])                                     // APPROX_TIME and whether it is supported
			page[0x90] = 0                                             // USER_TIMEBASE_NONE: mach_absolute_time is a trap, not the counter
			page[0x91] = 0                                             // nor does the counter keep mach_continuous_time
			page[0x10C] = 0                                            // no TPRO: dyld falls back to mprotect
			// A virtual Mac has none of what the chip has for memory that is written and run in turn
			// (0xD0, 0x10C to 0x11F): zeros, as measured (macOS 27.3, VirtualMac2,1). JavaScriptCore
			// of macOS 27.3.1 uses the chip's register for it (JCTL_EL0) where 0x10D is not 0.
			// limit(diverge): on any other device 0x10D is the host's (1), and JCTL_EL0, which only a program with com.apple.private.verified-jit asks for, faults.
			if strings.HasPrefix(p.os["model"], "VirtualMac") {
				clear(page[0xD0:0xE0])
				clear(page[0x10C:0x120])
			}
			if flag := p.m.diagnostic; flag != nil { // as the machine's diagnosticd last set it
				le.PutUint32(page[commPageDiagnostic:], *flag)
			} else {
				// XNU initializes atm_diagnostic_config to 0 at boot (osfmk/atm/atm.c);
				// don't leak the host's live-stream flag (bit 3, 0x8), which makes
				// libsystem_trace enable debug logging when com.apple.diagnosticd.filter.plist is absent.
				le.PutUint32(page[commPageDiagnostic:], 0)
			}
			// Hide CPU features the emulated core lacks (DIT, SHA3, SHA512, SPECRES) and report the
			// configured CPU count in one cluster: malloc sizes its per-cluster tables by
			// _COMM_PAGE_CPU_CLUSTERS and indexes them via _COMM_PAGE_CPU_TO_CLUSTER (0x200), so
			// leaving host cluster IDs > 0 with 1 cluster would index out of bounds (xzone malloc).
			ncpus := byte(min(p.cpuCount(), 255))
			caps := le.Uint64(page[0x10:]) &^ (0x0200000000000000 | 0x100000000 | 0x80000000 | 0x0000100000000000)
			caps &^= p.missingFeatures() // and those the guest's chip came before (see chipFeatures)
			caps = caps&^0x00FF0000 | uint64(ncpus)<<16
			le.PutUint64(page[0x10:], caps)
			le.PutUint32(page[0x20:], uint32(caps))
			page[0x22], page[0x2F], page[0x34], page[0x35], page[0x36] = ncpus, 1, ncpus, ncpus, ncpus
			clear(page[0x200:0x300]) // _COMM_PAGE_CPU_TO_CLUSTER: all CPUs in cluster 0
			// The chip is the guest's, as hw.cpufamily says, not the host's: libraries that pick
			// their kernels by chip (libBLAS) read it here.
			family, _ := p.sysctlValue("hw.cpufamily")
			n, _ := family.(uint64)              // none, CPUFAMILY_UNKNOWN, for a product of unknown chip
			le.PutUint32(page[0x80:], uint32(n)) // _COMM_PAGE_CPUFAMILY
		}
		// pmap_insert_commpage maps both data pages read-only at EL0.
		// The kernel can still update the clock and diagnostics via memWrite.
		p.uc.memMapData(base, pageSize, page, protRead)
		p.mapped[base/pageSize] = untrackedPage
	}
}

// ---- registers ----

func (p *Process) x(i int) uint64 { return p.uc.reg(regX0 + i) }

// args is x0…x7, the argument registers of a system call or trap.
func (p *Process) args() []uint64 {
	args := make([]uint64, 8)
	for i := range args {
		args[i] = p.x(i)
	}
	return args
}

func (p *Process) setX(i int, v uint64)     { p.uc.setReg(regX0+i, v) }
func (p *Process) xr(i uint32) uint64       { return p.uc.reg(xrID(i)) }
func (p *Process) setXR(i uint32, v uint64) { p.uc.setReg(xrID(i), v) }

// xrID is the register id of x0…x30 as numbered in an instruction encoding.
func xrID(i uint32) int {
	switch i {
	case 29:
		return regX29
	case 30:
		return regLR
	}
	return regX0 + int(i)
}

func (p *Process) carry(on bool) {
	v := p.uc.reg(regNZCV)
	if on {
		v |= 1 << 29
	} else {
		v &^= 1 << 29
	}
	p.uc.setReg(regNZCV, v)
}

// where describes a guest address for messages: region or cache image, and offset.
func (p *Process) where(addr uint64) string {
	r := p.findRegion(addr)
	if r == nil {
		return fmt.Sprintf("%#x (?)", addr)
	}
	if r.kind != cacheRegion {
		return fmt.Sprintf("%#x (%s+%#x)", addr, r.name, addr-r.start)
	}
	addr -= p.slide
	type image struct {
		path   string
		offset uint64
	}
	switch in, err := away(p.m.clock, func() (image, error) { // its name is read from the cache
		path, offset, err := p.cache.Image(addr)
		return image{path, offset}, err
	}); {
	case err != nil:
		return fmt.Sprintf("%#x (cache)", addr)
	case in.path != "":
		return fmt.Sprintf("%#x (%s+%#x)", addr, in.path[strings.LastIndexByte(in.path, '/')+1:], in.offset)
	}
	return fmt.Sprintf("%#x (cache data)", addr)
}

// Diagnostics describes a failed run: recent system calls, guest output and a backtrace.
func (p *Process) Diagnostics() (s string) {
	p.m.thread.do(func() { s = p.diagnostics() })
	return s
}

func (p *Process) diagnostics() string {
	const lines = 20
	var out []string
	for _, l := range p.log.last(lines) {
		out = append(out, "  "+l)
	}
	if text := strings.TrimRight(p.stderr.String(), "\n"); text != "" {
		stderr := strings.Split(text, "\n")
		for _, l := range stderr[max(0, len(stderr)-8):] {
			out = append(out, "  guest stderr: "+l)
		}
	}
	if len(p.threads) > 1 || p.current.state != runnable {
		out = append(out, fmt.Sprintf("  threads (the backtrace is of thread %d):", p.current.id), p.threadList())
	}
	out = append(out, "  backtrace (cache addresses):")
	for _, a := range p.backtrace() {
		out = append(out, "    "+p.where(a))
	}
	var unknown []string
	for u := range p.unknown {
		unknown = append(unknown, fmt.Sprintf("  unhandled: mig %d port %#x from %s", u.id, u.port, p.where(u.lr)))
	}
	slices.Sort(unknown)
	out = append(out, unknown...)
	return strings.Join(out, "\n")
}

func (p *Process) backtrace() []uint64 {
	return append([]uint64{p.uc.reg(regPC), p.uc.reg(regLR)}, p.frames(p.uc.reg(regX29), 24)...)
}

// frames are the return addresses of a frame-pointer walk from fp, up to limit of them. The walk
// stops at a frame pointer that is not in mapped memory, or that does not go up the stack.
func (p *Process) frames(fp uint64, limit int) []uint64 {
	var out []uint64
	for len(out) < limit && fp != 0 && fp&7 == 0 && p.isMapped(fp) && p.isMapped(fp+15) {
		frame, err := p.uc.memRead(fp, 16)
		if err != nil {
			break
		}
		ret := le.Uint64(frame[8:]) & 0xFFFFFFFFFFFF
		if ret == 0 {
			break
		}
		out = append(out, ret)
		next := le.Uint64(frame)
		if next <= fp {
			break
		}
		fp = next
	}
	return out
}

// ---- loading ----

// lowestSegment is the address of a Mach-O's lowest segment, its __PAGEZERO aside.
func lowestSegment(f *macho.File) uint64 {
	lowest := ^uint64(0)
	for _, s := range f.Segments() {
		if s.Name != "__PAGEZERO" {
			lowest = min(lowest, s.Addr)
		}
	}
	return lowest
}

// loadMachO maps a Mach-O's segments the way the kernel does. base, if not zero, is where its
// lowest segment goes. It returns the slide and the LC_UNIXTHREAD entry point, if any.
func (p *Process) loadMachO(data []byte, name string, base uint64) (f *macho.File, slide, entry uint64) {
	f, err := machoHeaders(bytes.NewReader(data))
	if err != nil {
		stopf("%s: %v", name, err)
	}
	segments := f.Segments()
	if base != 0 {
		slide = base - lowestSegment(f)
	}
	for _, s := range segments {
		if s.Name == "__PAGEZERO" || s.Memsz == 0 {
			continue
		}
		start := min(s.Offset, uint64(len(data)))
		end := min(start+s.Filesz, uint64(len(data)))
		// Each segment may be touched as its file says, and never more than the file says it
		// ever may: a program's code is not written, by itself or by the kernel for it, and may
		// not be made to be (measured: tests/kernel/memory/ownprot.c).
		at := s.Addr + slide
		if _, ok := p.alloc(s.Memsz, allocation{addr: at, fixed: true, kind: fileRegion, data: data[start:end], name: name + ":" + s.Name, deny: denied(uint32(s.Prot))}); !ok {
			stopf("%s: cannot map segment %s at %#x", name, s.Name, at)
		}
		if s.Maxprot&protAll != protAll {
			for _, r := range p.overlaps(at, at+s.Memsz) {
				r.setMaxProt(uint32(s.Maxprot))
			}
		}
	}
	for _, l := range f.Loads {
		if t, ok := l.(*macho.UnixThread); ok && len(t.Threads) > 0 && len(t.Threads[0].Data) >= 33*8 {
			if pc := le.Uint64(t.Threads[0].Data[32*8:]); pc != 0 { // arm_thread_state64
				entry = pc + slide
			}
		}
	}
	return f, slide, entry
}

// load maps the guest's executable and the build's dyld, and leaves the first thread where the
// kernel leaves a new process: at dyld's entry point, with its arguments and environment on the
// stack.
func (p *Process) load(argv, env []string, nano bool) error {
	env = p.hooked(env)
	// A guest built for this is arm64. On arm64e devices, what Apple ships has only arm64e,
	// which runs the same here (the keys are off, as dyld is told below). On plain arm64
	// devices (A8-A11), only the arm64 slice matches the hardware.
	subtypes := []types.CPUSubtype{cpuSubtypeARM64All, cpuSubtypeARM64E}
	if p.cpuSubtype() == cpuSubtypeARM64All {
		subtypes = []types.CPUSubtype{cpuSubtypeARM64All}
	}
	exe, textOff, err := thinSlice(p.exe, subtypes...)
	if err != nil {
		return fmt.Errorf("guest executable: %w", err)
	}
	p.textOff = textOff
	var rawHash [20]byte
	cdhash := ""
	image, _, _ := p.loadMachO(exe, "guest", 0)
	p.platformID = machoPlatform(image)
	p.sdk = machoSDK(image)
	if u := image.UUID(); u != nil {
		p.uuid = u.UUID
	}
	if image.CodeSignature() != nil {
		signed := image.CodeSignature()
		rank := -1
		p.signed = len(signed.CodeDirectories) > 0
		for _, directory := range signed.CodeDirectories {
			p.identity, p.team = directory.ID, directory.TeamID
			p.signedFlags, p.platform = uint32(directory.Header.Flags), directory.Header.Platform != 0
			// The kernel's hash of the executable is that of its code directory of the strongest
			// hash it knows, cut to 20 bytes. dyld checks it against the launch closures the
			// shared cache has for the system's own executables, and uses one only if it matches.
			if r := hashRank(uint8(directory.Header.HashType)); r > rank && len(directory.CDHash) >= 40 {
				if raw, err := hex.DecodeString(directory.CDHash); err == nil {
					rawHash = [20]byte(raw)
					rank, cdhash = r, directory.CDHash[:40]
				}
			}
		}
		p.entitlements, p.entitlementsDER, p.cdhash = signed.Entitlements, signed.EntitlementsDER, cdhash
		if end := uint64(signed.Offset) + uint64(signed.Size); end <= uint64(len(exe)) {
			p.signature = exe[signed.Offset:end]
		}
	}
	// The kernel's own strings, in the order of XNU's exec_add_apple_strings, as a Mac has them
	// (tests/kernel/proc/spawnnano.c): the program's path; where the commpage's code is, which the
	// libraries erase once read (empty here); the allocator to use, if the start said
	// (_POSIX_SPAWN_NANO_ALLOCATOR); the guard and the entropy, which the libraries erase too; and
	// the rest, which stay.
	guard, malloc, munge := execEntropy()
	apple := []string{"executable_path=" + p.path, ""}
	if nano {
		apple = append(apple, "MallocNanoZone=1")
	}
	apple = append(apple, guard, malloc, munge,
		fmt.Sprintf("main_stack=%#x,%#x,%#x,%#x", uint64(stackTop), uint64(stackSize), uint64(stackTop), uint64(stackSize)),
		fmt.Sprintf("executable_file=%#x,%#x", uint64(fsTypeAPFS)<<32|uint64(volumeOf(p.path).dev), uint64(exeInode)),
		fmt.Sprintf("dyld_file=%#x,%#x", uint64(fsTypeAPFS<<32|deviceID), uint64(dyldInode)))
	if cdhash != "" { // an executable with no code signature has none
		apple = append(apple, "executable_cdhash="+cdhash, "executable_boothash="+p.m.bootIdentity.executableHash(rawHash))
	}
	apple = append(apple, fmt.Sprintf("th_port=%#x", mainThreadPort), "arm64e_abi=os", "ptrauth_disabled=1", "dyld_flags=0x0")
	// The strings are at the top of the stack, as a Mac's kernel lays them (tests/kernel/proc/stacktop.c):
	// the first of its own, which names the program, the arguments, the environment and the
	// rest of its own, each run of them starting a multiple of 8 above the first and the last
	// ending at the top. Below them are the pointers to them.
	var text []byte
	offsets := make([][]uint64, 3) // of the arguments, the environment and the kernel's strings
	add := func(to int, strings ...string) {
		for _, s := range strings {
			offsets[to] = append(offsets[to], uint64(len(text)))
			text = append(append(text, s...), 0)
		}
	}
	pad := func() { text = append(text, make([]byte, -len(text)&7)...) }
	add(2, apple[0])
	pad()
	add(0, argv...)
	add(1, env...)
	pad()
	add(2, apple[1:]...)
	pad()
	sbase := stackTop - uint64(len(text))
	p.started, p.argc = sbase+uint64(len(apple[0])-len(p.path)), uint32(len(argv)) // from the path in the first string up
	words := []uint64{exeBase, uint64(len(argv))}
	for _, o := range offsets {
		for _, i := range o {
			words = append(words, sbase+i)
		}
		words = append(words, 0)
	}
	sp := (sbase - uint64(len(words))*8) &^ 15
	p.write(sbase, text)
	p.write(sp, le64(words...))
	p.uc.setReg(regSP, sp)
	dyld, slide, pc := p.loadMachO(p.dyld, "dyld", dyldBase)
	for _, segment := range []string{"__DATA", "__DATA_DIRTY"} {
		if s := dyld.Section(segment, "__all_image_info"); s != nil && s.Addr+slide != 0 {
			p.imageInfo = [2]uint64{s.Addr + slide, s.Size}
			break
		}
	}
	p.current.pc = pc
	return nil
}

// step runs the thread that has the turn until it gives it up, the process exits, or the run
// has to stop. False is a run that is over: the guest it was for has exited, and this process
// used up the time the others had left.
func (p *Process) step() bool {
	// One uninterrupted emu_start per stretch: resuming after a stop that came from outside it is
	// not reliable, so the only such stop is for the overall deadline and hitting it is fatal,
	// whatever else happened in that stretch. Stops requested from inside a hook (exit, an emulated
	// instruction) are safe to resume from. The deadline is one of the machine's clock, which
	// stands still while the host fetches what a hook asked for, and Unicorn's own timeout counts
	// the host's: so the clock's alarm stops the engine instead, as Unicorn's timer would.
	p.resume = false
	p.quiet = false // it has the turn: what it waits for after is not what it waited for before
	p.pollMapped()
	limit, settling := p.m.runLimit(), !p.m.warming && len(p.m.procs) > 0 && p.m.procs[0].exited
	off := p.m.clock.alarm(limit, p.uc.stop)
	p.usage.start(p.m.clock)
	if p.m.turnOf != p.current {
		p.m.turnOf, p.m.turnSince = p.current, p.usage.since
	}
	p.m.dispatchCPU(0, p, p.current, p.usage.since)
	p.m.stepping = true
	// A process with a timer or a limit of its own to be told of is run so many instructions
	// at a time (see cputimers.go): a stop the engine makes itself, which it resumes from.
	counted := p.counted()
	if counted && !p.cpu.counting {
		p.uc.forgetCode()
	}
	p.cpu.counting = counted
	var err error
	if counted {
		err = p.uc.startFor(p.current.pc, quantum)
	} else {
		err = p.uc.start(p.current.pc, 0, 0)
	}
	p.m.stepping = false
	p.m.releaseCPU(0, p.usage.stop(p.m.clock))
	timedOut := off()
	pc := p.uc.reg(regPC)
	if s := p.guestFault; s != nil && !timedOut {
		// A fault of the guest's own: a signal to the thread that made it, as a Mac's kernel
		// makes of one.
		p.guestFault, p.fault = nil, ""
		p.faulted(*s, pc)
		return true
	}
	p.guestFault = nil
	if err != nil {
		reason := p.fault
		if reason == "" {
			reason = "no hook reported a cause"
		}
		panic(stop{message: fmt.Sprintf("%v: %s at %s lr %s", err, reason, p.where(pc), p.where(p.uc.reg(regLR))), proc: p})
	}
	if timedOut && settling {
		return false
	}
	if timedOut {
		panic(stop{message: fmt.Sprintf("timed out at %s lr %s", p.where(pc), p.where(p.uc.reg(regLR))), kind: StopTimeout, proc: p})
	}
	if p.fault != "" {
		panic(stop{message: p.fault, kind: p.faultKind, call: p.faultCall, where: p.faultWhere, proc: p})
	}
	if counted && !p.exited && !p.resume {
		// It has run its instructions. With a timer of its own it is looked at now; with
		// none, its turn ends for the others once it has done so often enough on end to
		// be taken to compute (see spins).
		p.current.pc = pc
		if p.cpu.spun++; p.timed() || p.cpu.spun >= spins || p.turnUp() {
			p.yield, p.cpu.looked, p.cpu.spun = true, p.m.clock.now(), 0
		}
		return true
	}
	if !p.exited && !p.resume {
		panic(stop{message: fmt.Sprintf("emulation stopped without a cause at %s lr %s", p.where(pc), p.where(p.uc.reg(regLR))), proc: p})
	}
	p.current.pc = pc
	return true
}

// ---- traps ----

// commPageBoottime is the commpage's _COMM_PAGE_BOOTTIME_USEC: kern.boottime, in microseconds.
const commPageBoottime = commPage + 0xA0

// tellBoot has the process's commpage say boot, kern.boottime as gettimeofday read it, if it
// says another. libc reads it before and after gettimeofday and again if it changed, and its
// CLOCK_MONOTONIC is the difference (measured on macOS 27.2.1: clock_gettime and
// _mach_boottime_usec), so a boot time told with the time of day it goes with makes it the
// time since boot to the microsecond; between calls of gettimeofday the page may be behind.
func (p *Process) tellBoot(boot time.Time) {
	if usec := uint64(boot.UnixMicro()); usec != p.bootTold { // the calls of a process are taken one at a time
		p.bootTold = usec
		p.uc.memWrite(commPageBoottime, le64(usec))
	}
}

func (p *Process) interrupt(number uint32) {
	p.stir()
	defer p.hookGuard(nil)
	if number == 1 && p.undefined() {
		if !p.uc.nativeMMU() && p.guestFault == nil {
			p.resume = true
			p.uc.stop()
		}
		return
	}
	if !p.m.multiCore() {
		p.usage.enter(p.m.clock, true)
		defer p.usage.enter(p.m.clock, false)
	}
	if number != 2 {
		pc := p.uc.reg(regPC)
		words, instruction := "?", uint32(0)
		func() {
			defer func() { recover() }()
			instruction = p.u32(pc)
			if number == 1 || number == 7 {
				p.instructionFault(pc, instruction)
			}
			w := p.read(pc-8, 16)
			words = fmt.Sprintf("%08x %08x %08x %08x", le.Uint32(w), le.Uint32(w[4:]), le.Uint32(w[8:]), le.Uint32(w[12:]))
		}()
		p.fault = fmt.Sprintf("CPU exception %d at %s (code around pc: %s)", number, p.where(pc), words)
		if number == 1 && amx(instruction) {
			p.fault = fmt.Sprintf("unknown AMX instruction %08x at %s", instruction, p.where(pc))
			p.faultKind = StopUnimplemented
		}
		p.uc.stop()
		return
	}
	// A thread that does not give up its turn is dumped as it enters the kernel.
	if p.m.dumpAsked.Load() && !p.m.multiCore() {
		p.m.dumpIfAsked()
	}
	switch n := int64(p.uc.reg(regX0 + 16)); {
	case uint32(n) == 0xFFFFFFFD, uint32(n) == 0xFFFFFFFC:
		// The fast traps -3 and -4, mach_absolute_time and mach_continuous_time: the same clock,
		// as no time is spent asleep (see clock). They are made too often to be worth a line in
		// the trace.
		p.setX(0, p.m.clock.ticks())
	case n > 0 && n&0xFFFFFFFF == 0x80000000:
		p.machdep()
	case n < 0:
		p.machTrap(-n)
	default:
		p.bsd(n)
	}
	if !p.exited && !p.m.multiCore() {
		p.cpuLook()
	}
	if !p.exited && !p.reschedule() {
		p.takeSignals()
	}
	if !p.m.multiCore() {
		// A process that is counted and asks the kernel things often never runs its instructions
		// out: its turn ends here once it has gone on long enough. And one that has just come to
		// be counted, or to be so no longer, is started again as it now is to be run.
		counted := p.counted()
		p.cpu.spun = 0
		p.pollMapped()
		if now := p.m.clock.now(); counted && p.cpu.counting && p.timed() && now.Sub(p.cpu.looked) >= look {
			p.yield, p.cpu.looked = true, now
		} else if counted && p.cpu.counting && p.turnUp() {
			p.yield = true
		}
		if due := p.m.nextDue; !due.IsZero() && due != p.m.dueTold && !p.yield && !p.m.clock.now().Before(due) {
			p.yield, p.m.dueTold = true, due
		}
		if p.exited || p.reschedule() || counted != p.cpu.counting {
			p.resume = true
			p.uc.stop()
		}
	}
}

// undefined emulates instructions the core refuses. Keys are off (as in any arm64 process running
// arm64e system code) so pac*/aut* are no-ops, but pacga is never gated and the core traps it to a
// hypervisor that is not there: compute a stand-in generic MAC instead.
func (p *Process) undefined() bool {
	pc := p.uc.reg(regPC)
	insn := p.u32(pc)
	if amx(insn) {
		return p.emulateAMX(pc, insn)
	}
	rt := insn & 31
	switch {
	case insn&0xFFE0FC00 == 0x9AC03000: // pacga xd, xn, xm|sp
		var n, m uint64
		if rn := (insn >> 5) & 31; rn != 31 {
			n = p.xr(rn)
		}
		if rm := (insn >> 16) & 31; rm == 31 {
			m = p.uc.reg(regSP)
		} else {
			m = p.xr(rm)
		}
		if rt != 31 {
			p.setXR(rt, (n*0x9E3779B97F4A7C15^m*0xC2B2AE3D27D4EB4F^n>>29)&0xFFFFFFFF00000000)
		}
	// PSTATE.DIT (data-independent timing), which some corecrypto builds use unconditionally.
	case insn&0xFFFFFFE0 == 0xD53B42A0: // mrs xt, dit
		if rt != 31 {
			p.setXR(rt, p.current.dit<<24)
		}
	case insn&0xFFFFFFE0 == 0xD51B42A0: // msr dit, xt
		p.current.dit = 0
		if rt != 31 {
			p.current.dit = p.xr(rt) >> 24 & 1
		}
	case insn&0xFFFFF0FF == 0xD503405F: // msr dit, #imm
		p.current.dit = uint64(insn >> 8 & 1)
	// ARMv8.2 SHA3 EOR3 (0xCE000000) / BCAX (0xCE200000) on hosts without FEAT_SHA3.
	case insn&0xFFE08000 == 0xCE000000, insn&0xFFE08000 == 0xCE200000:
		isEOR3 := insn&0xFFE08000 == 0xCE000000
		var v1, v2, v3, out [16]byte
		p.uc.regBytes(regV0+int((insn>>5)&31), v1[:])
		p.uc.regBytes(regV0+int((insn>>16)&31), v2[:])
		p.uc.regBytes(regV0+int((insn>>10)&31), v3[:])
		for i := range 16 {
			if isEOR3 {
				out[i] = v1[i] ^ v2[i] ^ v3[i]
			} else {
				out[i] = v1[i] ^ (v2[i] &^ v3[i])
			}
		}
		p.uc.setRegBytes(regV0+int(rt), out[:])
	// ARMv8.3 PAuth data-processing instructions on hosts without FEAT_PAuth (keys are off).
	case insn&0xFFFFE000 == 0xDAC10000, // pacia/pacib/pacda/pacdb/autia/autib/autda/autdb
		insn&0xFFFFE3E0 == 0xDAC123E0: // paciza/pacizb/pacdza/pacdzb/autiza/autizb/autdza/autdzb
		// Keys are off: no-op.
	case insn&0xFFFFFBE0 == 0xDAC143E0: // xpaci/xpacd xd
		if rt != 31 {
			v := p.xr(rt)
			if v&(1<<55) == 0 {
				v &^= 0x007F_0000_0000_0000
			} else {
				v |= 0x007F_0000_0000_0000
			}
			p.setXR(rt, v)
		}
	// ARMv8.3 PAuth branches/returns on hosts without FEAT_PAuth (keys are off).
	case insn&0xFFFFFBFF == 0xD65F0BFF: // retaa/retab
		p.uc.setReg(regPC, p.uc.reg(regLR))
		return true
	case insn&0xFFDFF81F == 0xD61F081F, // braaz/brabz/blraaz/blrabz xn
		insn&0xFFDFF800 == 0xD71F0800: // braa/brab/blraa/blrab xn, xm|sp
		rn := (insn >> 5) & 31
		var target uint64
		if rn != 31 {
			target = p.xr(rn)
		}
		if insn&(1<<21) != 0 {
			p.uc.setReg(regLR, pc+4)
		}
		p.uc.setReg(regPC, target)
		return true
	// ARMv8.3 PAuth LDRAA/LDRAB on hosts without FEAT_PAuth (keys are off, so authenticate is a no-op).
	case insn&0xFF200400 == 0xF8200400:
		s := (insn >> 22) & 1
		imm9 := (insn >> 12) & 0x1FF
		signed10 := int64((s<<9)|imm9) << 54 >> 54
		rn := (insn >> 5) & 31
		base := p.uc.reg(regSP)
		if rn != 31 {
			base = p.xr(rn)
		}
		addr := uint64(int64(base) + signed10*8)
		val := p.u64(addr)
		if insn&(1<<11) != 0 {
			if rn == 31 {
				p.uc.setReg(regSP, addr)
			} else {
				p.setXR(rn, addr)
			}
		}
		if rt != 31 {
			p.setXR(rt, val)
		}
	// ARMv8.3 LRCPC LDAPRB/LDAPRH/LDAPR on hosts without FEAT_LRCPC.
	case insn&0x3FFFFC00 == 0x38BFC000:
		width := uint64(1) << ((insn >> 30) & 3)
		rn := (insn >> 5) & 31
		addr := p.uc.reg(regSP)
		if rn != 31 {
			addr = p.xr(rn)
		}
		val := p.readWidth(addr, width)
		if rt != 31 {
			p.setXR(rt, val)
		}
	// ARMv8.1 LSE atomics (CAS, SWP, LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN) on hosts without FEAT_LSE.
	case insn&0x3FA07C00 == 0x08A07C00, insn&0x3F20FC00 == 0x38208000, insn&0x3F208C00 == 0x38200000:
		p.emulateLSE(insn)
	default:
		return false
	}
	p.uc.setReg(regPC, pc+4)
	return true
}

func (p *Process) readWidth(addr, width uint64) uint64 {
	b := p.read(addr, width)
	switch width {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(le.Uint16(b))
	case 4:
		return uint64(le.Uint32(b))
	default:
		return le.Uint64(b)
	}
}

func (p *Process) writeWidth(addr, width, val uint64) {
	switch width {
	case 1:
		p.write(addr, []byte{byte(val)})
	case 2:
		p.write(addr, le16(uint16(val)))
	case 4:
		p.write(addr, le32(uint32(val)))
	default:
		p.write(addr, le64(val))
	}
}

func (p *Process) emulateLSE(insn uint32) {
	isCAS := insn&0x3FA07C00 == 0x08A07C00
	isSWP := insn&0x3F20FC00 == 0x38208000
	width := uint64(1) << ((insn >> 30) & 3)
	mask := ^uint64(0)
	if width < 8 {
		mask = (uint64(1) << (width * 8)) - 1
	}
	rs := (insn >> 16) & 31
	rn := (insn >> 5) & 31
	rt := insn & 31
	addr := p.uc.reg(regSP)
	if rn != 31 {
		addr = p.xr(rn)
	}
	old := p.readWidth(addr, width)
	var src uint64
	if rs != 31 {
		src = p.xr(rs) & mask
	}
	if isCAS {
		if old == src {
			var dst uint64
			if rt != 31 {
				dst = p.xr(rt) & mask
			}
			p.writeWidth(addr, width, dst)
		}
		if rs != 31 {
			p.setXR(rs, old)
		}
		return
	}
	updated := src
	if !isSWP {
		signed := func(raw uint64) int64 {
			shift := 64 - width*8
			return int64(raw<<shift) >> shift
		}
		switch (insn >> 12) & 7 {
		case 0:
			updated = (old + src) & mask
		case 1:
			updated = (old &^ src) & mask
		case 2:
			updated = (old ^ src) & mask
		case 3:
			updated = (old | src) & mask
		case 4:
			if signed(old) >= signed(src) {
				updated = old
			}
		case 5:
			if signed(old) <= signed(src) {
				updated = old
			}
		case 6:
			if old >= src {
				updated = old
			}
		case 7:
			if old <= src {
				updated = old
			}
		}
	}
	p.writeWidth(addr, width, updated)
	if rt != 31 {
		p.setXR(rt, old)
	}
}

func (p *Process) machdep() {
	switch selector := p.x(3); selector {
	case 2: // set the thread-specific data base
		p.current.tsd = p.x(0)
		p.uc.setReg(regTPIDRRO, p.current.tsd)
		p.setX(0, 0)
	case 3:
		p.setX(0, p.current.tsd)
	default:
		stopf("machdep call %d", selector)
	}
}

func (p *Process) note(format string, args ...any) {
	p.keep(noteEntry{text: fmt.Sprintf(format, args...)})
}

// noteCall is note of "name(arguments) = result" of a system call, made into text only if it is
// read: a process makes calls some tens of thousands of times a second, and of what is noted
// only Diagnostics' last lines are read, unless the process is traced.
func (p *Process) noteCall(name string, args []uint64, x0 uint64, r int64) {
	if len(args) > len(noteEntry{}.args) {
		p.note("%s", callText(name, args, x0, r))
		return
	}
	e := noteEntry{kind: noteBSD, text: name, x0: x0, r: r}
	e.nargs = uint8(copy(e.args[:], args))
	p.keep(e)
}

// noteTrap is note of "mach_name(arguments) = result" of a Mach trap, as noteCall notes a call.
func (p *Process) noteTrap(name string, args []uint64, r int64) {
	if len(args) > len(noteEntry{}.args) {
		p.note("mach_%s(%s) = %#x", name, hexArgs(args), uint64(r))
		return
	}
	e := noteEntry{kind: noteMach, text: name, r: r}
	e.nargs = uint8(copy(e.args[:], args))
	p.keep(e)
}

// noteInts is note of format with whole numbers only, made into text only if it is read, as
// noteCall notes a call: for what is noted at every message, kevent change and the like.
func (p *Process) noteInts(format string, args ...uint64) { p.noteIntsThen(format, "", args...) }

// noteIntsThen is noteInts with tail, text as it is, after the numbers.
func (p *Process) noteIntsThen(format, tail string, args ...uint64) {
	if len(args) > len(noteEntry{}.args) {
		panic("noteInts: more numbers than a note keeps")
	}
	e := noteEntry{kind: noteFormat, text: format, tail: tail}
	e.nargs = uint8(copy(e.args[:], args))
	p.keep(e)
}

// keep keeps a note, with whose it was, and traces it if the process is traced.
func (p *Process) keep(e noteEntry) {
	e.thread = -1
	if len(p.threads) > 1 {
		e.thread = p.current.id
	}
	if p.m != nil && len(p.m.procs) > 1 {
		e.label = p.label
	}
	p.log.add(e)
	tracing := p.m != nil && p.m.traceState != nil
	if !tracing && !p.trace {
		return
	}
	raw := e.body()
	s := e.whose(raw)
	if traceTimes && p.m != nil {
		now := p.m.clock.now()
		if traceBegan.IsZero() {
			traceBegan = now
		}
		s = fmt.Sprintf("%8.3f %s", now.Sub(traceBegan).Seconds(), s)
	}
	if tracing {
		if p.m.traceState.matchesProc(p.label, p.path) {
			p.m.traceState.emit(raw, s)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "  "+s)
}

// noteKeep is how many notes of what a process did are kept: Diagnostics reads the last 20.
const noteKeep = 32

// notes are the last noteKeep notes of what a process did.
type notes struct {
	ring  [noteKeep]noteEntry
	count int // made in all
}

func (n *notes) add(e noteEntry) {
	n.ring[n.count%noteKeep] = e
	n.count++
}

// last is the text of the last k notes at most, the oldest first.
func (n *notes) last(k int) []string {
	var out []string
	for i := max(0, n.count-k, n.count-noteKeep); i < n.count; i++ {
		e := &n.ring[i%noteKeep]
		out = append(out, e.whose(e.body()))
	}
	return out
}

// noteEntry is a note: its text, or what it is to be made from.
type noteEntry struct {
	kind  noteKind
	text  string // the note; the name of a call or trap; the format of numbers
	tail  string // after the numbers formatted
	args  [8]uint64
	nargs uint8
	x0    uint64
	r     int64
	// thread is whose it was, of a process of more than one, or -1; label is the process's,
	// when there was more than one.
	thread int
	label  string
}

type noteKind uint8

const (
	noteText noteKind = iota
	noteBSD
	noteMach
	noteFormat
)

// body is the note's text, without whose it was.
func (e *noteEntry) body() string {
	switch args := e.args[:e.nargs]; e.kind {
	case noteBSD:
		return callText(e.text, args, e.x0, e.r)
	case noteMach:
		return fmt.Sprintf("mach_%s(%s) = %#x", e.text, hexArgs(args), uint64(e.r))
	case noteFormat:
		a := make([]any, len(args))
		for i, v := range args {
			a[i] = v
		}
		return fmt.Sprintf(e.text, a...) + e.tail
	}
	return e.text
}

// whose is s with the thread and process it was of, if there was more than one.
func (e *noteEntry) whose(s string) string {
	if e.thread >= 0 {
		s = "[" + strconv.Itoa(e.thread) + "] " + s
	}
	if e.label != "" {
		s = "[" + e.label + "] " + s
	}
	return s
}

// callText is how a system call is noted: its name, arguments and result.
func callText(name string, args []uint64, x0 uint64, r int64) string {
	result := fmt.Sprintf("%#x", x0)
	if r < 0 {
		result = fmt.Sprintf("errno %d", -r)
	}
	return fmt.Sprintf("%s(%s) = %s", name, hexArgs(args), result)
}

// traceTimes is that a trace's lines begin with the seconds of the machine's clock since the
// first of them (IPSWRUN_TRACE_TIMES): for finding where a run's time goes.
var (
	traceTimes = os.Getenv("IPSWRUN_TRACE_TIMES") != ""
	traceBegan time.Time
)

func hexArgs(args []uint64) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = fmt.Sprintf("%#x", a)
	}
	return strings.Join(parts, ", ")
}

// stir says that something was done by the process or to it since it was last served, so that
// what it waits for is looked at afresh (see serve): it ran, a handler was run for it, a
// message was left on a port of its own, or an event with a queue of its own.
func (p *Process) stir() { p.still, p.vnodesKnown, p.quiet = false, false, false }

// onCPU is whether a thread of the process is on one of the machine's CPUs now.
func (p *Process) onCPU() bool {
	for _, t := range p.threads {
		if t.runningOn != nil {
			return true
		}
	}
	return false
}
