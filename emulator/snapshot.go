package emulator

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	pathpkg "path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

const snapshotMagic = "ipswrun-snapshot-v1"

func init() {
	gob.Register(map[string]any{})
	gob.Register([]any{})
	gob.Register([]string{})
	gob.Register([]byte{})
	gob.Register(map[string]string{})
	gob.Register(time.Time{})
}

// Snapshot is an immutable, reusable checkpoint of a booted Machine (guest RAM pages,
// processes, threads, kextHost, Mach ports, pipes, sockets, launchd services, and CoW base data).
type Snapshot struct {
	state          snapshotMachine
	pageData       []byte
	mmapBacked     bool
	mountsDir      string // directory containing mount_<idx>/ trees and optional filled record
	ownedMountsDir bool
}

// SnapshotStats reports summary metrics for a captured or loaded Snapshot.
type SnapshotStats struct {
	Build        string
	Version      string
	Platform     dyldcache.Platform
	ProcessCount int
	UniquePages  int
	MappedPages  int
	PageBytes    int64
	HasKext      bool
	Services     []string
}

// Stats returns structural summary statistics for the Snapshot.
func (s *Snapshot) Stats() SnapshotStats {
	mapped := 0
	for _, ps := range s.state.Procs {
		mapped += len(ps.Pages)
	}
	if s.state.Kext != nil {
		mapped += len(s.state.Kext.Pages)
	}
	var svcs []string
	for name, svc := range s.state.Services {
		if svc.Active {
			svcs = append(svcs, name)
		}
	}
	slices.Sort(svcs)
	return SnapshotStats{
		Build:        s.state.OS["build"],
		Version:      s.state.OS["version"],
		Platform:     s.state.Platform,
		ProcessCount: len(s.state.Procs),
		UniquePages:  len(s.pageData) / pageSize,
		MappedPages:  mapped,
		PageBytes:    int64(len(s.pageData)),
		HasKext:      s.state.Kext != nil,
		Services:     svcs,
	}
}

// Build returns the OS build identifier captured in this snapshot.
func (s *Snapshot) Build() string { return s.state.OS["build"] }

// Version returns the OS version string captured in this snapshot.
func (s *Snapshot) Version() string { return s.state.OS["version"] }

// Platform returns the Mach-O / dyldcache platform of this snapshot.
func (s *Snapshot) Platform() dyldcache.Platform { return s.state.Platform }

// Close releases any memory-mapped snapshot page backing and temporary mount base directory.
func (s *Snapshot) Close() error {
	var firstErr error
	if s.mmapBacked && s.pageData != nil {
		if err := syscall.Munmap(s.pageData); err != nil {
			firstErr = err
		}
		s.pageData = nil
		s.mmapBacked = false
	}
	if s.ownedMountsDir && s.mountsDir != "" {
		if err := os.RemoveAll(s.mountsDir); err != nil && firstErr == nil {
			firstErr = err
		}
		s.mountsDir = ""
		s.ownedMountsDir = false
	}
	return firstErr
}

func (s *Snapshot) pageBytes(blobIdx int32) []byte {
	off := int(blobIdx) * pageSize
	return s.pageData[off : off+pageSize]
}

// SnapshotRunConfig is the Config a Snapshot is instantiated with into a live runnable Machine.
// Home and Data are the writable upper directories over the snapshot's trees (temporary ones
// when empty); DataBase is not used.
type SnapshotRunConfig struct {
	Config
	Templates map[string]func(rel string) (TemplateEntry, error) // optional per-guest data volume template readers
}

type hostFileLoc struct {
	MountIdx   int
	Rel        string
	Unresolved bool
}

type snapHostFileKV[V any] struct {
	ID  snapHostFile
	Loc hostFileLoc
	Val V
}

type snapMount struct {
	Guest      string
	Data       bool
	SubDir     string // relative under snapshot mountsDir: m<i>, or m<j>/<path> for a mount whose host folder was at <path> in mount j's
	BaseDev    uint64 // stat(".") dev/ino at snapshot time for fast exact-disk match
	BaseIno    uint64
	HasHome    bool   // true when Guest == user.home
	TemplateAt string // optional release image template path prefix for lazy data volume population
}

type threadRegsSnap struct {
	X       [29]uint64
	X29, LR uint64
	SP, PC  uint64
	NZCV    uint64
	TPIDR   uint64
	TPIDRRO uint64
	FPCR    uint64
	FPSR    uint64
	V       [32][16]byte
}

type regionSnap struct {
	FileMap                 bool
	MapsFile                snapHostFile // the host file a private mapping is a copy of, where it is one
	MapsFileLoc             hostFileLoc
	VMID                    uint32
	NoRead, ReadOnly, NoRun bool
	Copied, Forked          bool
	Start, End              uint64
	Kind                    regionKind
	DataKind                string // "dyld", "exe", "raw", ""
	DataOff, DataLen        int
	RawData                 []byte
	SharedID                uint32
	FilePath                string // reattached from System(FilePath) when Kind == fileRegion && File != nil
	Off                     uint64
	Name                    string
	Deny                    uint32
	Into                    uint64
	Touched                 bool
	Behavior                uint32
	Inherits                uint8
	UserWires               uint16
	Purgeable               bool
	IOKit                   bool
	DebugEmpty              bool
	Tag                     uint8
	Volatile                uint32
}

type snapRight struct {
	PortID       uint32
	Receive      bool
	Sends        int
	Once         bool
	DeadNameID   uint32
	SendPossible uint32
}

type snapCarried struct {
	PortID      uint32
	Disposition uint32
	At, In      int
	Name        uint32
}

type snapMachMessage struct {
	Data    []byte
	Reply   snapCarried
	Rights  []snapCarried
	Memory  []snapOutOfLine
	Aux     []byte
	Sender  uint32
	Audit   [32]byte
	Version uint32
	FromID  uint32
	Moved   bool
	Once    bool
}

type snapEventlink struct {
	Peer, Bound          uint32
	Associated, Wildcard bool
	Count, Threshold     uint64
}

type snapPortObject struct {
	Eventlink *snapEventlink
	Kind      string
	// Kind-specific fields:
	IOEntryID       uint32
	IOMain          bool
	IOResources     bool
	IOPower         bool
	PowerConn       bool
	AuditSess       uint32
	TaskTokPID      uint32
	KernelKind      portKind
	KernelOfID      uint32
	KernelThID      uint32
	KernelSlot      string // "m.host", "m.hostPriv", "m.clocks", "m.pset", "m.psetControl", "p.task", "p.taskName", "p.taskInspect", "p.taskRead", "t.self", "t.read"
	FileportPID     uint32
	FileportFD      uint32
	KextObjPtr      uint64
	KextObjIdent    bool
	KextObjRefs     int
	KextSvcCls      string
	KextSvcObj      uint64
	KextSvcHeld     bool
	IOIterNext      int
	IOIterItems     []snapIOFound
	IOSvcIndex      int
	KextUCPtr       uint64
	KextUCMaps      []uint64
	KextUCSvc       string
	IOConnClos      bool
	IOConnKind      string // "power", "driver", "kext"
	IOWalkFrom      uint32
	IOWalkPlane     string
	IOWalkOpts      uint32
	IOWalkLvls      []snapIOCursor
	ExcProcID       uint32
	ExcThreadID     uint32
	ExcDone         bool
	KextIntNotifier uint64
	Work            *snapWorkInterval
}

// snapWorkInterval is a work interval, as each port of it and each thread in it has it: those
// of one number are one.
type snapWorkInterval struct {
	ID      uint64
	Flags   uint32
	Creator uint32
	Joined  bool
	Named   uint32
	Waiting bool
}

type snapIOCursor struct {
	EntryIDs  []uint32
	Next      int
	CurrentID uint32
}

type snapIOWatch struct {
	Target, Notifier uint64
	Self, To         uint32
	Kind             string
	Match            []byte
	Reference        [ioAsyncReferenceMax * 8]byte
	Armed            bool
}

type snapIOFound struct {
	Held    bool
	Kind    string // "entry", "power", "resources", "kext", "driver"
	EntryID uint32
	Class   string
	ObjPtr  uint64
	Index   int
}

type snapPort struct {
	ID         uint32
	OwnerID    uint32
	Name       uint32
	Set        bool
	SetIDs     []uint32
	Queue      []snapMachMessage
	DueNs      int64
	Context    uint64
	Dead       bool
	MemoryID   uint32
	HasObject  bool
	Object     snapPortObject
	Dnssd      *snapDnssdPort
	Sends      int
	Made       uint32
	NoSenderID uint32
	PDRequest  uint32
	Onces      int
	Seqno      uint32
	Enqueued   uint64
	Filled     uint64   `json:",omitempty"`
	LineIDs    []uint32 // of a set: its members in the order it gives their messages
	Limit      uint32
	ZeroLimit  bool
	Guarded    bool
	Strict     bool
	Flags      uint32
}

type snapDnssdPort struct {
	Listener bool
	ReplyID  uint32
}

type snapFD struct {
	Access    uint64 // of a host file: what its host descriptor was open for (O_RDONLY, O_WRONLY, O_RDWR)
	ID        uint32
	FDType    string // "hostFile", "stdio", "dir", "data", "cache", "shm", "symlink", "pipe", "socket", "tty", "sem", "kqueue", "necp", "necpClient", "nexus", "fseWatcher", "fseDevice"
	HostKind  string // "", "dev", "mount", "guestExe", "unlinked"
	HostLoc   hostFileLoc
	DevPath   string
	SeekPos   int64
	OpenMode  uint32
	Unlinked  []byte // legacy snapshots stored a separate copy with each descriptor
	UnlinkID  snapHostFile
	StdioHost int
	Data      []byte
	Path      string
	Inode     *Inode
	Pos       int64
	Names     []string
	DirInfo   map[string]listedEntry
	SymTarget string
	SymID     snapHostFile
	SymIDLoc  hostFileLoc
	SymLoc    hostFileLoc
	SymSystem bool
	SharedID  uint32
	PipeID    uint32
	SockID    uint32
	Flags     uint32
	NoSigpipe bool
	KQID      uint32
	Necp      *snapNecpSession
	NecpCli   *snapNecpClientFD
	Nexus     *snapNexusController
	FSEID     uint32
	FSEGone   *snapFSEPart
	StatusID  uint32
	Refs      int
	Both      bool
	SemID     uint32
	Own       bool
	Dead      bool
	TTYID     uint32
	First     bool
}

type snapShared struct {
	TrackReferences                 bool
	References                      map[uint64]bool
	Reusable                        map[uint64]bool // pages MADV_FREE_REUSABLE made reusable for every mapping
	ShmName                         string
	NamedEntry                      bool
	OwnerID, LedgerTag, Volatility  uint32
	Excluded, Purgeable, DebugEmpty bool
	Resident                        map[uint64]bool
	VMID                            uint32
	ID                              uint32
	Size                            uint64           // what the memory holds room for, all of it zero but Pages
	Pages                           []snapStoreChunk // its pages that are not all zero: most of a mapped file's room is never written
	Refs                            int
	Mode                            uint16
	UID                             uint32
	GID                             uint32
	Sized                           bool
}

type snapSpan struct {
	ID       uint32
	SharedID uint32
	Off      uint64
	Size     uint64
	MaxProt  uint32
}

type snapPipe struct {
	Owner   [2]int32
	Async   [2]bool
	Alloc   int
	ID      uint32
	SysID   uint64
	Data    []byte
	Size    int
	Readers int
	Writers int
	MadeNs  int64
	WritNs  int64
	ReadNs  int64
	Changes uint64
	Ended   bool
	FIFO    bool
	OpenEvt bool
	Named   snapHostFile
	NameLoc hostFileLoc
	Mode    uint16
	Path    string

	Detached      []byte
	DetachedAttrs map[string][]byte
	DetachedACL   *snapACL
}

type snapSocketPair struct {
	ID      uint32
	SysID   uint64
	Changes uint64
}

type snapRights struct {
	FDIDs []uint32
	At    int
	Size  int
}

type snapDatagrams struct {
	Sends       int
	SendTimeout time.Duration
	Messages    []snapDatagram
	Bytes       int
	ToID        uint32
	FromIDs     []uint32
	Reset       bool
	Closed      bool
}

type snapTCP struct {
	Flow         tcpFlow
	Anonymous    bool
	FromAny      bool
	LinkLocal    bool
	State        tcpState
	Listening    bool
	Backlog      int
	PendingIDs   []uint32
	Six, Only    bool
	Mapped       bool
	Lone         int
	Hops, Class  uint32
	Hopped       bool
	Stamps       bool
	Service      bool
	Ports        uint32
	Port         uint16
	Any          bool
	Far          uint16
	Out          []byte
	Ending       bool
	First        bool
	Ended        bool
	Deaf         bool
	FinDeaf      bool
	Urgent       tcpUrgent
	Linger       [2]uint32
	Gives        [2]time.Duration
	Tos          uint32
	Traffic      uint32
	Failed       int64
	Closed       bool
	ResetBytes   uint32
	ProbeNs      int64
	Probing      bool
	WaitsNs      int64
	Nodelay      bool
	Ifscope      uint32
	NoGone       bool
	Reuse        bool
	Share        bool
	Alive        bool
	Keep         [3]uint32
	Local        []byte
	Distant      []byte
	Beyond       bool      // a guest's end of a connection the host made beyond the machine, which is not kept
	Said         [2][]byte // what the host said of that connection's socket (TCP_INFO, TCP_CONNECTION_INFO)
	Patience     uint32
	NotSentLowat uint32
	NecpUUID     [16]byte
	DelegatedPID uint32
}

type snapICMPDatagram struct {
	Data, From                  []byte
	Stamp, MonoStamp, ContStamp []byte
	Beside                      []byte
}

type snapICMP struct {
	Six       bool
	Sends     uint32
	Takes     uint32
	Gives     [2]time.Duration
	Bound     bool
	Local     []byte
	Connected bool
	Distant   []byte
	Kept      map[[2]uint64]uint32
	Filter6   [8]uint32
	Waiting   []snapICMPDatagram
	Failed    int64
	PGID      uint32
	Raw       bool
	Proto     byte  // 0 of a datagram socket is of a snapshot from before it was kept: ICMP's or ICMPv6's
	CksumAt   int32 // IPV6_CHECKSUM's place and one, so that none is 0
	Flow      uint32
	NoDefunct bool
}

type snapUDP struct {
	Info              udpPCBInfo
	Tracked           bool
	Six, Only, Mapped bool
	Port              uint16
	Any, Connected    bool
	Far               uint16
	FarOlder          bool
	Waiting           []snapUDPDatagram
	Failed            int64
	Reuse, Share      bool
	NecpUUID          [16]byte
	Kept              map[[2]uint64]uint32
	Mcast4            map[snapIPv4McastKey]bool
	Mcast6            map[snapIPv6McastKey]bool
	Sends, Takes      uint32
	Gives             [2]time.Duration
	Local, Distant    []byte
	Ephemeral, Older  bool
	Sent              bool
	Flow              uint32
	NoDefunct         bool
}

type snapSocket struct {
	ID         uint32
	ProtoKind  string // "localStream", "dnsConn", "datagrams", "tcp", "udp", "icmp", "kernControl", "route", "event"
	PairID     uint32
	PeerID     uint32
	Data       []byte
	CantSend   bool
	CantRecv   bool
	Second     bool
	OptShut    bool
	Events     *snapEventFilter
	Least      int
	Sends      int
	Takes      int
	Rights     []snapRights
	Datagram   *snapDatagrams
	Route      bool
	RouteSkip  bool
	RouteLost  bool
	Family     uint32
	Kernel     []snapDatagram
	TCP        *snapTCP
	Control    *snapKernControl
	UDP        *snapUDP
	ICMP       *snapICMP
	DNS        *snapDNSConn
	Defunct    bool
	Reuse      bool
	ReusePort  bool
	PeerCred   []byte
	ListenCred []byte
	LastPID    uint32
	LastUnique uint64
	LastUUID   [16]byte
	IOOwner    int32
	Async      bool
	Gone       bool
	Draining   bool
	Told       [2]uint64
	Privileged bool
	Selecting  [2]bool
	Restricted uint32
	Flushed    bool
	WasResized bool
	ReceiveLow int
	Lone       bool
	Name       []byte
	Bound      bool
	Listening  bool
	Backlog    int
	PendingIDs []uint32

	StreamBuffers streamBuffers
	SendMBDelta   int
	SendMBUnknown bool
}

type snapKernControl struct {
	BoundOnly   bool
	Nstat       nstatWatch
	ReceiveTime time.Duration
	Part        uint32
	Unit        uint32
	Holds       uint32
	Answers     [][]byte
	Agents      []*snapNetAgent
	ManyAgents  bool
}

type snapKnote struct {
	Event      snapKevent
	Flags      uint32
	Disabled   bool
	Deferred   bool
	Last       bool
	Active     bool
	DeadlineNs int64
	Period     time.Duration
	Once       bool
	Seen       uint64
	Fresh      bool
	Never      bool
	Signals    int64
	FSEvents   uint32
	ProcEvents uint32
	Vnode      *snapVnodeWatch
	PortID     uint32
	Vanish     bool
	Vanished   bool
}

type snapVnodeWatch struct {
	File       snapHostFile
	FileLoc    hostFileLoc
	Path       string
	Ident      uint64
	Want       uint32
	Got        uint32
	Dispatched bool
}

type snapUserKqueue struct {
	EventSize uint64
	ID        uint32
	Notes     []snapKnote
	Size      uint64
	Changes   uint64
}

type snapKqueueTimer struct {
	Event      snapKevent
	DeadlineNs int64
	Armed      bool
}

type snapKqueueVnode struct {
	Event    snapKevent
	Watch    *snapVnodeWatch
	Deferred bool
	Vanished bool
}

type snapKqueue struct {
	FSQueue    uint32
	ID         uint64
	Timers     map[uint64]snapKqueueTimer
	Users      map[uint64]snapKevent
	Signals    map[snapWatchKey]snapSignalWatch
	Ports      map[snapWatchKey]snapKevent
	Pipes      map[snapPipeWatch]snapKevent
	KQs        map[snapPipeWatch]snapKevent
	Vnodes     map[snapPipeWatch]snapKqueueVnode
	Procs      map[snapWatchKey]snapKevent
	Errors     []snapKevent
	Ready      []snapKevent
	Request    *snapKevent
	ServicerID uint32
	Buckets    map[uint64]uint32
	Woken      map[uint64]bool
	OwnerID    uint32
	Made       bool
}

type snapPipeOp struct {
	SendfileLen uint64
	TrailerAt   int64

	FDID       uint32
	Into       []snapStretch
	Room       uint64
	Data       []byte
	Done       int64
	TimedID    uint32
	Had        int
	Sending    bool
	Flags      uint64
	Accepting  bool
	Addr, Len  uint64
	Connecting bool
	Opening    bool
	Number     uint64
	Trying     bool
	Closing    bool
	Setting    []byte
	From       []byte
	Named      bool
	Marks      uint32
	FileIDs    []uint32
	BesideSize int
	BatchAt    uint64
	BatchCount uint64
	Message    uint64
	Beside     []byte
	Truncated  bool
}

type snapRangeWait struct {
	ID         snapHostFile
	Loc        hostFileLoc
	OwnerPID   uint32
	OwnerStID  uint32
	OwnerWhole bool
	From, To   uint64
	Write      bool
	OnPID      uint32
	OnStID     uint32
	OnWhole    bool
	Seq        uint64
	FollowsTID uint32
	Woken      bool
	Opening    bool
	Number     uint64
	Cut        bool
}

type snapPolling struct {
	Closed           []uint64
	StdinHangupSpent bool
	Vnodes           []snapVnodeWatch
	Entries          []byte
	FDs, Count       uint64
	StdinFD          int
	HasKQ            bool
	KQIDs            []uint32
}

type snapPendingSend struct {
	PortID uint32
	Call   snapMessage
	Sent   *snapMachMessage
}

type snapThread struct {
	ID           uint32
	ThreadNum    int
	User, System time.Duration
	Load         threadLoad
	TimerSeen    [3]uint64
	DIT          uint64
	Port         uint32
	Name         string
	Taken        *snapTakenPlace
	Importance   int32
	SigWait      uint32
	SigWaitOut   uint64
	Fixed        bool
	Constraint   threadConstraint
	DarwinBG     bool
	Link         uint32
	Voucher      uint32
	Work         *snapWorkInterval
	ExcPorts     map[int]snapExcAction
	Exc          *snapException
	ExcFallback  *snapPendingSignal
	SelfPortID   uint32
	ReadPortID   uint32
	Regs         threadRegsSnap
	PC, TSD      uint64
	AMXUsed      bool
	AMX          *snapAMXState
	State        threadState
	SuspendCount uint32
	Kind         waitKind
	Key          uint64
	MutexSeq     uint32
	CondSeq      uint32
	UlockOwner   uint32
	UlockOp      uint32
	UlockObject  uint32
	UlockOffset  uint64
	UlockAddr    uint64
	Order        uint64
	TimerDelay   time.Duration
	Forced       forcedWait
	DeadlineNs   int64
	Late         snapResult
	Answer       *snapResult
	Relaunched   bool
	Reply        uint32
	Receiving    *snapMessage
	Sending      *snapPendingSend
	PipeOp       *snapPipeOp
	Leaving      *int
	RangeWait    *snapRangeWait
	Selecting    *snapSelecting
	Polling      *snapPolling
	Kevent       *snapKeventWait
	Cwd          string
	Waiting4     *snapWaiting4
	SigMask      uint32
	BSDControl   threadControl
	Deaf         bool
	Cancel       cancellation
	AltStack     [2]uint64
	OnStack      bool
	Suspended    *uint32
	Sleeping     bool
	Arg0         uint64
	Pthread      uint64
	ServingKQKey uint64
	HasServingKQ bool
}

type snapKeventWait struct {
	QID    uint32
	Events uint64
	Room   uint64
}

type snapException struct {
	Sig       snapPendingSignal
	ExcType   int
	Code      [2]uint64
	TryTask   bool
	WithState bool
	ReqID     uint32
}

type snapExcAction struct {
	PortID   uint32
	Behavior uint32
	Flavor   uint32
}

type snapRWLock struct {
	Queues       [2][]snapRWWaiter
	LastUnlock   uint32
	LastSeqWord  uint32
	NextSeqWord  uint32
	OverlapGuard bool
	ResetSeen    bool
	Preposts     uint32
	PrepostL     uint32
	PrepostS     uint32
}

type snapCondPrepost struct {
	Hi   uint32
	Rem  int
	Port uint32
}

type snapRWWaiter struct {
	Seq uint32
	TID uint32
}

type snapXPCDict struct {
	Data    []byte
	Ports   []uint32
	Removed bool // an event a job took away, which launchd keeps as nil (gob keeps no nil in a map)
}

type snapService struct {
	First      string
	ProviderID uint32
	Demanded   bool
	PortID     uint32
	HolderID   uint32
	NoPort     bool
	Given      bool
	Active     bool
	Hidden     bool
	Quiet      bool
	Failing    string
}

type snapEventJob struct {
	Tokens map[string]map[string]uint64
	Ports  map[string]snapService
}

type snapJobSocketMap struct {
	Label string
	Names map[string][]uint32
}

type snapProcess struct {
	ID            uint32
	Replaced      bool
	PID           uint32
	UID, GID      uint32
	Groups        []uint32
	Listed        []uint32
	Name, Label   string
	Cwd           string
	Exe           []byte
	Path, ExePath string
	Identity      string
	Entitlements  string
	EntitleDER    []byte
	Signature     []byte
	Signed        bool
	Platform      bool
	SignedFlags   uint32
	ExtraCSFlags  uint32
	PlatformID    uint32
	SDK           uint32
	TextOff       uint64
	Team, CdHash  string
	QtnID         []byte
	QtnFlags      uint64
	CPUMonFatal   bool
	Responsible   snapResponsibleToken
	SandboxRefs   map[uint32]bool
	SandboxNote   string
	NextSBRef     uint32
	OS            map[string]string
	Trace, Survey bool
	VaultPassed   bool

	Regions  []regionSnap
	Pages    []snapPageRef
	Along    []uint64
	PageWise bool
	Brk      uint64

	FDs      map[uint64]uint32
	NextPort uint32

	Exited      bool
	ExitedDone  bool
	Early       bool
	TaskNameID  uint32
	TaskInspID  uint32
	Becoming    bool
	Stopped     bool
	StopTold    bool
	Continued   bool
	StopSig     uint64
	PastEnd     bool
	ControlT    bool
	Detached    bool
	Demanded    bool
	SocksTaken  map[string]bool
	KillDelay   time.Duration // relative to BeganNs
	KillSet     bool          // an immediate deadline can coincide with BeganNs
	LegacyStop  bool
	Plist       *snapJob
	Events      map[string]map[string]*snapXPCDict // serialized xpcDictionary per key
	Bootstraps  map[string]*snapXPCDict            // what it gave its connections to its own domain's services (routine 710)
	BootNames   map[string]bool
	BootDomain  bootstrapKind
	Domain      uint32 // of BootDomain bootstrapOtherUser: whose
	SysSession  bool
	LoginPrompt bool
	UserSession bool
	StreamsAsk  map[string]bool
	EventPorts  map[string]snapService
	EventTokens map[string]map[string]uint64
	EventDirty  map[string]bool
	EventPolls  map[string]snapCarried
	Coalitions  [2]uint64
	SysAudit    bool
	AIO         []snapAIOEntry
	AuditAsid   uint32
	AuditMasks  [2]uint32
	ExitCode    int
	ExitWhole   uint32
	EndSignal   int
	Pending     []snapPendingSignal
	ExecSignals uint32
	Crash       string
	CrashInfo   []CrashMessage
	ITimerDue   int64
	ITimerInt   time.Duration
	Fault       string
	FaultKind   StopKind
	CheckProt   bool
	Resume      bool

	Threads         []snapThread
	CurrentTID      uint32
	NextThread      int
	Yield           bool
	Waits           uint64
	Semaphores      map[uint32]int
	Handoffs        map[uint64]int // older snapshots saved counts only
	MutexHandoffs   map[uint64]mutexHandoff
	ExactMutexes    bool // false if this process once granted by arrival regardless of policy
	Conds           map[uint64][]snapCondPrepost
	CondSequences   map[uint64][2]uint32
	Kqueues         map[uint64]snapKqueue
	RWLocks         map[uint64]snapRWLock
	Names           map[uint32]snapRight
	EventData       uint64
	Ignored         map[int]int
	SigActions      [numSignals]snapSigAction
	Rlimits         map[uint64][2]uint64
	Cmask           uint32
	CmaskSet        bool
	SFIManaged      bool
	Nice            int64
	DarwinBG        bool
	DarwinBGExt     bool
	CAClientWork    bool
	Kind            uint32
	KindUnknown     string
	Managed         bool
	Images          []string
	AppServices     map[string]snapService
	AppClientID     uint32
	AppInstance     string
	AppInstanceIDs  []uint32
	Role            int32
	IOPolicies      map[[2]uint32]uint32
	ThreadStart     uint64
	WQThread        uint64
	WQOpen          bool
	WQPending       []uint64 `json:",omitempty"`
	WQAllowSigmask  uint32
	PthreadSize     uint64
	TSDOffset       uint64
	PortOffset      uint64
	DispatchQOffset uint64

	Log           []string
	SysctlsGob    []byte
	Stdout        string
	Stderr        string
	UsageUser     time.Duration
	UsageSys      time.Duration
	TaskEvents    taskEvents
	Wakes         wakeLedger
	Writes        writeLedger
	UsageMinor    uint64
	UsageMajor    uint64
	UsagePeak     int
	InternalPages pageLedger
	ExternalPages pageLedger
	ReusablePages pageLedger

	TaskDirs               taskDirectories
	Physical               physicalMemory
	Charged                [2]time.Duration
	ChildUsed              snapUsed
	ChildUsage             childUsage
	ExitTicks, EndResident uint64

	ParentID    uint32
	GroupOrder  uint64
	PGroup      uint32
	Session     uint32
	Execed      bool
	BeganNs     int64
	TaskReadID  uint32
	Policy      snapTaskPolicy
	TargetTID   uint32
	Registered  [3]snapCarried
	Control     procControl
	Dirtying    uint32
	FDRoom      int
	NetworkUUID [16]byte
	Lineage     snapLineage
	TaskID      uint32
	Started     uint64
	Argc        uint32
	PPID        uint32
	Reaped      bool
	StdioID     uint32
	Cloexec     map[uint64]bool
	Guards      map[uint64]uint32
	GuardVals   map[uint64]uint64
	Special     map[int32]uint32 // specialPort -> portID
	ExcPorts    map[int]snapExcAction
	Restartable []snapRestartable
	Ring        *snapReclaimRing
	Clofork     map[uint64]bool
	Attached    [shmEach]snapAttachment
	SemUndo     []snapSemUndo
	CPU         snapCPUTimes
	Sugid       bool
	Privexec    bool
	Raising     *Owner
	Others      *snapOtherIDs
	Itself      *snapIdentity
	Extensions  *snapExtensions
	Profile     sandboxProfile

	CacheDir   string
	CachePaths []string
	Inodes     map[string]uint64
	Slide      uint64
	SlideSet   bool
	ImageInfo  [2]uint64
}

type snapAIOEntry struct {
	ByEvent  bool
	CB       uint64
	FD       int32
	Err, Ret int64
}

type snapPendingSignal struct {
	Sig        uint64
	Code       int32
	Status     int32
	PID, UID   uint32
	ToTID      uint32
	ThreadOnly bool
	Addr       uint64
	ExcCode    uint64
	ESR        uint64
	Fault      bool
}

type snapIdentity struct {
	UID, GID uint32
	Groups   []uint32
	Listed   []uint32
	Others   *snapOtherIDs
}

type snapCPUTimes struct {
	Timers    [2]snapCPUTimer
	Limit     time.Duration
	Limited   bool
	PerThread bool
	LookedNs  int64
	Spun      int
	Counting  bool
	UntilNs   int64
}

// A mapped file's visible times can outlive the last mapping. Capture
// the source inode at the same point that we copy it into the snapshot.
type snapFileTimes struct {
	Loc                      hostFileLoc
	SourceID                 snapHostFile
	SourceMtime, SourceCtime int64
	Modified, Changed        int64
}

type snapMappedFile struct {
	ID          uint32
	SharedID    uint32
	HostLoc     hostFileLoc
	Shadow      []byte
	SavedChange *int64 // older snapshots stored times only on live mappings
	SavedMod    *int64
	SourceID    snapHostFile // live inode before the snapshot copied the file
	SourceMtime int64
	SourceCtime int64
	HasWriter   bool
	WriterPath  string
	WriterGone  *snapFSEPart
	HostID      snapHostFile
	Unsynced    map[int]bool
	Evicted     map[uint64]bool
}

type snapIOEntry struct {
	ObjID               uint32
	ID                  uint64
	Name                string
	Location            string
	PlaceholderLocation bool
	Properties          []snapIOProp
	Loaded              []snapIOProp // what the boot loader handed the kernel, which drivers match and find their registers by
	ChildIDs            []uint32
	ParentID            uint32
	Root                bool
	KernelOnly          bool
	PortID              uint32
	IterRefs            int
}

type snapSegment struct {
	Mode, Seq  uint16
	Key        int32
	UID, GID   uint32
	CUID, CGID uint32
	Size       uint64
	LPID, CPID int32
	Places     int
	ATime      int64
	DTime      int64
	CTime      int64
	MemoryID   uint32
}

type snapSysvShm struct {
	Segments  [shmMost]snapSegment
	LastFree  int
	Used      int
	Committed uint64
}

type snapSemWaiter struct {
	ProcID uint32
	TID    uint32
	ID     int32
	Ops    []snapSemDone
	On     uint16
	None   bool
	Trying bool
	Order  uint64
}

type snapSemSet struct {
	Mode, Seq  uint16
	Key        int32
	UID, GID   uint32
	CUID, CGID uint32
	Sems       []snapSemaphore
	OTime      int64
	CTime      int64
	Waiters    []snapSemWaiter
}

type snapSysvSem struct {
	Sets   []snapSemSet
	Total  int
	CapMni int
	CapMns int
	CapMnu int
}

type snapMsgWaiter struct {
	ProcID  uint32
	TID     uint32
	Order   uint64
	ID      int32
	Send    bool
	At      uint64
	Size    uint64
	Kind    int64
	Flags   uint64
	ForRoom bool
	Woken   bool
}

type snapMsgQueue struct {
	Mode, Seq  uint16
	Key        int32
	UID, GID   uint32
	CUID, CGID uint32
	Messages   []snapQueued
	Bytes      uint64
	Room       uint64
	LSPID      int32
	LRPID      int32
	STime      int64
	RTime      int64
	CTime      int64
	OwnerIdx   int // index in Waiters, -1 if nil
}

type snapSysvMsg struct {
	Queues   [msgQueues]snapMsgQueue
	Headers  int
	Segments int
	Waiters  []snapMsgWaiter
}

type snapNamedWaiter struct {
	ProcID uint32
	TID    uint32
	Order  uint64
}

type snapNamedSem struct {
	Name     string
	ObjID    uint32
	ID       uint64
	Value    int
	Mode     uint16
	UID, GID uint32
	Waiters  []snapNamedWaiter
}

type snapTerminal struct {
	Async              bool
	Column, LineColumn int
	Erasing            bool
	Quoted             map[int]bool
	ObjID              uint32
	ID                 uint64
	Number             int
	Input              uint64
	Output             uint64
	Control            uint64
	Local              uint64
	Chars              [20]byte
	InSpeed            uint64
	OutSpeed           uint64
	Size               [4]uint16
	Line               []byte
	Echoed             int
	Literal            bool
	Typed              []byte
	Lines              []snapTypedLine
	Shown              []byte
	Session            uint32
	Front              uint32
	Revoked            bool
	Pinned             bool
	Firsts             int
	Seconds            int
	Was                bool
	Granted            bool
	Owner              uint32
	Unlocked           bool
	UntilNs            int64
	Changes            uint64
}

type snapFSEReader struct {
	ProcID uint32
	TID    uint32
	Order  uint64
	Buf    uint64
	Room   uint64
}

type snapFSEWatcher struct {
	ID       uint32
	Want     []int8
	Depth    int
	Queue    []*snapFSEvent
	Dropped  bool
	Compact  bool
	Entitled bool
	Skip     []uint32
	Latest   uint64
	Reader   *snapFSEReader
}

type snapFSEvents struct {
	WatcherIDs []uint32
	LastKind   int32
	LastPID    int32
	LastPath   string
	LastNs     int64
	LastEvent  *snapFSEvent
	Linked     map[[2]uint64]bool
}

type snapRangeLock struct {
	WakeAll     bool
	ConfinedPID uint32
	PID, StID   uint32
	Whole       bool
	From, To    uint64
	Write       bool
}

type snapSocketJobItem struct {
	SockID uint32
	Label  string
}

// snapPathJob is a job launchd keeps alive by paths: when it is to be
// started next, and whether a start of it is on its way. The job itself is the build's.
type snapPathJob struct {
	Label    string
	Agent    bool
	DueNs    int64
	Starting bool
}

type snapAuditSessionKV struct {
	ID   uint32
	Info snapAuditInfo
}

type snapClassMap struct {
	B       []byte
	Nodes   int
	Count   int
	Strings int
	Regex   []int
	Vars    []string
	Entry   int
	Names   *snapFilterNames
}

type snapFilterNames struct {
	Filter    map[string]int
	Attribute map[int]string
}

type snapshotMachine struct {
	Magic          string
	Platform       dyldcache.Platform
	CacheUUID      [16]byte
	HasMain        bool
	OS             map[string]string
	User           snapUser
	CacheDir       string
	CacheName      string
	Dyld           []byte
	ClockElapNs    int64 // snapNow.Sub(clock.boot)
	ProcessorTimes []processorTime
	LoadCache      cpuLoadCache
	DeadlineNs     int64
	SettlingNs     int64

	Mounts     []snapMount
	MountsData bool // true when filled record exists in mountsDir

	DiagnosticPtrSet bool
	DiagnosticVal    uint32

	Procs     []snapProcess
	RunningID uint32
	HasKext   bool
	Kext      *kextHostSnap

	Shared            []snapShared
	NamedShared       map[string]uint32
	Spans             []snapSpan
	FDs               []snapFD
	Statuses          []snapStatus
	Pipes             []snapPipe
	SockPairs         []snapSocketPair
	Sockets           []snapSocket
	Ports             []snapPort
	UserKqueues       []snapUserKqueue
	NamedSems         []snapNamedSem
	NamedSemsMap      map[string]uint32
	Terminals         []snapTerminal
	Shm               snapSysvShm
	Sem               snapSysvSem
	Msg               snapSysvMsg
	SessTerms         map[uint32]uint32
	FSEWatchers       []snapFSEWatcher
	FSE               snapFSEvents
	IOEntries         []snapIOEntry
	IORootID          uint32
	IOLastID          uint64
	IOPowerID         uint64
	IOPowerIter       int
	IOPowerConn       int
	IOKextIDs         map[string]uint64
	IOKextIter        map[string]int
	IOKextConn        map[string]int
	IODriverIDs       []uint64
	IODriverIter      []int
	IODriverConn      []int
	IOMainID          uint32
	IOWatches         []snapIOWatch
	IOPowerPortID     uint32
	IOPowerRootPortID uint32
	IOResPortID       uint32
	Identity          *Identity
	IdentityBlob      []byte
	MappedFiles       []snapMappedFile
	UnlinkedFiles     []snapUnlinkedFile
	FileTimes         []snapFileTimes
	Services          map[string]snapService
	UserServices      map[string]snapService
	UserDomains       map[uint32]snapUserDomain
	Asked             map[string]bool
	AskedOfUser       map[string]bool
	Coalitions        uint64
	NFSExports        []nfsExport
	BootIdentity      bootIdentity
	NecpIDKey         [32]byte
	WorkIntervals     uint64
	CoalitionsHeld    map[uint64]bool
	AuditSessions     []snapAuditSessionKV
	AuditNext         uint32
	LoginAudit        uint32
	AuditPorts        map[uint32]uint32
	UserBootstraps    map[uint32]uint32
	SystemBootstrap   uint32
	JobHandles        map[uint32]xpcUUIDValue
	LabelHandles      map[string]xpcUUIDValue
	JobMonitors       map[uint32][]uint32
	Marks             map[string]map[uint32]bool
	NstatSources      map[uint64]uint32
	UDPCounts         map[uint64]udpCounters
	AgentSessions     []*snapKernControl
	Default6          uint32
	InterfaceOrder    []uint32
	ExceptionsID      uint32
	PowerFlags        map[string]bool
	PowerSettingsGob  []byte
	QueuedSleepUUID   string
	ResourcesGob      []byte

	Profiles     []string
	ProfilesErr  string
	SetClassCall uint32
	SetClassDone bool
	BastionCall  uint32
	BastionDone  bool
	ProtVolCalls [2]uint32
	ProtVolDone  bool
	Bastion      []byte
	ClassMap     *snapClassMap
	ClassMapErr  string
	ClassMapRead bool
	ClassNums    map[string]int
	SandboxUsers *snapSandboxUserTable

	FIFOs          []snapHostFileKV[bool]
	SocketEnv      map[string]string
	SocketJobs     []snapSocketJobItem
	SocketDue      map[string]int64
	SocketsLoaded  bool
	MatchStarted   []string // legacy snapshots saved only labels that had already started
	MatchLoaded    bool
	MatchLabels    []string
	EventJobs      map[string]snapEventJob
	PendingMatches []string // throttled launch events, with deadlines in SocketDue
	Overrides      launchOverrides
	KeepAliveKeys  []string
	AtLoginKeys    []string // the jobs launchd loads once the user has logged in at the login window
	IntervalDue    map[string]int64
	CalendarJobs   map[string]int64 // relative throttle delay or noSnapTime for a wall-clock schedule
	LoadedStarted  bool
	PathsLoaded    bool
	LegacyIdle     map[string]*snapJob
	LegacyRestarts []uint32
	PathJobs       []snapPathJob
	JobSockets     []snapJobSocketMap
	BoundSockets   []snapHostFileKV[uint32]
	TCPPorts       map[uint16]*snapTCPPort
	TCPListeners   map[snapTCPSlot]uint32
	TCPTried6      uint32
	TCPMade6       uint32
	TCPTried       uint32
	TCPMade        uint32
	UDPPorts       map[uint16][]uint32
	UDPGeneration  uint64
	UDPLast        uint16
	TCPSecret      [32]byte
	TCPLast        uint16
	TCPLow         uint16
	UDPLow         uint16
	FIFOPipes      []snapHostFileKV[uint32]
	FileChanges    []snapHostFileKV[uint64]
	VnodeWatched   bool
	FileWatched    bool
	Owners         []snapHostFileKV[Owner]
	Version        string
	VersionErr     string
	UUID           []byte
	UUIDErr        string
	LogStrings     []byte
	LogStringsErr  string
	CPUType        uint32
	CPUSubtype     uint32
	CPURead        bool
	CPUErr         string
	Layout         []byte
	LayoutErr      string
	ZoneOffset     int64
	PowerAggr      map[uint32]uint32
	PowerAssert    uint32
	PowerClamshell uint32
	Said           []snapHostFileKV[uint16]
	Flags          []snapHostFileKV[uint32]
	Xattrs         []snapHostFileKV[map[string][]byte]
	APFSFlags      []snapHostFileKV[uint64]
	DiskLevels     map[string][4]uint32
	UPLPages       []snapHostFileKV[map[uint64]bool]
	Purgeable      []snapHostFileKV[uint64]
	Logins         map[uint32]string
	Classes        []snapHostFileKV[int8]
	Containers     []snapHostFileKV[bool]
	ACLs           []snapHostFileKV[*snapACL]
	PackageExts    packageExtensions
	Resolver       uint32
	Caches         [2]uint32
	Polls          []snapCarried
	NextEventToken uint64
	MulticastRoute bool
	EventID        uint32
	VMObjectID     uint32
	PipeCounter    uint64
	HostPortID     uint32
	HostPrivPortID uint32
	ClocksPortID   uint32
	PsetCtlID      uint32
	PsetPortID     uint32
	Seen           map[snapFileID]string
	SeenAliases    map[string]snapFileID
	Ranges         []snapHostFileKV[[]snapRangeLock]
	LockNames      map[string]uint64
	SystemWritten  int64
	DevTimes       map[string]devfsTimes // as of the reported boot (rebasedDevTimes)
	LockSeq        uint64
	Uniques        uint64
	Versions       uint32
	SFI            forcedIdle
	LaunchdCPU     time.Duration
	LaunchdNice    int64
	LaunchdUUID    *[16]byte
	LaunchdPlat    *uint32
	Started        uint32
	JobStarts      map[string]int
	UserSessions   map[uint32]bool
}

type snapTCPPort struct {
	Held    []uint32
	Lingers map[uint32]int64
}

type snapStatus struct {
	ConfinedPID uint32
	ShmAddr     uint64
	ID          uint32
	Flags       uint32
	Descriptors int
	At          int64
	Seeks       uint64
	Written     bool
	Locked      bool
	OpenEvt     bool
}

type pageBuilder struct {
	buf   []byte
	index map[[32]byte]int32
}

func newPageBuilder() *pageBuilder {
	return &pageBuilder{index: map[[32]byte]int32{}}
}

func (pb *pageBuilder) add(page []byte) int32 {
	if isAllZero(page) {
		return -1
	}
	sum := sha256.Sum256(page)
	if idx, ok := pb.index[sum]; ok {
		return idx
	}
	idx := int32(len(pb.buf) / pageSize)
	pb.index[sum] = idx
	pb.buf = append(pb.buf, page...)
	return idx
}

const noSnapTime = math.MinInt64

type snapEncoder struct {
	m         *Machine
	snapNow   time.Time
	pages     *pageBuilder
	rwThreads map[*rangeWait]*thread

	procIDs    map[*Process]uint32
	threadIDs  map[*thread]uint32
	portIDs    map[*port]uint32
	portQueue  []*port
	sharedIDs  map[*sharedMemory]uint32
	spanIDs    map[*span]uint32
	fdIDs      map[fd]uint32
	fdQueue    []fd
	statusIDs  map[*status]uint32
	pipeIDs    map[*pipe]uint32
	pairIDs    map[*socketPair]uint32
	sockIDs    map[*socket]uint32
	sockQueue  []*socket
	kqIDs      map[*userKqueue]uint32
	semIDs     map[*namedSemaphore]uint32
	ttyIDs     map[*terminal]uint32
	fseIDs     map[*fseWatcher]uint32
	ioEntryIDs map[*ioEntry]uint32
	ioList     []*ioEntry

	unlinked   map[snapHostFile]int
	fileTimes  []snapFileTimes
	hostIndex  map[hostFile]hostFileLoc
	hostRemap  map[hostFile]hostFile // oldID in live mount -> cloned baseID in snap mountsDir
	filledPath string
	mountsDir  string
}

func (e *snapEncoder) relTime(t time.Time) int64 {
	if t.IsZero() {
		return noSnapTime
	}
	return int64(t.Sub(e.snapNow))
}

func (e *snapEncoder) procID(p *Process) uint32 {
	if p == nil {
		return 0
	}
	return e.procIDs[p]
}

func (e *snapEncoder) threadID(t *thread) uint32 {
	if t == nil {
		return 0
	}
	return e.threadIDs[t]
}

// assignID is v's id in ids, numbering it next (from 1) the first time it is seen and then
// adding it to queue, when there is one. The zero value's id is 0.
func assignID[T comparable](ids map[T]uint32, v T, queue *[]T) uint32 {
	var zero T
	if v == zero {
		return 0
	}
	if id, ok := ids[v]; ok {
		return id
	}
	id := uint32(len(ids) + 1)
	ids[v] = id
	if queue != nil {
		*queue = append(*queue, v)
	}
	return id
}

func (e *snapEncoder) portID(q *port) uint32 { return assignID(e.portIDs, q, &e.portQueue) }

func (e *snapEncoder) sharedID(s *sharedMemory) uint32 { return assignID(e.sharedIDs, s, nil) }

// service is a service of launchd's domains as it is saved. A name held with no port stays so
// once its holder, which is then not saved, has ended.
func (e *snapEncoder) service(svc *service) snapService {
	return snapService{
		ProviderID: e.procID(svc.provider), Demanded: svc.demanded, First: svc.first, PortID: e.portID(svc.port),
		HolderID: e.procID(svc.holder), NoPort: svc.noPort, Given: svc.given, Active: svc.active, Hidden: svc.hidden,
		Quiet: svc.quiet,
	}
}

func (e *snapEncoder) spanID(sp *span) uint32 {
	if sp != nil {
		if _, ok := e.spanIDs[sp]; !ok {
			e.sharedID(sp.of)
		}
	}
	return assignID(e.spanIDs, sp, nil)
}

func (e *snapEncoder) statusID(st *status) uint32 { return assignID(e.statusIDs, st, nil) }

func (e *snapEncoder) pipeID(p *pipe) uint32 { return assignID(e.pipeIDs, p, nil) }

func (e *snapEncoder) pairID(sp *socketPair) uint32 { return assignID(e.pairIDs, sp, nil) }

func (e *snapEncoder) sockID(s *socket) uint32 { return assignID(e.sockIDs, s, &e.sockQueue) }

func (e *snapEncoder) fdID(f fd) uint32 { return assignID(e.fdIDs, f, &e.fdQueue) }

func (e *snapEncoder) kqID(q *userKqueue) uint32 { return assignID(e.kqIDs, q, nil) }

func (e *snapEncoder) semID(s *namedSemaphore) uint32 { return assignID(e.semIDs, s, nil) }

func (e *snapEncoder) ttyID(t *terminal) uint32 { return assignID(e.ttyIDs, t, nil) }

func (e *snapEncoder) fseID(w *fseWatcher) uint32 { return assignID(e.fseIDs, w, nil) }

func (e *snapEncoder) ioEntryID(en *ioEntry) uint32 { return assignID(e.ioEntryIDs, en, &e.ioList) }

func (e *snapEncoder) locOf(id hostFile) (snapHostFile, hostFileLoc) {
	if id == (hostFile{}) {
		return snapHostFile{}, hostFileLoc{Unresolved: true}
	}
	remapped := id
	if nid, ok := e.hostRemap[id]; ok {
		remapped = nid
	}
	if loc, ok := e.hostIndex[id]; ok {
		return toSnapHostFile(remapped), loc
	}
	return toSnapHostFile(remapped), hostFileLoc{Unresolved: true}
}

// Snapshot captures the complete quiescent state of m into a reusable Snapshot that can instantiate
// new runnable Machine instances in memory or be saved to disk.
func (m *Machine) Snapshot() (s *Snapshot, err error) {
	m.thread.do(func() { s, err = m.snapshot() })
	return s, err
}

func (m *Machine) snapshot() (*Snapshot, error) {
	if m.cfg.RestoreDisk != nil {
		return nil, errRestoreDiskSnapshot
	}
	if m.stepping {
		return nil, errors.New("cannot snapshot machine mid-instruction step")
	}
	if m.login != nil {
		return nil, errors.New("cannot snapshot machine while user login is in progress")
	}
	if len(m.booting) != 0 {
		return nil, errors.New("cannot snapshot machine while the run's programs wait for the jobs started at boot")
	}
	if m.utilStore != nil && m.kext == nil {
		return nil, errors.New("cannot snapshot a machine whose device storage is open and whose kexts are not")
	}
	if m.hasCard() {
		// limit(snapshot): a machine with a network card is not snapshotted: its interface, its addresses, groups and routes, the network layer's timers and the wire are not saved
		return nil, errors.New("cannot snapshot a machine with a network card (a virtual Mac run with --network): its interface's addresses, groups and routes, the bpf devices, the network layer's timers and the wire's lease are not saved")
	}
	if len(m.trackers) != 0 {
		// limit(snapshot): a machine whose kernel's table of domains (tracker_action) has entries is not snapshotted: they are not saved
		return nil, errors.New("cannot snapshot a machine whose table of the domains addresses were found by has entries")
	}
	if m.ndrvOpen != 0 {
		// limit(snapshot): a machine with a network driver socket open (in a process or on its way to one) is not snapshotted: the socket, its spec and groups are not saved
		return nil, errors.New("cannot snapshot a machine with a network driver socket open")
	}
	if m.frozenBy != nil {
		// limit(snapshot): a machine whose volumes are frozen (F_FREEZE_FS) is not snapshotted: who froze them is not saved
		return nil, errors.New("cannot snapshot a machine whose volumes are frozen (F_FREEZE_FS)")
	}
	if len(m.extensions) != 0 {
		// limit(snapshot): a machine in which launchd was given an app extension as a job is not snapshotted: the jobs, and whose process each is, are not saved
		return nil, errors.New("cannot snapshot a machine in which launchd has an app extension's job")
	}
	for _, p := range append(slices.Clone(m.procs), m.replaced...) {
		if p != nil && p.inKextRPC {
			return nil, fmt.Errorf("cannot snapshot while %s is inside a kext RPC", p.name)
		}
	}

	m.flushDeferred()
	m.storeMapped() // the files saved have what was written through their mappings

	mountsDir, err := os.MkdirTemp("", "ipswrun-snap-*")
	if err != nil {
		return nil, err
	}
	cleanupMounts := true
	defer func() {
		if cleanupMounts {
			_ = os.RemoveAll(mountsDir)
		}
	}()

	enc := &snapEncoder{
		m:          m,
		snapNow:    m.clock.now(),
		pages:      newPageBuilder(),
		rwThreads:  map[*rangeWait]*thread{},
		procIDs:    map[*Process]uint32{},
		threadIDs:  map[*thread]uint32{},
		portIDs:    map[*port]uint32{},
		sharedIDs:  map[*sharedMemory]uint32{},
		spanIDs:    map[*span]uint32{},
		fdIDs:      map[fd]uint32{},
		statusIDs:  map[*status]uint32{},
		pipeIDs:    map[*pipe]uint32{},
		pairIDs:    map[*socketPair]uint32{},
		sockIDs:    map[*socket]uint32{},
		kqIDs:      map[*userKqueue]uint32{},
		semIDs:     map[*namedSemaphore]uint32{},
		ttyIDs:     map[*terminal]uint32{},
		fseIDs:     map[*fseWatcher]uint32{},
		ioEntryIDs: map[*ioEntry]uint32{},
		hostIndex:  map[hostFile]hostFileLoc{},
		hostRemap:  map[hostFile]hostFile{},
		mountsDir:  mountsDir,
	}

	sm, err := enc.encode()
	if err != nil {
		return nil, err
	}
	cleanupMounts = false
	return &Snapshot{
		state:          sm,
		pageData:       enc.pages.buf,
		mountsDir:      mountsDir,
		ownedMountsDir: true,
	}, nil
}

func (m *Machine) flushDeferred() {
	if len(m.deferred) == 0 {
		return
	}
	fns := m.deferred
	m.deferred = nil
	for _, fn := range fns {
		fn()
	}
}

func (e *snapEncoder) flattenMounts() ([]snapMount, bool, error) {
	m := e.m
	out := make([]snapMount, len(m.mounts))
	hasFilled := false
	filledPath := filepath.Join(e.mountsDir, "filled")
	var filledLines []string

	// A mount whose host folder is beneath another's (a firmlink's in the data volume's own) is
	// kept where it is in that one's copy, so that the two share their files once instantiated
	// as they did here: the outer one's copy leaves the inner one's folder to it.
	subNames := make([]string, len(m.mounts))
	beneath := make([]map[string]bool, len(m.mounts))
	for i := range m.mounts {
		subNames[i] = fmt.Sprintf("m%d", i)
	}
	nestable := func(mt *mounted) bool { return mt.guest != m.user.home }
	for i := range m.mounts {
		inner := &m.mounts[i]
		if !nestable(inner) {
			continue
		}
		outermost, at := -1, ""
		for j := range m.mounts {
			outer := &m.mounts[j]
			if !nestable(outer) {
				continue
			}
			if rel, ok := hostBeneath(outer, inner); ok {
				if beneath[j] == nil {
					beneath[j] = map[string]bool{}
				}
				beneath[j][rel] = true
				if outermost < 0 || len(rel) > len(at) {
					outermost, at = j, rel
				}
			}
		}
		if outermost >= 0 {
			subNames[i] = fmt.Sprintf("m%d", outermost) + "/" + at
		}
	}

	for i := range m.mounts {
		mt := &m.mounts[i]
		subName := subNames[i]
		dstDir := filepath.Join(e.mountsDir, filepath.FromSlash(subName))
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return nil, false, err
		}
		dstRoot, err := os.OpenRoot(dstDir)
		if err != nil {
			return nil, false, err
		}
		var dstRootSt syscall.Stat_t
		if err := statInRoot(dstRoot, ".", false, &dstRootSt); err != nil {
			dstRoot.Close()
			return nil, false, err
		}
		var srcRootSt syscall.Stat_t
		if mt.statRaw(".", false, &srcRootSt) == nil {
			srcRootID := hostFileOf(&srcRootSt)
			dstRootID := hostFileOf(&dstRootSt)
			e.hostIndex[srcRootID] = hostFileLoc{MountIdx: i, Rel: "."}
			e.hostRemap[srcRootID] = dstRootID
			if mt.hasOverlay() && mt.baseRootID != (hostFile{}) {
				e.hostIndex[mt.baseRootID] = hostFileLoc{MountIdx: i, Rel: "."}
				e.hostRemap[mt.baseRootID] = dstRootID
			}
		}

		var dirModes []dirMode
		if err := e.flattenSubtree(i, mt, dstRoot, ".", beneath[i], &dirModes); err != nil {
			dstRoot.Close()
			return nil, false, err
		}
		applyDirModes(dstRoot, dirModes)
		dstRoot.Close()

		// Record any filled metadata belonging to this mount using remapped inodes.
		for dir, ok := range mt.populated {
			if ok {
				hasFilled = true
				filledLines = append(filledLines, mt.guest+"\t"+dir)
			}
		}
		for rel, k := range mt.kept {
			hasFilled = true
			var st syscall.Stat_t
			if mt.statRaw(rel, false, &st) != nil || uint64(st.Ino) != k.ino {
				continue
			}
			if nid, ok := e.hostRemap[hostFileOf(&st)]; ok {
				k.ino = nid.ino
			}
			filledLines = append(filledLines, mt.ownerText(rel, k))
		}
		for oldIno, df := range mt.deferred {
			hasFilled = true
			ino := oldIno
			var st syscall.Stat_t
			if mt.statRaw(df.rel, false, &st) == nil {
				if nid, ok := e.hostRemap[hostFileOf(&st)]; ok {
					ino = nid.ino
				}
			}
			filledLines = append(filledLines, fmt.Sprintf("%s\t%s\t%d\t%s",
				deferredLine, mt.guest, ino, df.rel))
		}

		out[i] = snapMount{
			Guest:      mt.guest,
			Data:       mt.dataOn != 0,
			SubDir:     subName,
			BaseDev:    uint64(dstRootSt.Dev),
			BaseIno:    dstRootSt.Ino,
			HasHome:    mt.guest == m.user.home,
			TemplateAt: mt.templateAt,
		}
	}
	if hasFilled {
		if err := os.WriteFile(filledPath, []byte(strings.Join(filledLines, "\n")+"\n"), 0o600); err != nil {
			return nil, false, err
		}
	}
	return out, hasFilled, nil
}

func (e *snapEncoder) flattenSubtree(mountIdx int, mt *mounted, dstRoot *os.Root, rel string, skip map[string]bool, dirModes *[]dirMode) error {
	names, _, err := mt.readDir(rel, e.m.said)
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		child := name
		if rel != "." {
			child = pathpkg.Join(rel, name)
		}
		if skip[child] {
			continue // another mount's, copied by it
		}
		var srcSt syscall.Stat_t
		if err := mt.statRaw(child, false, &srcSt); err != nil {
			return err
		}
		oldID := hostFileOf(&srcSt)
		e.hostIndex[oldID] = hostFileLoc{MountIdx: mountIdx, Rel: child}
		mtim := modTime(&srcSt)
		switch srcSt.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if err := dstRoot.Mkdir(child, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err != nil {
				return err
			}
			e.hostRemap[oldID] = hostFileOf(&dstSt)
			*dirModes = append(*dirModes, dirMode{child, os.FileMode(srcSt.Mode & 0o7777), mtim})
			if err := e.flattenSubtree(mountIdx, mt, dstRoot, child, skip, dirModes); err != nil {
				return err
			}
		case syscall.S_IFLNK:
			to, err := mt.readlink(child)
			if err != nil {
				return err
			}
			if err := dstRoot.Symlink(to, child); err != nil {
				return err
			}
			_ = linkTimes(target{root: dstRoot, rel: child}, time.Time{}, mtim)
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err == nil {
				e.hostRemap[oldID] = hostFileOf(&dstSt)
			}
		case syscall.S_IFREG:
			// A copy gets a new ctime, including on a clean mapping.
			if _, saved := e.m.mappedTimes[oldID]; saved || e.m.mappedFiles[oldID] != nil {
				raw := fileTimes(&srcSt)
				t := e.m.visibleTimes(oldID, raw)
				if t != raw || e.m.mappedFiles[oldID] != nil {
					e.fileTimes = append(e.fileTimes, snapFileTimes{
						Loc: e.hostIndex[oldID], SourceID: toSnapHostFile(oldID),
						SourceMtime: raw[1], SourceCtime: raw[2], Modified: t[1], Changed: t[2],
					})
				}
			}
			srcRoot := mt.root
			if mt.hasOverlay() && !mt.inUpper(child) {
				srcRoot = mt.base
			}
			if err := cloneFileCoW(srcRoot, child, dstRoot, child, os.FileMode(srcSt.Mode&0o7777)); err != nil {
				return err
			}
			_ = dstRoot.Chtimes(child, time.Time{}, mtim)
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err == nil {
				e.hostRemap[oldID] = hostFileOf(&dstSt)
			}
		}
	}
	return nil
}

func (e *snapEncoder) encode() (snapshotMachine, error) {
	m := e.m
	mounts, hasFilled, err := e.flattenMounts()
	if err != nil {
		return snapshotMachine{}, err
	}

	allProcs := make([]*Process, 0, len(m.procs)+len(m.replaced))
	replacedSet := map[*Process]bool{}
	for _, p := range m.procs {
		allProcs = append(allProcs, p)
	}
	for _, p := range m.replaced {
		replacedSet[p] = true
		allProcs = append(allProcs, p)
	}
	for i, p := range allProcs {
		e.procIDs[p] = uint32(i + 1)
		for _, th := range p.threads {
			tid := uint32(len(e.threadIDs) + 1)
			e.threadIDs[th] = tid
			if th.rangeWait != nil {
				e.rwThreads[th.rangeWait] = th
			}
		}
	}

	var osMap map[string]string
	for _, p := range m.procs {
		if len(p.os) > 0 {
			osMap = maps.Clone(p.os)
			break
		}
	}
	var cacheUUID [16]byte
	var cacheName string
	var platform dyldcache.Platform
	if m.cfg.Cache != nil {
		cacheUUID = m.cfg.Cache.UUID
		cacheName = m.cfg.Cache.Name
		platform = m.cfg.Cache.Platform
	}

	if osMap == nil {
		osMap = map[string]string{}
	}
	sm := snapshotMachine{
		Magic:             snapshotMagic,
		Platform:          platform,
		CacheUUID:         cacheUUID,
		HasMain:           m.hasMain && len(m.procs) > 0,
		OS:                osMap,
		User:              toSnapUser(m.user),
		CacheDir:          m.cfg.CacheDir,
		CacheName:         cacheName,
		Dyld:              m.dyld,
		ClockElapNs:       int64(e.snapNow.Sub(m.clock.boot)),
		ProcessorTimes:    m.processorTimes(e.snapNow),
		LoadCache:         m.loadCache,
		DeadlineNs:        e.relTime(m.deadline),
		SettlingNs:        e.relTime(m.settling),
		Mounts:            mounts,
		FileTimes:         e.fileTimes,
		MountsData:        hasFilled,
		RunningID:         e.procID(m.running),
		HasKext:           m.kext != nil,
		Services:          map[string]snapService{},
		UserServices:      map[string]snapService{},
		NamedShared:       map[string]uint32{},
		NamedSemsMap:      map[string]uint32{},
		Asked:             maps.Clone(m.asked),
		AskedOfUser:       maps.Clone(m.askedOfUser),
		Coalitions:        m.coalitions,
		NFSExports:        slices.Clone(m.nfsExports),
		BootIdentity:      m.bootIdentity,
		NecpIDKey:         m.necpIDKey,
		WorkIntervals:     m.workIntervals,
		CoalitionsHeld:    maps.Clone(m.coalitionsHeld),
		AuditNext:         m.auditNext,
		LoginAudit:        m.loginAudit,
		AuditPorts:        map[uint32]uint32{},
		UserBootstraps:    map[uint32]uint32{},
		SystemBootstrap:   e.portID(m.systemBootstrap),
		JobHandles:        map[uint32]xpcUUIDValue{},
		JobMonitors:       map[uint32][]uint32{},
		Marks:             cloneValues(m.marks, maps.Clone),
		Default6:          m.default6,
		InterfaceOrder:    slices.Clone(m.interfaceOrder),
		ExceptionsID:      e.portID(m.exceptions),
		Profiles:          slices.Clone(m.profiles),
		ProfilesErr:       errText(m.profilesErr),
		SetClassCall:      m.sandboxSetClassCall,
		SetClassDone:      m.sandboxSetClassDone,
		BastionCall:       m.sandboxBastionCall,
		BastionDone:       m.sandboxBastionDone,
		ProtVolCalls:      m.protectedVolumeCalls,
		ProtVolDone:       m.protectedVolumeDone,
		Bastion:           slices.Clone(m.bastion),
		ClassMapErr:       errText(m.classMapErr),
		ClassMapRead:      m.classMapRead,
		ClassNums:         maps.Clone(m.classNumbers),
		SocketEnv:         maps.Clone(m.socketEnv),
		SocketsLoaded:     m.socketsLoaded,
		MatchLoaded:       m.matchLoaded,
		PendingMatches:    slices.Sorted(maps.Keys(m.pendingMatches)),
		Overrides:         m.overrides.clone(),
		KeepAliveKeys:     slices.Sorted(maps.Keys(m.keepAlive)),
		AtLoginKeys:       jobKeys(m.atLogin),
		LoadedStarted:     m.loadedStarted,
		PathsLoaded:       m.pathsLoaded,
		TCPTried6:         m.tcpTried6,
		TCPMade6:          m.tcpMade6,
		TCPTried:          m.tcpTried,
		TCPMade:           m.tcpMade,
		TCPPorts:          map[uint16]*snapTCPPort{},
		TCPListeners:      map[snapTCPSlot]uint32{},
		UDPPorts:          map[uint16][]uint32{},
		UDPGeneration:     m.udpGeneration,
		UDPLast:           m.udpLast,
		TCPLast:           m.tcpLast,
		TCPSecret:         m.tcpSecret,
		TCPLow:            m.tcpLow,
		UDPLow:            m.udpLow,
		VnodeWatched:      m.vnodeWatched,
		FileWatched:       m.fileWatched,
		Version:           m.version,
		VersionErr:        errText(m.versionErr),
		UUID:              slices.Clone(m.uuid),
		UUIDErr:           errText(m.uuidErr),
		LogStrings:        slices.Clone(m.logStrings),
		LogStringsErr:     errText(m.logStringsErr),
		CPUType:           m.cpuType,
		CPUSubtype:        m.cpuSubtype,
		CPURead:           m.cpuRead,
		CPUErr:            errText(m.cpuErr),
		Layout:            slices.Clone(m.layout),
		LayoutErr:         errText(m.layoutErr),
		PowerFlags:        maps.Clone(m.powerFlags),
		QueuedSleepUUID:   m.queuedSleepUUID,
		ZoneOffset:        m.zoneOffset,
		PowerAggr:         maps.Clone(m.powerAggressiveness),
		PowerAssert:       m.powerUserAssertions,
		PowerClamshell:    m.powerClamshellState,
		Logins:            maps.Clone(m.logins),
		Resolver:          m.resolver,
		Caches:            m.caches,
		MulticastRoute:    m.multicastRoute,
		EventID:           m.eventID,
		NextEventToken:    m.nextEventToken,
		VMObjectID:        m.vmObjectID,
		PipeCounter:       m.pipes,
		HostPortID:        e.portID(m.host),
		HostPrivPortID:    e.portID(m.hostPriv),
		ClocksPortID:      e.portID(m.clocks),
		PsetCtlID:         e.portID(m.psetControl),
		PsetPortID:        e.portID(m.pset),
		Seen:              map[snapFileID]string{},
		LockNames:         maps.Clone(m.lockNames),
		SystemWritten:     m.systemWritten,
		DevTimes:          rebasedDevTimes(m.devTimes, -m.clock.reportedBoot().UnixNano()),
		LockSeq:           m.lockSeq,
		Uniques:           m.uniques,
		Versions:          m.versions,
		Started:           m.started,
		JobStarts:         maps.Clone(m.jobStarts),
		UserSessions:      maps.Clone(m.userSessions),
		SessTerms:         map[uint32]uint32{},
		IOPowerID:         m.ioPowerID,
		IOPowerIter:       m.ioPowerIterRefs,
		IOPowerConn:       m.ioPowerConns,
		IOKextIDs:         maps.Clone(m.ioKextIDs),
		IOKextIter:        maps.Clone(m.ioKextIterRefs),
		IOKextConn:        maps.Clone(m.ioKextConns),
		IODriverIDs:       slices.Clone(m.ioDriverIDs),
		IODriverIter:      slices.Clone(m.ioDriverIterRefs),
		IODriverConn:      slices.Clone(m.ioDriverConns),
		IOMainID:          e.portID(m.ioMain),
		IOPowerPortID:     e.portID(m.ioPower),
		IOPowerRootPortID: e.portID(m.ioPowerRoot),
		IOResPortID:       e.portID(m.ioResources),
		IdentityBlob:      slices.Clone(m.identityBlob),
		IORootID:          e.ioEntryID(m.ioRoot),
		IOLastID:          m.ioLastID,
	}
	if m.cfg.Identity != nil {
		id := *m.cfg.Identity
		sm.Identity = &id
	}
	if m.diagnostic != nil {
		sm.DiagnosticPtrSet = true
		sm.DiagnosticVal = *m.diagnostic
	}
	sm.SFI = m.sfi
	sm.LaunchdCPU = m.launchdCPU
	sm.LaunchdNice = m.launchdNice
	if m.launchdUUID != nil {
		u := *m.launchdUUID
		sm.LaunchdUUID = &u
	}
	if m.launchdPlatform != nil {
		v := *m.launchdPlatform
		sm.LaunchdPlat = &v
	}
	if len(m.powerSettings) > 0 {
		b, err := encodeAnyGob(m.powerSettings)
		if err != nil {
			return snapshotMachine{}, err
		}
		sm.PowerSettingsGob = b
	}
	if len(m.resources) > 0 {
		b, err := encodeAnyGob(m.resources)
		if err != nil {
			return snapshotMachine{}, err
		}
		sm.ResourcesGob = b
	}
	if m.classMap != nil {
		cm := &snapClassMap{
			B:       slices.Clone(m.classMap.b),
			Nodes:   m.classMap.nodes,
			Count:   m.classMap.count,
			Strings: m.classMap.strings,
			Regex:   slices.Clone(m.classMap.regex),
			Vars:    slices.Clone(m.classMap.vars),
			Entry:   m.classMap.entry,
		}
		if m.classMap.names != nil {
			cm.Names = &snapFilterNames{
				Filter:    maps.Clone(m.classMap.names.filter),
				Attribute: maps.Clone(m.classMap.names.attribute),
			}
		}
		sm.ClassMap = cm
	}
	if m.sandboxUsers != nil {
		sm.SandboxUsers = toSnapSandboxUserTable(m.sandboxUsers)
	}
	for fid, name := range m.seen {
		sm.Seen[toSnapFileID(fid)] = name
	}
	for name, id := range m.seenAt {
		if m.seen[id] != name {
			if sm.SeenAliases == nil {
				sm.SeenAliases = make(map[string]snapFileID)
			}
			sm.SeenAliases[name] = toSnapFileID(id)
		}
	}

	// Register all shared memory blocks from m.shared and m.named first.
	for _, s := range m.shared {
		e.sharedID(s)
	}
	for name, s := range m.named {
		sm.NamedShared[name] = e.sharedID(s)
	}

	// Audit sessions & job metadata.
	for id, ai := range m.auditSessions {
		if ai != nil {
			sm.AuditSessions = append(sm.AuditSessions, snapAuditSessionKV{
				ID:   id,
				Info: snapAuditInfo{Auid: ai.auid, Port: ai.port, Kind: ai.kind, Addr: ai.addr, Flags: ai.flags},
			})
		}
	}
	for uid, q := range m.userBootstraps {
		sm.UserBootstraps[uid] = e.portID(q)
	}
	for sid, q := range m.auditPorts {
		sm.AuditPorts[sid] = e.portID(q)
	}
	for p, h := range m.jobHandles {
		sm.JobHandles[e.procID(p)] = h
	}
	sm.LabelHandles = maps.Clone(m.labelHandles)
	for p, list := range m.jobMonitors {
		pids := make([]uint32, len(list))
		for i, q := range list {
			pids[i] = e.portID(q)
		}
		sm.JobMonitors[e.procID(p)] = pids
	}

	// Services.
	for name, svc := range m.services {
		sm.Services[name] = e.service(svc)
	}
	for name, svc := range m.userServices {
		sm.UserServices[name] = e.service(svc)
	}
	for uid, ud := range m.userDomains {
		sd := snapUserDomain{Audit: ud.audit, Services: map[string]snapService{}, Asked: maps.Clone(ud.asked)}
		for name, svc := range ud.services {
			sd.Services[name] = e.service(svc)
		}
		if sm.UserDomains == nil {
			sm.UserDomains = map[uint32]snapUserDomain{}
		}
		sm.UserDomains[uid] = sd
	}

	// Polls.
	for _, c := range m.polls {
		sm.Polls = append(sm.Polls, e.encodeCarried(c))
	}

	// Agent sessions & controls.
	if len(m.nstatSources) != 0 {
		sm.NstatSources = make(map[uint64]uint32, len(m.nstatSources))
		for id, src := range m.nstatSources {
			sm.NstatSources[id] = src.provider
		}
	}
	sm.UDPCounts = maps.Clone(m.udpCounts)
	for _, kc := range m.agentSessions {
		sm.AgentSessions = append(sm.AgentSessions, e.encodeKernControl(kc))
	}

	// Semaphores, terminals, job sockets, socket jobs, TCP/UDP maps, FSEvents.
	for name, s := range m.semaphores {
		sm.NamedSemsMap[name] = e.semID(s)
	}
	for _, t := range m.terminals {
		e.ttyID(t)
	}
	for sid, t := range m.sessionTerminals {
		sm.SessTerms[sid] = e.ttyID(t)
	}
	for label, fdsByName := range m.jobSockets {
		item := snapJobSocketMap{Label: label, Names: map[string][]uint32{}}
		for nm, list := range fdsByName {
			ids := make([]uint32, len(list))
			for i, f := range list {
				ids[i] = e.fdID(f)
			}
			item.Names[nm] = ids
		}
		sm.JobSockets = append(sm.JobSockets, item)
	}
	// A submitted job that has never run has no process to carry its plist.
	if len(m.legacyIdle) != 0 {
		sm.LegacyIdle = make(map[string]*snapJob, len(m.legacyIdle))
		for key, job := range m.legacyIdle {
			saved, err := toSnapJob(job)
			if err != nil {
				return snapshotMachine{}, fmt.Errorf("encode idle legacy job %q: %w", key, err)
			}
			if saved != nil {
				sm.LegacyIdle[key] = saved
			}
		}
	}
	for _, p := range m.legacyRestarts {
		sm.LegacyRestarts = append(sm.LegacyRestarts, e.procID(p))
	}
	if len(m.intervalJobs) != 0 {
		sm.IntervalDue = make(map[string]int64, len(m.intervalJobs))
		for _, j := range m.intervalJobs {
			sm.IntervalDue[jobKey(j.Label, j.Agent)] = e.relTime(j.due)
		}
	}
	// Calendar dates belong to the restored wall clock. Only a launch
	// already waiting for its throttle has a relative deadline.
	if len(m.calendarJobs) != 0 {
		sm.CalendarJobs = make(map[string]int64, len(m.calendarJobs))
		for _, j := range m.calendarJobs {
			var pending time.Time
			if j.throttled || !j.due.After(e.snapNow) {
				pending = j.due
			}
			sm.CalendarJobs[jobKey(j.Label, j.Agent)] = e.relTime(pending)
		}
	}
	for _, j := range m.pathJobs {
		sm.PathJobs = append(sm.PathJobs, snapPathJob{Label: j.Label, Agent: j.User || j.loginWindow, DueNs: e.relTime(j.due), Starting: j.starting})
	}
	for _, job := range m.matchJobs {
		sm.MatchLabels = append(sm.MatchLabels, job.key())
	}
	if len(m.eventJobs) != 0 {
		sm.EventJobs = make(map[string]snapEventJob, len(m.eventJobs))
		for _, label := range slices.Sorted(maps.Keys(m.eventJobs)) {
			job := m.eventJobs[label]
			if len(job.ports) == 0 {
				continue
			}
			ports := make(map[string]snapService, len(job.ports))
			for _, stream := range slices.Sorted(maps.Keys(job.ports)) {
				s := job.ports[stream]
				ports[stream] = snapService{PortID: e.portID(s.port), Active: s.active}
			}
			sm.EventJobs[label] = snapEventJob{Tokens: cloneValues(job.tokens, maps.Clone), Ports: ports}
		}
	}
	for s, sj := range m.socketJobs {
		if sj != nil {
			sm.SocketJobs = append(sm.SocketJobs, snapSocketJobItem{SockID: e.sockID(s), Label: jobKey(sj.Label, sj.Agent)})
		}
	}
	for key, due := range m.activationDue {
		if sm.SocketDue == nil {
			sm.SocketDue = map[string]int64{}
		}
		sm.SocketDue[key] = e.relTime(due)
	}
	for portNum, tp := range m.tcpPorts {
		if tp == nil {
			continue
		}
		stp := &snapTCPPort{Lingers: map[uint32]int64{}}
		for s := range tp.held {
			stp.Held = append(stp.Held, e.sockID(s))
		}
		for s, until := range tp.lingers {
			stp.Lingers[e.sockID(s)] = e.relTime(until)
		}
		sm.TCPPorts[portNum] = stp
	}
	for slot, s := range m.tcpListeners {
		sm.TCPListeners[snapTCPSlot{Port: slot.port, Six: slot.six, LinkLocal: slot.linkLocal}] = e.sockID(s)
	}
	for portNum, list := range m.udpPorts {
		ids := make([]uint32, len(list))
		for i, s := range list {
			ids[i] = e.sockID(s)
		}
		sm.UDPPorts[portNum] = ids
	}

	// FSEvents.
	wids := make([]uint32, len(m.fse.watchers))
	for i, w := range m.fse.watchers {
		wids[i] = e.fseID(w)
	}
	sm.FSE = snapFSEvents{
		WatcherIDs: wids,
		LastKind:   m.fse.last.kind,
		LastPID:    m.fse.last.pid,
		LastPath:   m.fse.last.path,
		LastNs:     e.relTime(m.fse.last.time),
		LastEvent:  toSnapFSEvent(m.fse.last.event),
		Linked:     maps.Clone(m.fse.linked),
	}

	// Encode SysV IPC.
	sm.Shm = e.encodeSysVShm()
	sm.Sem = e.encodeSysVSem()
	sm.Msg = e.encodeSysVMsg()

	// Encode hostFile metadata maps.
	for hf, v := range m.fifos {
		if !v {
			continue
		}
		nhf, loc := e.locOf(hf)
		sm.FIFOs = append(sm.FIFOs, snapHostFileKV[bool]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, s := range m.sockets {
		nhf, loc := e.locOf(hf)
		sm.BoundSockets = append(sm.BoundSockets, snapHostFileKV[uint32]{ID: nhf, Loc: loc, Val: e.sockID(s)})
	}
	for hf, pp := range m.fifoPipes {
		nhf, loc := e.locOf(hf)
		sm.FIFOPipes = append(sm.FIFOPipes, snapHostFileKV[uint32]{ID: nhf, Loc: loc, Val: e.pipeID(pp)})
	}
	for hf, c := range m.fileChanges {
		nhf, loc := e.locOf(hf)
		sm.FileChanges = append(sm.FileChanges, snapHostFileKV[uint64]{ID: nhf, Loc: loc, Val: c})
	}
	for hf, o := range m.owners {
		nhf, loc := e.locOf(hf)
		sm.Owners = append(sm.Owners, snapHostFileKV[Owner]{ID: nhf, Loc: loc, Val: o})
	}
	for hf, v := range m.said {
		nhf, loc := e.locOf(hf)
		sm.Said = append(sm.Said, snapHostFileKV[uint16]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, v := range m.flags {
		nhf, loc := e.locOf(hf)
		sm.Flags = append(sm.Flags, snapHostFileKV[uint32]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, xm := range m.xattrs {
		if len(xm) == 0 {
			continue
		}
		xcopy := make(map[string][]byte, len(xm))
		for k, v := range xm {
			xcopy[k] = slices.Clone(v)
		}
		nhf, loc := e.locOf(hf)
		sm.Xattrs = append(sm.Xattrs, snapHostFileKV[map[string][]byte]{ID: nhf, Loc: loc, Val: xcopy})
	}
	sm.DiskLevels = maps.Clone(m.diskLevels)
	for hf, v := range m.apfsFlags {
		nhf, loc := e.locOf(hf)
		sm.APFSFlags = append(sm.APFSFlags, snapHostFileKV[uint64]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, v := range m.uplPages {
		nhf, loc := e.locOf(hf)
		sm.UPLPages = append(sm.UPLPages, snapHostFileKV[map[uint64]bool]{ID: nhf, Loc: loc, Val: maps.Clone(v)})
	}
	for hf, v := range m.purgeable {
		nhf, loc := e.locOf(hf)
		sm.Purgeable = append(sm.Purgeable, snapHostFileKV[uint64]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, v := range m.classes {
		nhf, loc := e.locOf(hf)
		sm.Classes = append(sm.Classes, snapHostFileKV[int8]{ID: nhf, Loc: loc, Val: v})
	}
	for hf, v := range m.containers {
		if !v {
			continue
		}
		nhf, loc := e.locOf(hf)
		sm.Containers = append(sm.Containers, snapHostFileKV[bool]{ID: nhf, Loc: loc, Val: v})
	}
	sm.PackageExts = m.packageExts
	for hf, a := range m.acls {
		if a == nil {
			continue
		}
		nhf, loc := e.locOf(hf)
		sm.ACLs = append(sm.ACLs, snapHostFileKV[*snapACL]{ID: nhf, Loc: loc, Val: toSnapACL(a)})
	}
	for hf, rls := range m.ranges {
		nhf, loc := e.locOf(hf)
		out := make([]snapRangeLock, len(rls))
		for i, rl := range rls {
			out[i] = snapRangeLock{
				WakeAll:     rl.wakeAll,
				ConfinedPID: rl.confinedPID,
				PID:         rl.owner.pid,
				StID:        e.statusID(rl.owner.file),
				Whole:       rl.owner.whole,
				From:        rl.from,
				To:          rl.to,
				Write:       rl.write,
			}
		}
		sm.Ranges = append(sm.Ranges, snapHostFileKV[[]snapRangeLock]{ID: nhf, Loc: loc, Val: out})
	}
	for hf, mf := range m.mappedFiles {
		nhf, loc := e.locOf(hf)
		entry := snapMappedFile{
			ID:       e.sharedID(mf.shared),
			SharedID: e.sharedID(mf.shared),
			HostLoc:  loc,
			Shadow:   slices.Clone(mf.shadow),
			HostID:   nhf,
			Unsynced: maps.Clone(mf.unsynced),
			Evicted:  maps.Clone(mf.evicted),
		}
		if f := mf.writer; f != nil {
			entry.HasWriter = true
			entry.WriterPath, entry.WriterGone = f.path, toSnapFSEPart(f.fseGone)
		}
		if loc.Unresolved {
			e.unlinkedFile(nhf, mf.host)
		}
		sm.MappedFiles = append(sm.MappedFiles, entry)
	}

	// Processes (and their threads, regions, RAM pages, kqueues, ports, fds).
	for _, p := range allProcs {
		sp, err := e.encodeProcess(p, replacedSet[p])
		if err != nil {
			return snapshotMachine{}, err
		}
		sm.Procs = append(sm.Procs, sp)
	}

	// kextHost (if initialized).
	if m.kext != nil {
		ks, err := e.encodeKext(m.kext)
		if err != nil {
			return snapshotMachine{}, err
		}
		sm.Kext = ks
	}

	for _, it := range m.ioWatches {
		sm.IOWatches = append(sm.IOWatches, e.encodeIOWatch(it.watch))
	}

	// Drain graph queues (ports, fds, sockets may reference each other transitively) until fixed point.
	portPos, fdPos, sockPos := 0, 0, 0
	for portPos < len(e.portQueue) || fdPos < len(e.fdQueue) || sockPos < len(e.sockQueue) {
		for ; portPos < len(e.portQueue); portPos++ {
			q := e.portQueue[portPos]
			sp, err := e.encodePort(q, e.portIDs[q])
			if err != nil {
				return snapshotMachine{}, err
			}
			sm.Ports = append(sm.Ports, sp)
		}
		for ; fdPos < len(e.fdQueue); fdPos++ {
			f := e.fdQueue[fdPos]
			sfd, err := e.encodeFD(f, e.fdIDs[f])
			if err != nil {
				return snapshotMachine{}, err
			}
			sm.FDs = append(sm.FDs, sfd)
		}
		for ; sockPos < len(e.sockQueue); sockPos++ {
			s := e.sockQueue[sockPos]
			ss := e.encodeSocket(s, e.sockIDs[s])
			sm.Sockets = append(sm.Sockets, ss)
		}
	}

	// Flush remaining object tables discovered while draining queues.
	for i := 0; i < len(e.ioList); i++ {
		sm.IOEntries = append(sm.IOEntries, e.encodeIOEntry(e.ioList[i], e.ioEntryIDs[e.ioList[i]]))
	}
	sm.Spans = e.encodeSpans()
	sm.Shared = e.encodeShareds()
	sm.Statuses = e.encodeStatuses()
	sm.Pipes = e.encodePipes()
	sm.SockPairs = e.encodeSocketPairs()
	sm.UserKqueues = e.encodeUserKqueues()
	sm.NamedSems = e.encodeNamedSems()
	sm.Terminals = e.encodeTerminals()
	sm.FSEWatchers = e.encodeFSEWatchers()
	if err := e.saveUnlinked(&sm); err != nil {
		return snapshotMachine{}, fmt.Errorf("snapshot unlinked files: %w", err)
	}

	return sm, nil
}

func (e *snapEncoder) encodeCarried(c carried) snapCarried {
	return snapCarried{
		PortID:      e.portID(c.port),
		Disposition: c.disposition,
		At:          c.at,
		In:          c.in,
		Name:        c.name,
	}
}

func (e *snapEncoder) encodeMachMessage(msg machMessage) snapMachMessage {
	sm := snapMachMessage{
		Data:    slices.Clone(msg.data),
		Reply:   e.encodeCarried(msg.reply),
		Memory:  make([]snapOutOfLine, len(msg.memory)),
		Aux:     slices.Clone(msg.aux),
		Sender:  msg.sender,
		Audit:   msg.audit,
		Version: msg.version,
		FromID:  e.procID(msg.from),
		Moved:   msg.moved,
		Once:    msg.once,
	}
	for _, c := range msg.rights {
		sm.Rights = append(sm.Rights, e.encodeCarried(c))
	}
	for i, o := range msg.memory {
		sm.Memory[i] = toSnapOutOfLine(o)
	}
	return sm
}

func (e *snapEncoder) encodeIOWatch(w *ioWatch) snapIOWatch {
	return snapIOWatch{Target: w.target, Notifier: w.notifier, Self: e.portID(w.self), To: e.portID(w.to), Kind: w.kind, Match: slices.Clone(w.match), Reference: w.reference, Armed: w.armed}
}

func (e *snapEncoder) encodePort(q *port, id uint32) (snapPort, error) {
	sp := snapPort{
		ID:         id,
		OwnerID:    e.procID(q.owner),
		Name:       q.name,
		Set:        q.set,
		DueNs:      e.relTime(q.due),
		Context:    q.context,
		Dead:       q.dead,
		MemoryID:   e.spanID(q.memory),
		Sends:      q.sends,
		Made:       q.made,
		NoSenderID: e.portID(q.noSenders),
		PDRequest:  e.portID(q.pdrequest),
		Onces:      q.onces,
		Seqno:      q.seqno,
		Enqueued:   q.enqueued,
		Filled:     q.filled,
		Limit:      q.limit,
		ZeroLimit:  q.zeroLimit,
		Guarded:    q.guarded,
		Strict:     q.strict,
		Flags:      q.flags,
	}
	if q.dnssd != nil {
		sp.Dnssd = &snapDnssdPort{Listener: q.dnssd.listener, ReplyID: e.portID(q.dnssd.reply)}
	}
	for _, setP := range q.sets {
		sp.SetIDs = append(sp.SetIDs, e.portID(setP))
	}
	for _, member := range q.line {
		sp.LineIDs = append(sp.LineIDs, e.portID(member))
	}
	for _, msg := range q.queue {
		sp.Queue = append(sp.Queue, e.encodeMachMessage(msg))
	}
	if q.object != nil {
		sp.HasObject = true
		obj, err := e.encodePortObject(q.object)
		if err != nil {
			return snapPort{}, err
		}
		sp.Object = obj
	}
	return sp, nil
}

func (e *snapEncoder) encodePortObject(o kernelObject) (snapPortObject, error) {
	switch v := o.(type) {
	case ioMain:
		return snapPortObject{Kind: "ioMain", IOMain: true}, nil
	case ioResources:
		return snapPortObject{Kind: "ioResources", IOResources: true}, nil
	case powerRoot:
		return snapPortObject{Kind: "powerRoot", IOPower: true}, nil
	case powerPlaneRoot:
		return snapPortObject{Kind: "powerPlaneRoot"}, nil
	case interestObject:
		return snapPortObject{Kind: "interestObject"}, nil
	case *eventlink:
		return snapPortObject{Kind: "eventlink", Eventlink: &snapEventlink{Peer: e.portID(v.peer), Bound: e.threadID(v.bound), Associated: v.associated, Wildcard: v.wildcard, Count: v.count, Threshold: v.threshold}}, nil
	case *workInterval:
		return snapPortObject{Kind: "workInterval", Work: e.workInterval(v)}, nil
	case *powerConnection:
		return snapPortObject{Kind: "powerConnection", IOConnClos: v.closed}, nil
	case auditSessionObject:
		return snapPortObject{Kind: "auditSession", AuditSess: v.session}, nil
	case taskToken:
		return snapPortObject{Kind: "taskToken", TaskTokPID: e.procID(v.of)}, nil
	case *ioEntry:
		return snapPortObject{Kind: "ioEntry", IOEntryID: e.ioEntryID(v)}, nil
	case *ioWalk:
		levels := make([]snapIOCursor, len(v.level))
		for i, c := range v.level {
			ids := make([]uint32, len(c.entries))
			for j, ent := range c.entries {
				ids[j] = e.ioEntryID(ent)
			}
			levels[i] = snapIOCursor{EntryIDs: ids, Next: c.next, CurrentID: e.ioEntryID(c.current)}
		}
		return snapPortObject{
			Kind: "ioWalk", IOWalkFrom: e.ioEntryID(v.from), IOWalkPlane: v.plane, IOWalkOpts: v.options, IOWalkLvls: levels,
		}, nil
	case *fileport:
		return snapPortObject{Kind: "fileport", FileportPID: e.procID(v.p), FileportFD: e.fdID(v.file)}, nil
	case *kextRegistryIterator:
		return snapPortObject{Kind: "kextRegistryIterator", KextObjPtr: v.obj}, nil
	case *kextObjPort:
		return snapPortObject{Kind: "kextObjPort", KextObjPtr: v.objAddr, KextObjIdent: v.ident}, nil
	case *kextInterest:
		return snapPortObject{Kind: "kextInterest", KextIntNotifier: v.notifier}, nil
	case kextService:
		return snapPortObject{Kind: "kextService", KextSvcCls: v.class, KextSvcObj: v.obj, KextSvcHeld: v.held}, nil
	case ioService:
		return snapPortObject{Kind: "ioService", IOSvcIndex: v.index}, nil
	case *ioIterator:
		items := make([]snapIOFound, len(v.services))
		for i, sv := range v.services {
			switch f := sv.(type) {
			case *ioEntry:
				items[i] = snapIOFound{Kind: "entry", EntryID: e.ioEntryID(f)}
			case powerRoot:
				items[i] = snapIOFound{Kind: "power"}
			case powerPlaneRoot:
				items[i] = snapIOFound{Kind: "powerPlane"}
			case ioResources:
				items[i] = snapIOFound{Kind: "resources"}
			case kextService:
				items[i] = snapIOFound{Kind: "kext", Class: f.class, ObjPtr: f.obj, Held: f.held}
			case ioService:
				items[i] = snapIOFound{Kind: "driver", Index: f.index}
			default:
				return snapPortObject{}, fmt.Errorf("unsupported ioIterator entry %T in snapshot", f)
			}
		}
		return snapPortObject{Kind: "ioIterator", IOIterNext: v.next, IOIterItems: items}, nil
	case *ioConnection:
		switch c := v.client.(type) {
		case *kextUserClient:
			return snapPortObject{
				Kind: "ioConnection", IOConnKind: "kext", IOConnClos: v.closed,
				TaskTokPID: e.procID(c.proc), KextUCPtr: c.ptr, KextUCMaps: slices.Clone(c.maps), KextUCSvc: c.service,
			}, nil
		default:
			return snapPortObject{}, fmt.Errorf("unsupported UserClient %T in snapshot", v.client)
		}
	case kernelPort:
		slot := ""
		switch {
		case v.at == &e.m.hostPriv:
			slot = "m.hostPriv"
		case v.at == &e.m.host:
			slot = "m.host"
		case v.at == &e.m.clocks:
			slot = "m.clocks"
		case v.at == &e.m.pset:
			slot = "m.pset"
		case v.at == &e.m.psetControl:
			slot = "m.psetControl"
		case v.of != nil && v.at == &v.of.task:
			slot = "p.task"
		case v.of != nil && v.at == &v.of.taskName:
			slot = "p.taskName"
		case v.of != nil && v.at == &v.of.taskInspect:
			slot = "p.taskInspect"
		case v.of != nil && v.at == &v.of.taskRead:
			slot = "p.taskRead"
		case v.thread != nil && v.at == &v.thread.self:
			slot = "t.self"
		case v.thread != nil && v.at == &v.thread.read:
			slot = "t.read"
		}
		return snapPortObject{
			Kind: "kernelPort", KernelKind: v.kind, KernelOfID: e.procID(v.of),
			KernelThID: e.threadID(v.thread), KernelSlot: slot,
		}, nil
	case *excReplyPort:
		// A stale send-once right must never answer a later fault.
		if v.done || v.th.exc != v.exc {
			return snapPortObject{Kind: "excReply", ExcDone: true}, nil
		}
		return snapPortObject{Kind: "excReply", ExcProcID: e.procID(v.proc), ExcThreadID: e.threadID(v.th)}, nil
	}
	return snapPortObject{}, fmt.Errorf("unsupported port kernelObject %T in snapshot", o)
}

func (e *snapEncoder) encodeFD(f fd, id uint32) (snapFD, error) {
	b := f.base()
	sfd := snapFD{
		ID:        id,
		Path:      b.path,
		Pos:       b.pos,
		Flags:     b.flags,
		NoSigpipe: b.noSigpipe,
		StatusID:  e.statusID(b.state),
	}
	if hf, ok := f.(*hostFileFD); ok {
		sfd.Access = hf.accessMode()
	}
	switch v := f.(type) {
	case *hostFileFD:
		sfd.FDType = "hostFile"
		sfd.Names = slices.Clone(v.names)
		sfd.DirInfo = maps.Clone(v.entries)
		sfd.FSEGone = toSnapFSEPart(v.fseGone)
		switch {
		case v.path == "/dev/null" || v.path == "/dev/zero" || v.path == "/dev/urandom" || v.path == "/dev/random":
			sfd.HostKind = "dev"
			sfd.DevPath = v.path
		case v.path == GuestExe:
			sfd.HostKind = "guestExe"
		default:
			var st syscall.Stat_t
			if syscall.Fstat(v.host, &st) == nil {
				id, loc := e.locOf(hostFileOf(&st))
				sfd.HostLoc = loc
				if pos, err := syscall.Seek(v.host, 0, io.SeekCurrent); err == nil {
					sfd.SeekPos = pos
				}
				switch {
				case !loc.Unresolved:
					sfd.HostKind = "mount"
				case st.Mode&syscall.S_IFMT == syscall.S_IFREG:
					sfd.HostKind, sfd.UnlinkID = "unlinked", id
					e.unlinkedFile(id, v.host)
				case v.path != "":
					for mi, mt := range e.m.mounts {
						if under(v.path, mt.guest) {
							sfd.HostKind = "mount"
							sfd.HostLoc = hostFileLoc{MountIdx: mi, Rel: mt.rel(v.path)}
							break
						}
					}
				}
			}
		}
	case *stdioFile:
		sfd.FDType = "stdio"
		if !v.stdin { // 0 is the standard input, whichever descriptor of the host's that is
			sfd.StdioHost = v.host
		}
	case *dirFile:
		sfd.FDType = "dir"
		sfd.Names = slices.Clone(v.names)
		sfd.DirInfo = maps.Clone(v.entries)
		sfd.Inode = v.inode
	case *dataFile:
		sfd.FDType = "data"
		sfd.Inode = v.inode
		sfd.Data = slices.Clone(v.data)
	case *cacheFile:
		sfd.FDType = "cache"
		sfd.Inode = v.inode
	case *shmFile:
		sfd.FDType = "shm"
		sfd.SharedID = e.sharedID(v.shared)
	case *symlinkFD:
		sfd.FDType = "symlink"
		sfd.SymTarget = v.target
		sfd.SymID, sfd.SymIDLoc = e.locOf(v.lockID)
		sfd.Inode = v.inode
		sfd.SymSystem = v.system
		if v.root != nil {
			for mi := range e.m.mounts {
				if e.m.mounts[mi].root == v.root {
					sfd.SymLoc = hostFileLoc{MountIdx: mi, Rel: v.rel}
					break
				}
			}
		}
	case *pipeFD:
		sfd.FDType = "pipe"
		sfd.Refs = v.refs
		sfd.PipeID = e.pipeID(v.pipe)
		sfd.Both = v.both
	case *socketFD:
		sfd.FDType = "socket"
		sfd.Refs = v.refs
		sfd.SockID = e.sockID(v.sock)
	case *ttyFD:
		sfd.FDType = "tty"
		sfd.Refs = v.refs
		sfd.TTYID = e.ttyID(v.tty)
		sfd.First = v.first
		sfd.Own = v.own
		sfd.Dead = v.dead
	case *semFD:
		sfd.FDType = "sem"
		sfd.Refs = v.refs
		sfd.SemID = e.semID(v.sem)
	case *userKqueue:
		sfd.FDType = "kqueue"
		sfd.KQID = e.kqID(v)
	case *necpSession:
		sfd.FDType = "necp"
		sfd.Necp = toSnapNecpSession(v)
	case *necpClientFD:
		sfd.FDType = "necpClient"
		sfd.NecpCli = toSnapNecpClientFD(v)
	case *nexusController:
		sfd.FDType = "nexus"
		sfd.Nexus = toSnapNexusController(v)
	case *fseWatcher:
		sfd.FDType = "fseWatcher"
		sfd.Refs = v.refs
		sfd.FSEID = e.fseID(v)
	case *fseDeviceFD:
		sfd.FDType = "fseDevice"
		sfd.Refs = v.refs
	default:
		return snapFD{}, fmt.Errorf("unsupported fd type %T in snapshot", f)
	}
	return sfd, nil
}

func (e *snapEncoder) encodeLocalBase(ss *snapSocket, lb *localBase) {
	ss.Name = slices.Clone(lb.name)
	ss.Takes = lb.takes
	ss.Flushed, ss.WasResized = lb.flushed, lb.wasResized
	ss.Least = lb.least
	ss.Bound = lb.bound
	ss.Reuse = lb.reuse
	ss.ReusePort = lb.reusePort
	ss.OptShut = lb.optionsWhenShut
}

func (e *snapEncoder) encodeRights(r *rights) snapRights {
	ids := make([]uint32, len(r.files))
	for i, f := range r.files {
		ids[i] = e.fdID(f)
	}
	return snapRights{FDIDs: ids, At: r.at, Size: r.size}
}

func (e *snapEncoder) encodeLocalStream(ss *snapSocket, l *localStream) {
	e.encodeLocalBase(ss, &l.localBase)
	ss.ReceiveLow = l.receiveLow
	ss.StreamBuffers = l.buffers.clone()
	ss.SendMBDelta, ss.SendMBUnknown = l.sendMBDelta, l.sendMBUnknown
	ss.Lone = l.lone
	ss.Listening = l.listening
	ss.Backlog = l.backlog
	for _, p := range l.pending {
		ss.PendingIDs = append(ss.PendingIDs, e.sockID(p))
	}
	ss.Sends = l.sends
	for _, r := range l.rights {
		if r == nil {
			continue
		}
		ss.Rights = append(ss.Rights, e.encodeRights(r))
	}
	ss.PeerCred = slices.Clone(l.peerCred)
	ss.ListenCred = slices.Clone(l.listenCred)
	ss.Defunct = l.defunct
}

func (e *snapEncoder) encodeSocket(s *socket, id uint32) snapSocket {
	ss := snapSocket{
		ID:         id,
		PairID:     e.pairID(s.pair),
		PeerID:     e.sockID(s.peer),
		Data:       slices.Clone(s.data),
		CantSend:   s.cantSend,
		CantRecv:   s.cantReceive,
		Second:     s.second,
		LastPID:    s.lastPID,
		LastUnique: s.lastUnique,
		LastUUID:   s.lastUUID,
		IOOwner:    s.ioOwner,
		Async:      s.async,
		Gone:       s.gone,
		Draining:   s.draining,
		Told:       s.told,
		Privileged: s.privileged, Selecting: s.selecting,
		Restricted: s.restrictions,
	}
	switch pr := s.proto.(type) {
	case *localStream:
		ss.ProtoKind = "localStream"
		e.encodeLocalStream(&ss, pr)
	case *dnsConn:
		ss.ProtoKind = "dnsConn"
		e.encodeLocalStream(&ss, &pr.localStream)
		ss.DNS = toSnapDNSConn(pr)
	case *datagrams:
		ss.ProtoKind = "datagrams"
		e.encodeLocalBase(&ss, &pr.localBase)
		dgs := make([]snapDatagram, len(pr.messages))
		for i, m := range pr.messages {
			dgs[i] = toSnapDatagram(m)
			if m.with != nil {
				r := e.encodeRights(m.with)
				dgs[i].With = &r
			}
		}
		dg := &snapDatagrams{
			Sends:       pr.sends,
			SendTimeout: pr.sendTimeout,
			Messages:    dgs,
			Bytes:       pr.bytes,
			ToID:        e.sockID(pr.to),
			Reset:       pr.reset,
			Closed:      pr.closed,
		}
		for _, f := range pr.from {
			dg.FromIDs = append(dg.FromIDs, e.sockID(f))
		}
		ss.Datagram = dg
	case *tcp:
		ss.ProtoKind = "tcp"
		pending := make([]uint32, len(pr.pending))
		for i, ps := range pr.pending {
			pending[i] = e.sockID(ps)
		}
		ss.TCP = &snapTCP{
			Flow: pr.flow, Anonymous: pr.anonymous, FromAny: pr.fromAny,
			State: pr.state, Listening: pr.listening, Backlog: pr.backlog, PendingIDs: pending,
			Six: pr.six, Only: pr.only, Mapped: pr.mapped, LinkLocal: pr.linkLocal, Lone: pr.lone,
			Hops: pr.hops, Class: pr.class, Hopped: pr.hopped, Stamps: pr.stamps, Service: pr.service,
			Ports: pr.ports, Port: pr.port, Any: pr.any, Far: pr.far, Out: slices.Clone(pr.out),
			Ending: pr.ending, First: pr.first, Ended: pr.ended, Deaf: pr.deaf,
			FinDeaf: pr.finDeaf,
			Urgent:  pr.urgent,
			Linger:  pr.linger, Gives: pr.gives, Tos: pr.tos, Traffic: pr.traffic, Failed: pr.failed, Closed: pr.closed,
			ResetBytes: pr.resetBytes, ProbeNs: e.relTime(pr.probe), Probing: e.m != nil && e.m.tcpProbes[s],
			WaitsNs: e.relTime(pr.waits), Nodelay: pr.nodelay, Ifscope: pr.ifscope, NoGone: pr.noGone, Reuse: pr.reuse, Share: pr.share,
			Alive: pr.alive, Keep: pr.keep, Local: slices.Clone(pr.local), Distant: slices.Clone(pr.distant),
			Beyond:   pr.host != nil && pr.host.s == s,
			Said:     hostSaid(pr.host),
			Patience: pr.patience, NotSentLowat: pr.notSentLowat, NecpUUID: pr.necpUUID, DelegatedPID: pr.delegatedPID,
		}
	case *udp:
		ss.ProtoKind = "udp"
		wait := make([]snapUDPDatagram, len(pr.waiting))
		for i, dg := range pr.waiting {
			wait[i] = toSnapUDPDatagram(dg)
		}
		m4 := make(map[snapIPv4McastKey]bool, len(pr.mcast4))
		for k, v := range pr.mcast4 {
			m4[snapIPv4McastKey{Multi: k.multi, Iface: k.iface}] = v
		}
		m6 := make(map[snapIPv6McastKey]bool, len(pr.mcast6))
		for k, v := range pr.mcast6 {
			m6[snapIPv6McastKey{Addr: k.addr, Ifindex: k.ifindex}] = v
		}
		ss.UDP = &snapUDP{
			Info:    pr.info,
			Tracked: pr.tracked,
			Six:     pr.six, Only: pr.only, Mapped: pr.mapped, Port: pr.port, Any: pr.any, Connected: pr.connected,
			Far: pr.far, FarOlder: pr.farOlder, Waiting: wait, Failed: pr.failed,
			Reuse: pr.reuse, Share: pr.share, NecpUUID: pr.necpUUID, Kept: maps.Clone(pr.kept),
			Mcast4: m4, Mcast6: m6,
			Sends: pr.sends, Takes: pr.takes, Gives: pr.gives,
			Local: slices.Clone(pr.local), Distant: slices.Clone(pr.distant), Ephemeral: pr.ephemeral, Older: pr.older, Sent: pr.sent, Flow: pr.flow,
			NoDefunct: pr.noDefunct,
		}
	case *icmp:
		ss.ProtoKind = "icmp"
		wait := make([]snapICMPDatagram, len(pr.waiting))
		for i, dg := range pr.waiting {
			wait[i] = snapICMPDatagram{
				Data: slices.Clone(dg.data), From: slices.Clone(dg.from),
				Stamp: slices.Clone(dg.stamp), MonoStamp: slices.Clone(dg.monoStamp),
				ContStamp: slices.Clone(dg.contStamp), Beside: slices.Clone(dg.beside),
			}
		}
		ss.ICMP = &snapICMP{
			Six: pr.six, Sends: pr.sends, Takes: pr.takes, Gives: pr.gives,
			Bound: pr.bound, Local: slices.Clone(pr.local), Connected: pr.connected, Distant: slices.Clone(pr.distant),
			Kept: maps.Clone(pr.kept), Filter6: pr.filter6, Waiting: wait, Failed: pr.failed, PGID: pr.pgid,
			Raw: pr.raw, Proto: pr.proto, CksumAt: pr.cksum + 1, Flow: pr.flow, NoDefunct: pr.noDefunct,
		}
	case *kernControl:
		ss.ProtoKind = "kernControl"
		ss.Control = e.encodeKernControl(pr)
	case *routeSock:
		ss.ProtoKind = "route"
		ss.Route = true
		ss.RouteSkip, ss.RouteLost = pr.skipSelf, pr.disconnected
		ss.Family = pr.family
		for _, kdg := range pr.messages {
			ss.Kernel = append(ss.Kernel, toSnapDatagram(kdg))
		}
	case *eventSock:
		ss.ProtoKind = "event"
		ef := pr.eventFilter
		ss.Events = toSnapEventFilter(&ef)
		for _, kdg := range pr.messages {
			ss.Kernel = append(ss.Kernel, toSnapDatagram(kdg))
		}
	}
	return ss
}

func (e *snapEncoder) encodeKernControl(kc *kernControl) *snapKernControl {
	out := &snapKernControl{
		BoundOnly:   kc.boundOnly,
		Nstat:       kc.nstat.clone(),
		ReceiveTime: kc.receiveTime,
		Part:        kc.part,
		Unit:        kc.unit,
		Holds:       kc.holds,
		ManyAgents:  kc.manyAgents,
	}
	for _, ans := range kc.answers {
		out.Answers = append(out.Answers, slices.Clone(ans))
	}
	for _, a := range kc.agents {
		if a == nil {
			continue
		}
		out.Agents = append(out.Agents, toSnapNetAgent(a))
	}
	return out
}

func (e *snapEncoder) encodeSignal(s pendingSignal) snapPendingSignal {
	return snapPendingSignal{
		Sig: s.sig, Code: s.code, Status: s.status, PID: s.pid, UID: s.uid,
		ToTID: e.threadID(s.to), ThreadOnly: s.threadOnly, Addr: s.addr, ExcCode: s.excCode, ESR: s.esr, Fault: s.fault,
	}
}

func (e *snapEncoder) encodeProcess(p *Process, replaced bool) (snapProcess, error) {
	sysBytes, err := encodeAnyGob(p.sysctls)
	if err != nil {
		return snapProcess{}, fmt.Errorf("encode process %s sysctls: %w", p.name, err)
	}
	jobSnap, err := toSnapJob(p.plist)
	if err != nil {
		return snapProcess{}, fmt.Errorf("encode process %s plist: %w", p.name, err)
	}
	var killDelay time.Duration
	if !p.legacyKillAt.IsZero() {
		killDelay = p.legacyKillAt.Sub(p.began)
	}
	sp := snapProcess{
		KillDelay:       killDelay,
		KillSet:         !p.legacyKillAt.IsZero(),
		LegacyStop:      p.legacyStopping,
		ID:              e.procID(p),
		Replaced:        replaced,
		PID:             p.pid,
		UID:             p.uid,
		GID:             p.gid,
		Groups:          slices.Clone(p.groups),
		Listed:          slices.Clone(p.listed),
		Name:            p.name,
		Label:           p.label,
		Cwd:             p.cwd,
		Exe:             slices.Clone(p.exe),
		Path:            p.path,
		ExePath:         p.exePath,
		Identity:        p.identity,
		Entitlements:    p.entitlements,
		EntitleDER:      slices.Clone(p.entitlementsDER),
		Signature:       slices.Clone(p.signature),
		Signed:          p.signed,
		Platform:        p.platform,
		SignedFlags:     p.signedFlags,
		ExtraCSFlags:    p.extraCSFlags,
		PlatformID:      p.platformID,
		SDK:             p.sdk,
		TextOff:         p.textOff,
		Team:            p.team,
		CdHash:          p.cdhash,
		QtnID:           slices.Clone(p.qtnID),
		QtnFlags:        p.qtnFlags,
		CPUMonFatal:     p.cpumonFatal,
		NetworkUUID:     p.networkUUID,
		Responsible:     snapResponsibleToken{UID: p.responsible.uid, GID: p.responsible.gid, PID: p.responsible.pid, Version: p.responsible.version, Unique: p.responsible.unique},
		SandboxRefs:     maps.Clone(p.sandboxRefs),
		SandboxNote:     p.sandboxNote,
		NextSBRef:       p.nextSandboxRef,
		OS:              maps.Clone(p.os),
		Trace:           p.trace,
		Survey:          p.survey,
		VaultPassed:     p.vaultPassed,
		Brk:             p.brk,
		FDs:             map[uint64]uint32{},
		NextPort:        p.nextPort,
		Exited:          p.exited,
		ExitedDone:      p.exitedDone,
		Early:           p.early,
		TaskNameID:      e.portID(p.taskName),
		TaskInspID:      e.portID(p.taskInspect),
		Becoming:        p.becoming,
		Stopped:         p.stopped,
		StopTold:        p.stopTold,
		Continued:       p.continued,
		StopSig:         p.stopSignal,
		PastEnd:         p.pastEnd,
		ControlT:        p.controlt,
		Detached:        p.detached,
		Demanded:        p.demanded,
		SocksTaken:      maps.Clone(p.socketsTaken),
		Plist:           jobSnap,
		Events:          map[string]map[string]*snapXPCDict{},
		BootNames:       maps.Clone(p.bootstrapNames),
		BootDomain:      p.initialDomain,
		Domain:          domainUID(p.domain),
		SysSession:      p.systemSession,
		LoginPrompt:     p.loginPrompt,
		UserSession:     p.userSession,
		StreamsAsk:      maps.Clone(p.streamsAsked),
		EventTokens:     cloneValues(p.eventTokens, maps.Clone),
		EventDirty:      maps.Clone(p.eventDirty),
		Coalitions:      p.coalitions,
		SysAudit:        p.systemAudit,
		AuditAsid:       p.auditAsid,
		AuditMasks:      p.auditMasks,
		ExitCode:        p.exitCode,
		ExitWhole:       p.exitWhole,
		EndSignal:       p.endSignal,
		Crash:           p.crash,
		CrashInfo:       slices.Clone(p.crashInfo),
		ITimerDue:       e.relTime(p.itimer.due),
		ITimerInt:       p.itimer.interval,
		Fault:           p.fault,
		FaultKind:       p.faultKind,
		CheckProt:       p.checkProt,
		Resume:          p.resume,
		CurrentTID:      e.threadID(p.current),
		NextThread:      p.nextThread,
		Yield:           p.yield,
		Waits:           p.waits,
		Semaphores:      maps.Clone(p.semaphores),
		MutexHandoffs:   maps.Clone(p.handoffs),
		ExactMutexes:    !p.oldMutexes,
		Conds:           map[uint64][]snapCondPrepost{},
		CondSequences:   map[uint64][2]uint32{},
		Kqueues:         map[uint64]snapKqueue{},
		RWLocks:         map[uint64]snapRWLock{},
		Names:           map[uint32]snapRight{},
		EventData:       p.eventData,
		Ignored:         maps.Clone(p.ignored),
		Rlimits:         maps.Clone(p.rlimits),
		Cmask:           p.cmask,
		CmaskSet:        p.cmaskSet,
		SFIManaged:      p.sfiManaged,
		Nice:            p.nice,
		DarwinBG:        p.darwinBG,
		DarwinBGExt:     p.darwinBGExt,
		CAClientWork:    p.caClientWork,
		Kind:            p.kind,
		KindUnknown:     p.kindUnknown,
		Managed:         p.managed,
		Role:            p.role,
		Images:          slices.Clone(p.images),
		AppClientID:     e.procID(p.appClient),
		AppInstance:     p.appInstance,
		IOPolicies:      maps.Clone(p.iopolicies),
		ThreadStart:     p.threadStart,
		WQThread:        p.wqThread,
		WQOpen:          p.wqOpen,
		WQPending:       slices.Clone(p.wqPending),
		WQAllowSigmask:  p.wqAllowSigmask,
		PthreadSize:     p.pthreadSize,
		TSDOffset:       p.tsdOffset,
		PortOffset:      p.portOffset,
		DispatchQOffset: p.dispatchQOffset,
		Log:             p.log.last(noteKeep),
		SysctlsGob:      sysBytes,
		Stdout:          p.stdout.String(),
		Stderr:          p.stderr.String(),
		UsageUser:       p.usage.user,
		UsageSys:        p.usage.system,
		TaskEvents:      p.usage.events,
		Wakes:           p.usage.wakes,
		Writes:          p.usage.writes,
		UsageMinor:      p.usage.minor,
		UsageMajor:      p.usage.major,
		UsagePeak:       p.usage.peak,
		InternalPages:   p.internalPages,
		ExternalPages:   p.externalPages,
		ReusablePages:   p.reusablePages,

		TaskDirs:  p.dirs,
		Physical:  p.footprint,
		Charged:   p.charged,
		ExitTicks: p.exitTicks, EndResident: p.endResident, ChildUsage: p.childUsage,
		ChildUsed: snapUsed{
			User: int64(p.childrenUsed.user), System: int64(p.childrenUsed.system),
			Most: p.childrenUsed.most, Minor: p.childrenUsed.minor, Major: p.childrenUsed.major, Waits: p.childrenUsed.waits,
			Signals: p.childrenUsed.signals, Involuntary: p.childrenUsed.involuntary,
		},
		ParentID:   e.procID(p.parent),
		GroupOrder: p.groupOrder,
		PGroup:     p.pgroup,
		Session:    p.session,
		Execed:     p.execed,
		BeganNs:    e.relTime(p.began),
		TaskReadID: e.portID(p.taskRead),
		Policy:     snapTaskPolicy{Suppression: p.policy.suppression, Role: p.policy.role, Base: p.policy.base, Override: p.policy.override},
		TargetTID:  e.threadID(p.target),
		Control:    p.control,
		Dirtying:   uint32(p.dirtying),
		FDRoom:     p.fdRoom,
		Lineage: snapLineage{
			UUID: p.lineage.uuid, Unique: p.lineage.unique, ParentUnique: p.lineage.parentUnique,
			Version: p.lineage.version, ParentVersion: p.lineage.parentVersion,
		},
		TaskID:    e.portID(p.task),
		Started:   p.started,
		Argc:      p.argc,
		PPID:      p.ppid,
		Reaped:    p.reaped,
		StdioID:   e.procID(p.stdio),
		Cloexec:   maps.Clone(p.cloexec),
		Guards:    maps.Clone(p.guards),
		GuardVals: maps.Clone(p.guardVals),
		Special:   map[int32]uint32{},
		ExcPorts:  map[int]snapExcAction{},
		Clofork:   maps.Clone(p.clofork),
		CPU: snapCPUTimes{
			Timers: [2]snapCPUTimer{
				{Left: int64(p.cpu.timers[0].left), Interval: int64(p.cpu.timers[0].interval)},
				{Left: int64(p.cpu.timers[1].left), Interval: int64(p.cpu.timers[1].interval)},
			},
			Limit: p.cpu.limit, Limited: p.cpu.limited, PerThread: true,
			LookedNs: e.relTime(p.cpu.looked), Spun: p.cpu.spun, Counting: p.cpu.counting, UntilNs: e.relTime(p.cpu.until),
		},
		Sugid:     p.sugid,
		Privexec:  p.privexec,
		Others:    toSnapOtherIDs(p.others),
		PageWise:  p.pageWise,
		CacheDir:  p.cacheDir,
		Inodes:    maps.Clone(p.inodes),
		Slide:     p.slide,
		SlideSet:  p.slideSet,
		ImageInfo: p.imageInfo,
	}
	if len(p.along) > 0 {
		sp.Along = slices.Sorted(maps.Keys(p.along))
	}
	for _, ae := range p.aio {
		if ae != nil {
			sp.AIO = append(sp.AIO, snapAIOEntry{ByEvent: ae.byEvent, CB: ae.cb, FD: ae.fd, Err: ae.err, Ret: ae.ret})
		}
	}
	if len(p.appServices) > 0 {
		sp.AppServices = make(map[string]snapService, len(p.appServices))
		for name, sv := range p.appServices {
			if sv != nil {
				sp.AppServices[name] = snapService{ProviderID: e.procID(sv.provider), PortID: e.portID(sv.port), Active: sv.active, Failing: sv.failing}
			}
		}
	}
	for _, ap := range p.appInstances {
		sp.AppInstanceIDs = append(sp.AppInstanceIDs, e.procID(ap))
	}
	if p.raising != nil {
		o := *p.raising
		sp.Raising = &o
	}
	if p.itself != nil {
		sp.Itself = &snapIdentity{
			UID: p.itself.uid, GID: p.itself.gid,
			Groups: slices.Clone(p.itself.groups), Listed: slices.Clone(p.itself.listed),
			Others: toSnapOtherIDs(p.itself.others),
		}
	}
	sp.Extensions = toSnapExtensions(p.extensions)
	sp.Profile = p.profile
	if p.ring != nil {
		sp.Ring = toSnapReclaimRing(p.ring)
	}
	for i := range sp.SigActions {
		sa := p.sigactions[i]
		sp.SigActions[i] = snapSigAction{Handler: sa.handler, Tramp: sa.tramp, Mask: sa.mask, Flags: sa.flags}
	}
	for i := range sp.Attached {
		at := p.attached[i]
		sp.Attached[i] = snapAttachment{At: at.at, ID: at.id, In: at.in}
	}
	for i, rs := range p.restartable {
		_ = i
		sp.Restartable = append(sp.Restartable, snapRestartable{From: rs.from, To: rs.to, Back: rs.back})
	}
	for _, su := range p.semUndo {
		sp.SemUndo = append(sp.SemUndo, snapSemUndo{Set: su.set, By: su.by, Num: su.num})
	}
	if len(p.eventPolls) != 0 {
		sp.EventPolls = make(map[string]snapCarried, len(p.eventPolls))
		for _, stream := range slices.Sorted(maps.Keys(p.eventPolls)) {
			sp.EventPolls[stream] = e.encodeCarried(p.eventPolls[stream])
		}
	}
	for _, stream := range slices.Sorted(maps.Keys(p.eventPorts)) {
		if s := p.eventPorts[stream]; !s.port.dead {
			if sp.EventPorts == nil {
				sp.EventPorts = map[string]snapService{}
			}
			sp.EventPorts[stream] = snapService{PortID: e.portID(s.port), Active: s.active}
		}
	}
	for k, ev := range p.events {
		m2 := map[string]*snapXPCDict{}
		for name, dict := range ev {
			if dict != nil {
				data, xp := xpcEncode(dict)
				ports := make([]uint32, len(xp))
				for i, p := range xp {
					ports[i] = p.name
				}
				m2[name] = &snapXPCDict{Data: data, Ports: ports}
			} else {
				m2[name] = &snapXPCDict{Removed: true}
			}
		}
		sp.Events[k] = m2
	}
	for name, dict := range p.bootstraps {
		if sp.Bootstraps == nil {
			sp.Bootstraps = map[string]*snapXPCDict{}
		}
		data, _ := xpcEncode(dict) // which carries no port (see routineSetBootstrap)
		sp.Bootstraps[name] = &snapXPCDict{Data: data}
	}
	sp.ExecSignals = p.execSignals
	for _, ps := range p.pending {
		sp.Pending = append(sp.Pending, e.encodeSignal(ps))
	}
	for i, c := range p.registered {
		sp.Registered[i] = e.encodeCarried(c)
	}
	for k, v := range p.special {
		sp.Special[k] = e.portID(v.port)
	}
	for k, v := range p.excPorts {
		sp.ExcPorts[k] = snapExcAction{PortID: e.portID(v.port), Behavior: v.behavior, Flavor: v.flavor}
	}
	for path := range p.cachePaths {
		sp.CachePaths = append(sp.CachePaths, path)
	}
	slices.Sort(sp.CachePaths)

	for fdNum, f := range p.fds {
		sp.FDs[fdNum] = e.fdID(f)
	}
	for name, r := range p.names {
		if r == nil {
			continue
		}
		sp.Names[name] = snapRight{
			PortID:       e.portID(r.port),
			Receive:      r.receive,
			Sends:        r.sends,
			Once:         r.once,
			DeadNameID:   e.portID(r.deadName),
			SendPossible: r.sendPossible,
		}
	}
	for kqID, kq := range p.kqueues {
		sp.Kqueues[kqID] = e.encodeProcKqueue(kq)
	}
	for addr, cv := range p.conds {
		if cv == nil {
			continue
		}
		sp.CondSequences[addr] = [2]uint32{cv.lseq, cv.sseq}
		if len(cv.preposts) == 0 {
			continue
		}
		pp := make([]snapCondPrepost, len(cv.preposts))
		for i, cp := range cv.preposts {
			pp[i] = snapCondPrepost{Hi: cp.hi, Rem: cp.rem, Port: cp.port}
		}
		sp.Conds[addr] = pp
	}
	for key, rwl := range p.rwlocks {
		if rwl == nil {
			continue
		}
		srw := snapRWLock{
			LastUnlock:   rwl.lastUnlock,
			LastSeqWord:  rwl.lastSeqWord,
			NextSeqWord:  rwl.nextSeqWord,
			OverlapGuard: rwl.overlapGuard,
			ResetSeen:    rwl.resetSeen,
			Preposts:     rwl.preposts,
			PrepostL:     rwl.prepostL,
			PrepostS:     rwl.prepostS,
		}
		for qi := range rwl.queues {
			for _, w := range rwl.queues[qi] {
				srw.Queues[qi] = append(srw.Queues[qi], snapRWWaiter{Seq: w.seq, TID: e.threadID(w.t)})
			}
		}
		sp.RWLocks[key] = srw
	}

	// Regions & mapped RAM pages.
	for _, r := range p.regions {
		rs := regionSnap{
			NoRead: r.noRead, ReadOnly: r.readOnly, NoRun: r.noRun, Copied: r.copied, Forked: r.forked,
			Start: r.start, End: r.end, Kind: r.kind, SharedID: e.sharedID(r.shared),
			Off: r.off, Name: r.name, Deny: r.deny, Into: r.into, Touched: r.touched, VMID: r.vmID, FileMap: r.fileMap,
			UserWires: r.userWires, Behavior: r.behavior, Inherits: r.inherits, IOKit: r.ioKit, Purgeable: r.purgeable, DebugEmpty: r.debugEmpty, Volatile: r.volatile, Tag: r.tag,
		}
		if r.file != nil {
			rs.FilePath = p.regionFilePath(r)
		}
		if r.mapsFile != (hostFile{}) {
			rs.MapsFile, rs.MapsFileLoc = e.locOf(r.mapsFile)
		}
		if r.data != nil {
			if off, ln, ok := subsliceRange(p.dyld, r.data); ok {
				rs.DataKind, rs.DataOff, rs.DataLen = "dyld", off, ln
			} else if off, ln, ok := subsliceRange(p.exe, r.data); ok {
				rs.DataKind, rs.DataOff, rs.DataLen = "exe", off, ln
			} else {
				rs.DataKind, rs.RawData = "raw", slices.Clone(r.data)
			}
		}
		sp.Regions = append(sp.Regions, rs)
	}

	if p.uc != nil && !p.exited {
		// Flush current thread registers into its ctx before capturing all threads.
		if p.current != nil && p.current.ctx != 0 {
			p.uc.save(p.current.ctx)
		}
		vpns := make([]uint64, 0, len(p.mapped))
		for vpn := range p.mapped {
			vpns = append(vpns, vpn)
		}
		slices.Sort(vpns)
		buf := make([]byte, pageSize)
		for _, vpn := range vpns {
			va := vpn * pageSize
			if commPageData(va) {
				continue // setupCommpage always supplies fresh data on restore
			}
			r := p.findRegion(va)
			if r != nil && r.kind == sharedRegion && r.shared != nil {
				// Re-mapped directly via memMapHost from sharedMemory on restore.
				sp.Pages = append(sp.Pages, snapPageRef{Source: p.mapped[vpn], VPN: vpn, Prot: r.prot(), BlobIdx: -2})
				continue
			}
			var prot uint32 = protAll
			if r != nil {
				prot = p.pageProt(vpn, r.prot())
			}
			if err := p.uc.memReadInto(va, buf); err != nil {
				return snapProcess{}, fmt.Errorf("snapshot read page %#x (%s): %w", va, p.name, err)
			}
			blobIdx := e.pages.add(buf)
			sp.Pages = append(sp.Pages, snapPageRef{Source: p.mapped[vpn], VPN: vpn, Prot: prot, BlobIdx: blobIdx})
		}
	}

	// Threads & contexts.
	for _, th := range p.threads {
		sth := snapThread{
			ID:           e.threadID(th),
			ThreadNum:    th.id,
			User:         th.user,
			System:       th.system,
			Load:         th.load,
			TimerSeen:    th.timerSeen,
			DIT:          th.dit,
			Port:         th.port,
			Name:         th.name,
			Importance:   th.importance,
			SigWait:      th.sigwait,
			SigWaitOut:   th.sigwaitOut,
			Fixed:        th.fixed,
			Constraint:   th.constraint,
			DarwinBG:     th.darwinBG,
			Link:         e.portID(th.link),
			Voucher:      e.portID(th.voucher),
			Work:         e.workInterval(th.work),
			ExcPorts:     map[int]snapExcAction{},
			SelfPortID:   e.portID(th.self),
			ReadPortID:   e.portID(th.read),
			PC:           th.pc,
			TSD:          th.tsd,
			State:        th.state,
			SuspendCount: th.suspendCount,
			Kind:         th.kind,
			Key:          th.key,
			MutexSeq:     th.mutexSeq,
			CondSeq:      th.condSeq,
			UlockAddr:    th.ulockAddr,
			UlockOwner:   th.ulockOwner,
			UlockOp:      th.ulockOp,
			UlockObject:  e.sharedID(th.ulockObject),
			UlockOffset:  th.ulockOffset,
			Order:        th.order,
			DeadlineNs:   e.relTime(th.deadline),
			TimerDelay:   th.timerDelay, Forced: th.forced,
			Late:       toSnapResult(th.late),
			Relaunched: th.relaunched,
			Reply:      th.reply,
			Cwd:        th.cwd,
			SigMask:    th.sigmask,
			BSDControl: th.control.clone(),
			Deaf:       th.deaf,
			Cancel:     th.cancel,
			AltStack:   th.altstack,
			OnStack:    th.onstack,
			Sleeping:   th.sleeping,
			Arg0:       th.arg0,
			Pthread:    th.pthread,
		}
		if th.taken != nil {
			sth.Taken = &snapTakenPlace{UID: th.taken.uid, GID: th.taken.gid, Groups: slices.Clone(th.taken.groups)}
		}
		sth.AMXUsed = th.amxUsed
		sth.AMX = toSnapAMX(th.amx)
		if th.answer != nil {
			a := toSnapResult(*th.answer)
			sth.Answer = &a
		}
		if th.leaving != nil {
			l := *th.leaving
			sth.Leaving = &l
		}
		if th.suspended != nil {
			s := *th.suspended
			sth.Suspended = &s
		}
		sth.Receiving = toSnapMessage(th.receiving)
		if s := th.sending; s != nil {
			sent := e.encodeMachMessage(s.sent)
			sth.Sending = &snapPendingSend{PortID: e.portID(s.port), Call: *toSnapMessage(&s.call), Sent: &sent}
		}
		sth.Waiting4 = toSnapWaiting4(th.waiting4)
		if th.selecting != nil {
			sel := &snapSelecting{Sets: th.selecting.sets, StdinFD: th.selecting.stdinFD}
			for i := range sel.Asked {
				sel.Asked[i] = slices.Clone(th.selecting.asked[i])
			}
			sth.Selecting = sel
		}
		if th.polling != nil {
			pl := &snapPolling{FDs: th.polling.fds, Count: uint64(len(th.polling.entries) / 8), Entries: slices.Clone(th.polling.entries), StdinFD: th.polling.stdinFD, StdinHangupSpent: th.polling.stdinHangupSpent, HasKQ: th.polling.hasKQ}
			pl.Closed = slices.Sorted(maps.Keys(th.polling.closed))
			for _, uq := range th.polling.kqs {
				pl.KQIDs = append(pl.KQIDs, e.kqID(uq))
			}
			for _, w := range th.polling.vnodes {
				hf, loc := e.locOf(w.file)
				pl.Vnodes = append(pl.Vnodes, snapVnodeWatch{File: hf, FileLoc: loc, Path: w.path, Ident: w.ident, Want: w.want, Got: w.got})
			}
			sth.Polling = pl
		}
		if th.kevent != nil {
			sth.Kevent = &snapKeventWait{QID: e.kqID(th.kevent.q), Events: th.kevent.events, Room: th.kevent.room}
		}
		if th.pipeOp != nil {
			po := th.pipeOp
			intos := make([]snapStretch, len(po.into))
			for i, st := range po.into {
				intos[i] = snapStretch{Addr: st.addr, Size: st.size}
			}
			spo := &snapPipeOp{
				SendfileLen: po.sendfileLen, TrailerAt: po.trailerAt,
				FDID: e.fdID(po.f), Into: intos, Room: po.room,
				Data: slices.Clone(po.data), Done: po.done, TimedID: e.threadID(po.timed),
				Had: po.had, Sending: po.sending, Flags: po.flags,
				Accepting: po.accepting, Addr: po.address, Len: po.length, Connecting: po.connecting,
				Opening: po.opening, Number: po.number, Trying: po.trying, Closing: po.closing,
				Setting: slices.Clone(po.setting), From: slices.Clone(po.from), Named: po.named,
				Marks: po.marks, BesideSize: po.besideSize, Message: po.message,
				Beside: slices.Clone(po.beside), Truncated: po.truncated,
			}
			if po.list != nil {
				// recvmsg_x can sleep only before the first record.
				spo.BatchAt, spo.BatchCount = po.list.at, po.list.count
			}
			for _, f := range po.files {
				spo.FileIDs = append(spo.FileIDs, e.fdID(f))
			}
			sth.PipeOp = spo
		}
		if th.rangeWait != nil {
			rw := th.rangeWait
			nhf, loc := e.locOf(rw.id)
			sth.RangeWait = &snapRangeWait{
				ID: nhf, Loc: loc, OwnerPID: rw.owner.pid, OwnerStID: e.statusID(rw.owner.file), OwnerWhole: rw.owner.whole,
				From: rw.from, To: rw.to, Write: rw.write,
				OnPID: rw.on.pid, OnStID: e.statusID(rw.on.file), OnWhole: rw.on.whole,
				Seq: rw.seq, FollowsTID: e.threadID(e.rwThreads[rw.follows]), Woken: rw.woken,
				Opening: rw.opening, Number: rw.number, Cut: rw.cut != nil,
			}
		}
		if th.serving != nil {
			sth.HasServingKQ = true
			sth.ServingKQKey = th.serving.id
		}
		if x := th.exc; x != nil {
			sth.Exc = &snapException{
				Sig: e.encodeSignal(x.sig), ExcType: x.excType, Code: x.code,
				TryTask: x.tryTask, WithState: x.withState, ReqID: x.reqID,
			}
		}
		if th.excFallback != nil {
			s := e.encodeSignal(*th.excFallback)
			sth.ExcFallback = &s
		}
		for k, v := range th.excPorts {
			sth.ExcPorts[k] = snapExcAction{PortID: e.portID(v.port), Behavior: v.behavior, Flavor: v.flavor}
		}
		if p.uc != nil && !p.exited && th.ctx != 0 {
			sth.Regs = readEngineRegs(p.uc, th.ctx)
		}
		sp.Threads = append(sp.Threads, sth)
	}
	return sp, nil
}

func readEngineRegs(uc engine, ctx uintptr) threadRegsSnap {
	var r threadRegsSnap
	for i := range r.X {
		r.X[i] = uc.contextReg(ctx, regX0+i)
	}
	r.X29 = uc.contextReg(ctx, regX29)
	r.LR = uc.contextReg(ctx, regLR)
	r.SP = uc.contextReg(ctx, regSP)
	r.PC = uc.contextReg(ctx, regPC)
	r.NZCV = uc.contextReg(ctx, regNZCV)
	r.TPIDR = uc.contextReg(ctx, regTPIDRRO-1)
	r.TPIDRRO = uc.contextReg(ctx, regTPIDRRO)
	r.FPCR = uc.contextReg(ctx, regFPCR)
	r.FPSR = uc.contextReg(ctx, regFPSR)
	for i := range r.V {
		uc.contextRegBytes(ctx, regV0+i, r.V[i][:])
	}
	return r
}

func writeEngineRegs(uc engine, ctx uintptr, r threadRegsSnap) {
	for i := range r.X {
		uc.setContextReg(ctx, regX0+i, r.X[i])
	}
	uc.setContextReg(ctx, regX29, r.X29)
	uc.setContextReg(ctx, regLR, r.LR)
	uc.setContextReg(ctx, regSP, r.SP)
	uc.setContextReg(ctx, regPC, r.PC)
	uc.setContextReg(ctx, regNZCV, r.NZCV)
	uc.setContextReg(ctx, regTPIDRRO-1, r.TPIDR)
	uc.setContextReg(ctx, regTPIDRRO, r.TPIDRRO)
	uc.setContextReg(ctx, regFPCR, r.FPCR)
	uc.setContextReg(ctx, regFPSR, r.FPSR)
	for i := range r.V {
		uc.setContextRegBytes(ctx, regV0+i, r.V[i][:])
	}
}

func (e *snapEncoder) encodeProcKqueue(kq *kqueue) snapKqueue {
	sk := snapKqueue{
		FSQueue:    e.kqID(kq.fs),
		ID:         kq.id,
		Timers:     map[uint64]snapKqueueTimer{},
		Users:      map[uint64]snapKevent{},
		Signals:    map[snapWatchKey]snapSignalWatch{},
		Ports:      map[snapWatchKey]snapKevent{},
		Pipes:      map[snapPipeWatch]snapKevent{},
		KQs:        map[snapPipeWatch]snapKevent{},
		Vnodes:     map[snapPipeWatch]snapKqueueVnode{},
		Procs:      map[snapWatchKey]snapKevent{},
		ServicerID: e.threadID(kq.servicer),
		Buckets:    map[uint64]uint32{},
		Woken:      maps.Clone(kq.woken),
		OwnerID:    e.threadID(kq.owner),
		Made:       kq.made,
	}
	for k, ev := range kq.users {
		sk.Users[k] = toSnapKevent(ev)
	}
	for b, th := range kq.buckets {
		sk.Buckets[b] = e.threadID(th)
	}
	for wk, ev := range kq.ports {
		sk.Ports[snapWatchKey{Ident: wk.ident, Udata: wk.udata}] = toSnapKevent(ev)
	}
	for pw, ev := range kq.pipes {
		sk.Pipes[snapPipeWatch{Filter: pw.filter, Ident: pw.ident, Udata: pw.udata}] = toSnapKevent(ev)
	}
	for pw, ev := range kq.kqs {
		sk.KQs[snapPipeWatch{Filter: pw.filter, Ident: pw.ident, Udata: pw.udata}] = toSnapKevent(ev)
	}
	for wk, ev := range kq.procs {
		sk.Procs[snapWatchKey{Ident: wk.ident, Udata: wk.udata}] = toSnapKevent(ev)
	}
	for _, ev := range kq.errors {
		sk.Errors = append(sk.Errors, toSnapKevent(ev))
	}
	for _, ev := range kq.ready {
		sk.Ready = append(sk.Ready, toSnapKevent(ev))
	}
	if kq.request != nil {
		req := toSnapKevent(*kq.request)
		sk.Request = &req
	}
	for k, tm := range kq.timers {
		sk.Timers[k] = snapKqueueTimer{Event: toSnapKevent(tm.event), DeadlineNs: e.relTime(tm.deadline), Armed: tm.armed}
	}
	for k, sw := range kq.signals {
		if sw != nil {
			sk.Signals[snapWatchKey{Ident: k.ident, Udata: k.udata}] = snapSignalWatch{
				Event: toSnapKevent(sw.event), Count: sw.count, Disabled: sw.disabled, Deferred: sw.deferred,
			}
		}
	}
	for pw, vs := range kq.vnodes {
		if vs == nil {
			continue
		}
		var sw *snapVnodeWatch
		if vs.watch != nil {
			nhf, loc := e.locOf(vs.watch.file)
			sw = &snapVnodeWatch{File: nhf, FileLoc: loc, Path: vs.watch.path, Ident: vs.watch.ident, Want: vs.watch.want, Got: vs.watch.got}
		}
		sk.Vnodes[snapPipeWatch{Filter: pw.filter, Ident: pw.ident, Udata: pw.udata}] = snapKqueueVnode{
			Event:    toSnapKevent(vs.event),
			Watch:    sw,
			Deferred: vs.deferred,
			Vanished: vs.vanished,
		}
	}
	return sk
}

func (e *snapEncoder) encodeIOEntry(en *ioEntry, id uint32) snapIOEntry {
	children := make([]uint32, len(en.children))
	for i, ch := range en.children {
		children[i] = e.ioEntryID(ch)
	}
	return snapIOEntry{
		ObjID: id, ID: en.id, Name: en.name, Location: en.location,
		PlaceholderLocation: en.placeholderLocation, Properties: encodeIOProps(en.properties), Loaded: encodeIOProps(en.loaded), ChildIDs: children,
		ParentID: e.ioEntryID(en.parent), Root: en.root, KernelOnly: en.kernelOnly,
		PortID: e.portID(en.port), IterRefs: en.iterRefs,
	}
}

func encodeIOProps(props []ioProperty) []snapIOProp {
	out := make([]snapIOProp, len(props))
	for i, pr := range props {
		out[i] = snapIOProp{Name: pr.name, Value: slices.Clone(pr.value), Text: pr.text}
	}
	return out
}

func decodeIOProps(props []snapIOProp) []ioProperty {
	out := make([]ioProperty, len(props))
	for i, pr := range props {
		out[i] = ioProperty{name: pr.Name, value: slices.Clone(pr.Value), text: pr.Text}
	}
	return out
}

func (e *snapEncoder) encodeSysVShm() snapSysvShm {
	out := snapSysvShm{LastFree: e.m.shm.lastFree, Used: e.m.shm.used, Committed: e.m.shm.committed}
	for i, sg := range e.m.shm.segments {
		out.Segments[i] = snapSegment{
			Mode: sg.mode, Seq: sg.seq, Key: sg.key, UID: sg.uid, GID: sg.gid, CUID: sg.cuid, CGID: sg.cgid,
			Size: sg.size, LPID: sg.lpid, CPID: sg.cpid, Places: sg.places, ATime: sg.atime, DTime: sg.dtime, CTime: sg.ctime,
			MemoryID: e.sharedID(sg.memory),
		}
	}
	return out
}

func (e *snapEncoder) encodeSysVSem() snapSysvSem {
	out := snapSysvSem{Total: e.m.sem.total, CapMni: e.m.sem.capMni, CapMns: e.m.sem.capMns, CapMnu: e.m.sem.capMnu}
	for _, s := range e.m.sem.sets {
		sems := make([]snapSemaphore, len(s.sems))
		for i, sm := range s.sems {
			sems[i] = snapSemaphore{Value: sm.value, PID: sm.pid}
		}
		ss := snapSemSet{
			Mode: s.mode, Seq: s.seq, Key: s.key, UID: s.uid, GID: s.gid, CUID: s.cuid, CGID: s.cgid,
			Sems: sems, OTime: s.otime, CTime: s.ctime,
		}
		for _, w := range s.waiters {
			ops := make([]snapSemDone, len(w.ops))
			for i, op := range w.ops {
				ops[i] = snapSemDone{Num: op.num, By: op.by, Flags: op.flags}
			}
			ss.Waiters = append(ss.Waiters, snapSemWaiter{
				ProcID: e.procID(w.p), TID: e.threadID(w.t), ID: w.id, Ops: ops,
				On: w.on, None: w.none, Trying: w.trying, Order: w.order,
			})
		}
		out.Sets = append(out.Sets, ss)
	}
	return out
}

func (e *snapEncoder) encodeSysVMsg() snapSysvMsg {
	out := snapSysvMsg{Headers: e.m.msg.headers, Segments: e.m.msg.segments}
	waiterIdx := map[*msgWaiter]int{}
	for i, w := range e.m.msg.waiters {
		waiterIdx[w] = i
		out.Waiters = append(out.Waiters, snapMsgWaiter{
			ProcID: e.procID(w.p), TID: e.threadID(w.t), Order: w.order, ID: w.id,
			Send: w.send, At: w.at, Size: w.size, Kind: w.kind, Flags: w.flags,
			ForRoom: w.forRoom, Woken: w.woken,
		})
	}
	for i, q := range e.m.msg.queues {
		idx := -1
		if q.owner != nil {
			if j, ok := waiterIdx[q.owner]; ok {
				idx = j
			}
		}
		msgs := make([]snapQueued, len(q.messages))
		for j, m := range q.messages {
			msgs[j] = snapQueued{Kind: m.kind, Data: slices.Clone(m.data)}
		}
		out.Queues[i] = snapMsgQueue{
			Mode: q.mode, Seq: q.seq, Key: q.key, UID: q.uid, GID: q.gid, CUID: q.cuid, CGID: q.cgid,
			Messages: msgs, Bytes: q.bytes, Room: q.room, LSPID: q.lspid, LRPID: q.lrpid,
			STime: q.stime, RTime: q.rtime, CTime: q.ctime, OwnerIdx: idx,
		}
	}
	return out
}

func (e *snapEncoder) encodeSpans() []snapSpan {
	out := make([]snapSpan, len(e.spanIDs))
	for sp, id := range e.spanIDs {
		out[id-1] = snapSpan{ID: id, SharedID: e.sharedID(sp.of), Off: sp.off, Size: sp.size, MaxProt: sp.maxProt}
	}
	return out
}

// POSIX shm can be much larger than the pages touched. Its faults
// record object offsets even after unmapping. Drivers may also write
// directly to backing memory, so scan the whole object with a kext host.
func (e *snapEncoder) sharedPages(s *sharedMemory) []snapStoreChunk {
	if s.shmName == "" || s.references == nil || e.m.kext != nil {
		return nonZeroPages(s.data)
	}
	var out []snapStoreChunk
	for page := range s.references {
		off := page * pageSize
		data := s.data[off : off+pageSize]
		if !isAllZero(data) {
			out = append(out, snapStoreChunk{Off: off, Data: slices.Clone(data)})
		}
	}
	return out
}

func (e *snapEncoder) encodeShareds() []snapShared {
	out := make([]snapShared, len(e.sharedIDs))
	for s, id := range e.sharedIDs {
		out[id-1] = snapShared{VMID: s.vmID, ID: id, Size: uint64(len(s.data)), Pages: e.sharedPages(s), Refs: s.refs, Mode: s.mode, UID: s.uid, GID: s.gid, Sized: s.sized, ShmName: s.shmName}
		out[id-1].Reusable = maps.Clone(s.reusable)
		if s.references != nil {
			out[id-1].TrackReferences = true
			out[id-1].References = maps.Clone(s.references)
		}
		if o := s.owner; o != nil {
			sh := &out[id-1]
			sh.NamedEntry = true
			sh.OwnerID, sh.LedgerTag, sh.Volatility = e.procID(o.task), o.tag, o.state
			sh.Excluded, sh.Purgeable, sh.DebugEmpty = o.excluded, o.purgeable, o.debug
			sh.Resident = maps.Clone(o.pages)
		}
	}
	return out
}

func (e *snapEncoder) encodeStatuses() []snapStatus {
	out := make([]snapStatus, len(e.statusIDs))
	for st, id := range e.statusIDs {
		out[id-1] = snapStatus{ID: id, ConfinedPID: st.confinedPID, Flags: st.flags, Descriptors: st.descriptors, ShmAddr: st.shmAddr, At: st.at, Seeks: st.seeks, Written: st.written, Locked: st.locked, OpenEvt: st.openEvt}
	}
	return out
}

// toSnapACL is a copy of an access list as a snapshot keeps it, or nil of none.
func toSnapACL(a *acl) *snapACL {
	if a == nil {
		return nil
	}
	out := &snapACL{Flags: a.flags, Entries: make([][]byte, len(a.entries))}
	for i, ent := range a.entries {
		out.Entries[i] = slices.Clone(ent)
	}
	return out
}

// acl is a copy of the access list a snapshot kept, or nil of none.
func (s *snapACL) acl() *acl {
	if s == nil {
		return nil
	}
	out := &acl{flags: s.Flags, entries: make([][]byte, len(s.Entries))}
	for i, ent := range s.Entries {
		out.entries[i] = slices.Clone(ent)
	}
	return out
}

func (e *snapEncoder) encodePipes() []snapPipe {
	out := make([]snapPipe, len(e.pipeIDs))
	for pp, id := range e.pipeIDs {
		nhf, loc := e.locOf(pp.named)
		out[id-1] = snapPipe{
			Owner: pp.owner, Async: pp.async,
			ID: id, SysID: pp.id, Data: slices.Clone(pp.data), Size: pp.size, Alloc: pp.alloc, Readers: pp.readers, Writers: pp.writers,
			MadeNs: e.relTime(pp.made), WritNs: e.relTime(pp.written), ReadNs: e.relTime(pp.read), Changes: pp.changes,
			Detached:      slices.Clone(pp.detached),
			DetachedAttrs: cloneValues(pp.detachedAttrs, slices.Clone[[]byte]),
			DetachedACL:   toSnapACL(pp.detachedACL),
			FIFO:          pp.fifo, Named: nhf, NameLoc: loc, Mode: pp.mode, Path: pp.path, Ended: pp.ended, OpenEvt: pp.openEvt,
		}
	}
	return out
}

func (e *snapEncoder) encodeSocketPairs() []snapSocketPair {
	out := make([]snapSocketPair, len(e.pairIDs))
	for sp, id := range e.pairIDs {
		out[id-1] = snapSocketPair{ID: id, SysID: sp.id, Changes: sp.changes}
	}
	return out
}

func (e *snapEncoder) encodeUserKqueues() []snapUserKqueue {
	out := make([]snapUserKqueue, len(e.kqIDs))
	for kq, id := range e.kqIDs {
		notes := make([]snapKnote, len(kq.notes))
		for i, kn := range kq.notes {
			var sv *snapVnodeWatch
			if kn.vnode != nil {
				nhf, loc := e.locOf(kn.vnode.file)
				sv = &snapVnodeWatch{File: nhf, FileLoc: loc, Path: kn.vnode.path, Ident: kn.vnode.ident, Want: kn.vnode.want, Got: kn.vnode.got, Dispatched: kn.vnode.dispatched}
			}
			notes[i] = snapKnote{
				Event: toSnapKevent(kn.event), Flags: kn.flags, Disabled: kn.disabled, Deferred: kn.deferred, Last: kn.last, Active: kn.active,
				DeadlineNs: e.relTime(kn.deadline), Period: kn.period, Once: kn.once, Seen: kn.seen, Fresh: kn.fresh, Never: kn.never,
				Signals: kn.signals, FSEvents: kn.fsEvents, ProcEvents: kn.procEvents, Vnode: sv, PortID: e.portID(kn.port),
				Vanish: kn.vanish, Vanished: kn.vanished,
			}
		}
		out[id-1] = snapUserKqueue{ID: id, EventSize: kq.eventSize, Notes: notes, Changes: kq.changes}
	}
	return out
}

func (e *snapEncoder) encodeNamedSems() []snapNamedSem {
	out := make([]snapNamedSem, len(e.semIDs))
	for s, id := range e.semIDs {
		ws := make([]snapNamedWaiter, len(s.waiters))
		for i, w := range s.waiters {
			ws[i] = snapNamedWaiter{ProcID: e.procID(w.p), TID: e.threadID(w.t), Order: w.order}
		}
		out[id-1] = snapNamedSem{Name: s.name, ObjID: id, ID: s.id, Value: s.value, Mode: s.mode, UID: s.uid, GID: s.gid, Waiters: ws}
	}
	return out
}

func (e *snapEncoder) encodeTerminals() []snapTerminal {
	out := make([]snapTerminal, len(e.ttyIDs))
	for t, id := range e.ttyIDs {
		lines := make([]snapTypedLine, len(t.lines))
		for i, l := range t.lines {
			lines[i] = snapTypedLine{Size: l.size, End: l.end}
		}
		out[id-1] = snapTerminal{
			ObjID: id, ID: t.id, Number: t.number, Input: t.input, Output: t.output, Control: t.control, Local: t.local,
			Chars: t.characters, InSpeed: t.inSpeed, OutSpeed: t.outSpeed, Size: t.size,
			Column: t.column, LineColumn: t.lineColumn, Erasing: t.erasing, Quoted: maps.Clone(t.quoted),
			Line: slices.Clone(t.line), Echoed: t.echoed, Literal: t.literal, Typed: slices.Clone(t.typed),
			Lines: lines, Shown: slices.Clone(t.shown),
			Async: t.async, Session: t.session, Front: t.front, Revoked: t.revoked, Pinned: t.pinned,
			Firsts: t.firsts, Seconds: t.seconds, Was: t.was, Granted: t.granted, Owner: t.owner, Unlocked: t.unlocked,
			UntilNs: e.relTime(t.until), Changes: t.changes,
		}
	}
	return out
}

func (e *snapEncoder) encodeFSEWatchers() []snapFSEWatcher {
	out := make([]snapFSEWatcher, len(e.fseIDs))
	for w, id := range e.fseIDs {
		var rd *snapFSEReader
		if w.reader != nil {
			rd = &snapFSEReader{
				ProcID: e.procID(w.reader.p), TID: e.threadID(w.reader.t), Order: w.reader.order,
				Buf: w.reader.buf, Room: w.reader.room,
			}
		}
		qs := make([]*snapFSEvent, len(w.queue))
		for i, ev := range w.queue {
			qs[i] = toSnapFSEvent(ev)
		}
		out[id-1] = snapFSEWatcher{
			ID: id, Want: slices.Clone(w.want), Depth: w.depth, Queue: qs,
			Dropped: w.dropped, Compact: w.compact, Entitled: w.entitled, Skip: slices.Clone(w.skip), Latest: w.latest, Reader: rd,
		}
	}
	return out
}

// ---- Disk Serialization ----

// Save writes s (state metadata, deduplicated page slab, and CoW-cloned base mount trees)
// atomically/cleanly to dir on disk.
func (s *Snapshot) Save(dir string) error {
	if s.state.Magic != snapshotMagic {
		return errors.New("invalid snapshot")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	mountsOut := filepath.Join(dir, "mounts")
	if err := os.RemoveAll(mountsOut); err != nil {
		return err
	}
	if err := os.MkdirAll(mountsOut, 0o755); err != nil {
		return err
	}

	// Clone each mount tree, keeping the old→new inode map for the filled record.
	remap := map[hostFile]hostFile{}
	for i := range s.state.Mounts {
		sm := &s.state.Mounts[i]
		if slices.ContainsFunc(s.state.Mounts, func(o snapMount) bool { return strings.HasPrefix(sm.SubDir, o.SubDir+"/") }) {
			continue // in the copy of the mount it is beneath
		}
		mRemap, err := cloneMountTree(filepath.Join(s.mountsDir, sm.SubDir), filepath.Join(mountsOut, sm.SubDir))
		if err != nil {
			return fmt.Errorf("save snapshot mount %s: %w", sm.Guest, err)
		}
		maps.Copy(remap, mRemap)
	}
	if s.state.MountsData {
		if err := rewriteFilledRecord(filepath.Join(s.mountsDir, "filled"), filepath.Join(mountsOut, "filled"), remap); err != nil {
			return fmt.Errorf("save snapshot filled record: %w", err)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "pages.bin"), s.pageData, 0o600); err != nil {
		return err
	}
	var stateBuf bytes.Buffer
	if err := gob.NewEncoder(&stateBuf).Encode(s.state); err != nil {
		if path := nilElement(reflect.ValueOf(s.state), "state"); path != "" {
			return fmt.Errorf("encode snapshot state: %w (at %s)", err, path)
		}
		return fmt.Errorf("encode snapshot state: %w", err)
	}
	return os.WriteFile(filepath.Join(dir, "state.gob"), stateBuf.Bytes(), 0o600)
}

// LoadSnapshot reads a saved snapshot directory from disk, memory-mapping pages.bin when non-empty.
func LoadSnapshot(dir string) (*Snapshot, error) {
	stateBytes, err := os.ReadFile(filepath.Join(dir, "state.gob"))
	if err != nil {
		return nil, err
	}
	var st snapshotMachine
	if err := gob.NewDecoder(bytes.NewReader(stateBytes)).Decode(&st); err != nil {
		return nil, fmt.Errorf("decode snapshot state: %w", err)
	}
	if st.Magic != snapshotMagic {
		return nil, fmt.Errorf("unsupported snapshot magic %q", st.Magic)
	}
	if st.BootIdentity.Session == "" {
		st.BootIdentity = legacyBootIdentity()
	}

	var (
		pageData   []byte
		mmapBacked bool
	)
	pf, err := os.Open(filepath.Join(dir, "pages.bin"))
	if err != nil {
		return nil, err
	}
	info, err := pf.Stat()
	if err != nil {
		pf.Close()
		return nil, err
	}
	if info.Size() > 0 {
		pageData, err = syscall.Mmap(int(pf.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_PRIVATE)
		pf.Close()
		if err != nil {
			return nil, fmt.Errorf("mmap snapshot pages.bin: %w", err)
		}
		mmapBacked = true
	} else {
		pf.Close()
	}

	return &Snapshot{
		state:      st,
		pageData:   pageData,
		mmapBacked: mmapBacked,
		mountsDir:  filepath.Join(dir, "mounts"),
	}, nil
}

// ---- Restore / Instantiate ----

type snapDecoder struct {
	agentUnits map[uint32]*kernControl // one per unit, shared by the socket and agent registry
	frames     map[int32]uint64        // the frames of saved pages that processes may not write, by their data (BlobIdx), held while decoding (see vmNewFrame)
	beyond     []*socket               // the guest's ends of connections beyond the machine, reset once restored
	snap       *Snapshot
	m          *Machine
	cfg        SnapshotRunConfig
	now        time.Time
	procs      map[uint32]*Process
	threads    map[uint32]*thread
	ports      map[uint32]*port
	works      map[uint64]*workInterval
	shareds    map[uint32]*sharedMemory
	spans      map[uint32]*span
	fds        map[uint32]fd
	fdOwners   map[fd]int
	statuses   map[uint32]*status
	pipes      map[uint32]*pipe
	pairs      map[uint32]*socketPair
	sockets    map[uint32]*socket
	kqs        map[uint32]*userKqueue
	sems       map[uint32]*namedSemaphore
	ttys       map[uint32]*terminal
	fses       map[uint32]*fseWatcher
	ioEntries  map[uint32]*ioEntry
	baseRemap  map[hostFile]hostFile
	unlinked   *os.Root
	reopened   map[uint32]int
	ownedDirs  []string
	hostFDOpen []func() error
}

// stdinFD is what a wait for standard input is for in this process: the host's descriptor for it
// was another where the snapshot was saved. -1 is a wait for none.
func (d *snapDecoder) stdinFD(saved int) int {
	if saved < 0 {
		return saved
	}
	return d.m.stdinFile().host
}

func (d *snapDecoder) absTime(relNs int64) time.Time {
	if relNs == noSnapTime {
		return time.Time{}
	}
	return d.now.Add(time.Duration(relNs))
}

func (d *snapDecoder) proc(id uint32) *Process { return d.procs[id] } // 0 is never an id

// userDomain is another user's domain as restored, made empty when first named: by a process of
// it or by the machine's state, whichever comes first.
func (d *snapDecoder) userDomain(uid uint32) *userDomain {
	m := d.m
	if m.userDomains[uid] == nil {
		if m.userDomains == nil {
			m.userDomains = map[uint32]*userDomain{}
		}
		m.userDomains[uid] = &userDomain{uid: uid, services: map[string]*service{}, asked: map[string]bool{}}
	}
	return m.userDomains[uid]
}

// snapUserDomain is another user's domain of launchd's (see userDomain).
type snapUserDomain struct {
	Audit    uint32
	Services map[string]snapService
	Asked    map[string]bool
}

func domainUID(d *userDomain) uint32 {
	if d == nil {
		return 0
	}
	return d.uid
}

// workInterval is a saved work interval as it is saved by whatever holds it.
func (e *snapEncoder) workInterval(w *workInterval) *snapWorkInterval {
	if w == nil {
		return nil
	}
	return &snapWorkInterval{ID: w.id, Flags: w.flags, Creator: e.procID(w.creator), Joined: w.joined, Named: w.named, Waiting: w.waiting}
}

// workInterval is the one work interval that everything saved with its number held.
func (d *snapDecoder) workInterval(s *snapWorkInterval) *workInterval {
	if s == nil {
		return nil
	}
	w := d.works[s.ID]
	if w == nil {
		w = &workInterval{id: s.ID, flags: s.Flags, creator: d.proc(s.Creator), joined: s.Joined, named: s.Named, waiting: s.Waiting}
		d.works[s.ID] = w
	}
	return w
}

func (d *snapDecoder) thread(id uint32) *thread { return d.threads[id] } // 0 is never an id

func (d *snapDecoder) port(id uint32) *port { return d.ports[id] } // 0 is never an id

func (d *snapDecoder) shared(id uint32) *sharedMemory { return d.shareds[id] } // 0 is never an id

// service is a saved service of launchd's domains (see snapEncoder.service).
func (d *snapDecoder) service(svc snapService) *service {
	return &service{
		provider: d.proc(svc.ProviderID), demanded: svc.Demanded, first: svc.First, port: d.port(svc.PortID),
		holder: d.proc(svc.HolderID), noPort: svc.NoPort, given: svc.Given, active: svc.Active, hidden: svc.Hidden,
		quiet: svc.Quiet,
	}
}

func (d *snapDecoder) remapHF(orig snapHostFile, loc hostFileLoc) hostFile {
	ohf := fromSnapHostFile(orig)
	if nid, ok := d.baseRemap[ohf]; ok {
		return nid
	}
	if !loc.Unresolved && loc.MountIdx >= 0 && loc.MountIdx < len(d.m.mounts) {
		mt := &d.m.mounts[loc.MountIdx]
		var st syscall.Stat_t
		if mt.statRaw(loc.Rel, false, &st) == nil {
			nid := hostFileOf(&st)
			d.baseRemap[ohf] = nid
			return nid
		}
	}
	return ohf
}

// Instantiate creates a runnable Machine initialized from s using isolated CoW overlays for
// data/mounts and fresh CPU/memory instances across the requested execution backend.
func (s *Snapshot) Instantiate(cfg SnapshotRunConfig) (m *Machine, err error) {
	if cfg.RestoreDisk != nil {
		return nil, errRestoreDiskSnapshot
	}
	if s.state.Magic != snapshotMagic {
		return nil, errors.New("invalid snapshot")
	}
	if cfg.Identity != nil {
		if err := s.takesIdentity(); err != nil {
			return nil, err
		}
	}
	if cfg.Cache != nil && s.state.CacheUUID != ([16]byte{}) && cfg.Cache.UUID != s.state.CacheUUID {
		return nil, fmt.Errorf("snapshot cache UUID %x does not match open cache %x", s.state.CacheUUID, cfg.Cache.UUID)
	}
	// Reject legacy waiters before allocating. Untyped ulocks lack the
	// wake operation and owner. Old blocked sends lack the rights and
	// out-of-line data that should already have been taken from the task.
	for i := range s.state.Procs {
		ps := &s.state.Procs[i]
		for j := range ps.Threads {
			t := &ps.Threads[j]
			if t.Sending != nil && t.Sending.Sent == nil {
				return nil, fmt.Errorf("snapshot process %d thread %d: pending Mach send predates message copy-in", ps.PID, t.ThreadNum)
			}
			if t.UlockAddr != 0 && t.UlockOp == 0 {
				return nil, fmt.Errorf("snapshot process %d thread %d: missing ulock operation at %#x", ps.PID, t.ThreadNum, t.UlockAddr)
			}
		}
	}
	backend, cpus, err := machineBackend(cfg.Config)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	clk := newClock()
	clk.boot = now.Add(-time.Duration(s.state.ClockElapNs))

	var ownedDirs []string
	cleanupOwned := true
	defer func() {
		if cleanupOwned {
			removeAll(ownedDirs)
		}
	}()

	// Prepare writable overlay mounts layered over immutable s.mountsDir/<subDir>.
	mountsSpec, mountOwned, relocated, err := s.prepareInstantiateMounts(cfg)
	ownedDirs = append(ownedDirs, mountOwned...)
	if err != nil {
		return nil, err
	}
	mounts, err := openMounts(mountsSpec)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cleanupOwned {
			closeMounts(mounts)
		}
	}()

	dyld := cfg.Dyld
	if dyld == nil {
		dyld = s.state.Dyld
	} else if len(dyld) > 0 {
		var cacheName string
		if cfg.Cache != nil {
			cacheName = cfg.Cache.Name
		}
		if dyld, err = thinDyld(dyld, cacheName); err != nil {
			return nil, err
		}
	}
	osMap := cfg.OS
	if osMap == nil {
		osMap = s.state.OS
	}
	identity := cfg.Identity
	if identity == nil && s.state.Identity != nil {
		id := *s.state.Identity
		identity = &id
	}
	mCfg := cfg.Config
	mCfg.CPUs = cpus
	mCfg.Identity = identity
	mCfg.CacheDir = cmp.Or(cfg.CacheDir, s.state.CacheDir)
	mCfg.Dyld = dyld
	mCfg.OS = osMap
	mCfg.Data, mCfg.DataBase, mCfg.SkipSettle = "", "", false // the mounts above are the data; settling is skipSettle below

	if err := CheckTraceConfig(mCfg.TraceFilter); err != nil {
		return nil, err
	}
	sw, err := newStopWatch(mCfg.Stop)
	if err != nil {
		return nil, err
	}
	m = &Machine{
		cfg:                  mCfg,
		cpus:                 cpus,
		backend:              backend,
		user:                 fromSnapUser(s.state.User),
		dyld:                 dyld,
		mounts:               mounts,
		traceState:           newTraceState(mCfg.Trace, mCfg.TraceFilter),
		stopWatch:            sw,
		services:             map[string]*service{},
		userServices:         map[string]*service{},
		asked:                cloneMapOrNew(s.state.Asked),
		askedOfUser:          cloneMapOrNew(s.state.AskedOfUser),
		named:                map[string]*sharedMemory{},
		xattrs:               map[hostFile]map[string][]byte{},
		owners:               map[hostFile]Owner{},
		said:                 map[hostFile]uint16{},
		flags:                map[hostFile]uint32{},
		classes:              map[hostFile]int8{},
		acls:                 map[hostFile]*acl{},
		caches:               s.state.Caches,
		fifos:                map[hostFile]bool{},
		sockets:              map[hostFile]*socket{},
		fifoPipes:            map[hostFile]*pipe{},
		clock:                clk,
		coalitions:           s.state.Coalitions,
		nfsExports:           slices.Clone(s.state.NFSExports),
		bootIdentity:         s.state.BootIdentity,
		necpIDKey:            s.state.NecpIDKey,
		workIntervals:        s.state.WorkIntervals,
		coalitionsHeld:       maps.Clone(s.state.CoalitionsHeld),
		auditSessions:        map[uint32]*auditInfo{},
		auditNext:            s.state.AuditNext,
		loginAudit:           s.state.LoginAudit,
		auditPorts:           map[uint32]*port{},
		jobHandles:           map[*Process]xpcUUIDValue{},
		jobMonitors:          map[*Process][]*port{},
		marks:                cloneValues(s.state.Marks, maps.Clone),
		default6:             s.state.Default6,
		interfaceOrder:       slices.Clone(s.state.InterfaceOrder),
		profiles:             slices.Clone(s.state.Profiles),
		profilesErr:          errFromText(s.state.ProfilesErr),
		sandboxSetClassCall:  s.state.SetClassCall,
		sandboxSetClassDone:  s.state.SetClassDone,
		sandboxBastionCall:   s.state.BastionCall,
		sandboxBastionDone:   s.state.BastionDone,
		protectedVolumeCalls: s.state.ProtVolCalls,
		protectedVolumeDone:  s.state.ProtVolDone,
		bastion:              slices.Clone(s.state.Bastion),
		classMapErr:          errFromText(s.state.ClassMapErr),
		classMapRead:         s.state.ClassMapRead,
		classNumbers:         maps.Clone(s.state.ClassNums),
		socketEnv:            maps.Clone(s.state.SocketEnv),
		socketsLoaded:        s.state.SocketsLoaded,
		matchLoaded:          s.state.MatchLoaded,
		overrides:            s.state.Overrides.clone(),
		loadedStarted:        s.state.LoadedStarted,
		pathsLoaded:          s.state.PathsLoaded,
		jobSockets:           map[string]map[string][]*socketFD{},
		socketJobs:           map[*socket]*SocketJob{},
		tcpPorts:             map[uint16]*tcpPort{},
		tcpListeners:         map[tcpSlot]*socket{},
		tcpTried6:            s.state.TCPTried6,
		tcpMade6:             s.state.TCPMade6,
		tcpTried:             s.state.TCPTried,
		tcpMade:              s.state.TCPMade,
		udpPorts:             map[uint16][]*socket{},
		udpGeneration:        s.state.UDPGeneration,
		udpLast:              s.state.UDPLast,
		tcpLast:              s.state.TCPLast,
		tcpSecret:            s.state.TCPSecret,
		tcpLow:               s.state.TCPLow,
		udpLow:               s.state.UDPLow,
		vnodeWatched:         s.state.VnodeWatched,
		fileWatched:          s.state.FileWatched,
		stdinWatched:         true, // not kept: a restored machine looks
		fileChanges:          map[hostFile]uint64{},
		semaphores:           map[string]*namedSemaphore{},
		sessionTerminals:     map[uint32]*terminal{},
		version:              s.state.Version,
		versionErr:           errFromText(s.state.VersionErr),
		uuid:                 slices.Clone(s.state.UUID),
		uuidErr:              errFromText(s.state.UUIDErr),
		logStrings:           slices.Clone(s.state.LogStrings),
		logStringsErr:        errFromText(s.state.LogStringsErr),
		cpuType:              s.state.CPUType,
		cpuSubtype:           s.state.CPUSubtype,
		cpuRead:              s.state.CPURead,
		cpuErr:               errFromText(s.state.CPUErr),
		layout:               slices.Clone(s.state.Layout),
		layoutErr:            errFromText(s.state.LayoutErr),
		powerFlags:           maps.Clone(s.state.PowerFlags),
		queuedSleepUUID:      s.state.QueuedSleepUUID,
		zoneOffset:           s.state.ZoneOffset,
		powerAggressiveness:  maps.Clone(s.state.PowerAggr),
		powerUserAssertions:  s.state.PowerAssert,
		powerClamshellState:  s.state.PowerClamshell,
		logins:               maps.Clone(s.state.Logins),
		resolver:             s.state.Resolver,
		multicastRoute:       s.state.MulticastRoute,
		eventID:              s.state.EventID,
		nextEventToken:       s.state.NextEventToken,
		vmObjectID:           s.state.VMObjectID,
		pipes:                s.state.PipeCounter,
		seen:                 map[fileID]string{},
		lockNames:            maps.Clone(s.state.LockNames),
		systemWritten:        s.state.SystemWritten,
		devTimes:             rebasedDevTimes(s.state.DevTimes, clk.reportedBoot().UnixNano()),
		lockSeq:              s.state.LockSeq,
		uniques:              s.state.Uniques,
		versions:             s.state.Versions,
		started:              s.state.Started,
		jobStarts:            maps.Clone(s.state.JobStarts),
		userSessions:         maps.Clone(s.state.UserSessions),
		ioLastID:             s.state.IOLastID,
		ioPowerID:            s.state.IOPowerID,
		ioPowerIterRefs:      s.state.IOPowerIter,
		ioPowerConns:         s.state.IOPowerConn,
		identityBlob:         slices.Clone(s.state.IdentityBlob),
		ioKextIDs:            maps.Clone(s.state.IOKextIDs),
		ioKextIterRefs:       maps.Clone(s.state.IOKextIter),
		ioKextConns:          maps.Clone(s.state.IOKextConn),
		ioDriverIDs:          slices.Clone(s.state.IODriverIDs),
		ioDriverIterRefs:     slices.Clone(s.state.IODriverIter),
		ioDriverConns:        slices.Clone(s.state.IODriverConn),
		hasMain:              s.state.HasMain,
		warming:              false,
		skipSettle:           cfg.SkipSettle,
		ownedDirs:            ownedDirs,
	}
	if err := m.openStdin(mCfg.Stdin); err != nil {
		return nil, err
	}
	made := m
	defer func() {
		if cleanupOwned {
			made.closeStdin()
		}
	}()
	if m.necpIDKey == [32]byte{} { // snapshots predating signed NECP IDs
		m.initNecpIDKey()
	}
	if s.state.DiagnosticPtrSet {
		v := s.state.DiagnosticVal
		m.diagnostic = &v
	}
	m.sfi = s.state.SFI
	m.launchdCPU = s.state.LaunchdCPU
	m.launchdNice = s.state.LaunchdNice
	if s.state.LaunchdUUID != nil {
		u := *s.state.LaunchdUUID
		m.launchdUUID = &u
	}
	if s.state.LaunchdPlat != nil {
		v := *s.state.LaunchdPlat
		m.launchdPlatform = &v
	}
	if len(s.state.PowerSettingsGob) > 0 {
		settings, err := decodeAnyGob(s.state.PowerSettingsGob)
		if err != nil {
			return nil, fmt.Errorf("decode snapshot power settings: %w", err)
		}
		m.powerSettings, _ = settings.(map[string]any)
	}
	if len(s.state.ResourcesGob) > 0 {
		res, err := decodeAnyGob(s.state.ResourcesGob)
		if err != nil {
			return nil, fmt.Errorf("decode snapshot resources: %w", err)
		}
		m.resources, _ = res.(map[string]any)
	}
	if s.state.ClassMap != nil {
		cm := &classMap{
			b:       slices.Clone(s.state.ClassMap.B),
			nodes:   s.state.ClassMap.Nodes,
			count:   s.state.ClassMap.Count,
			strings: s.state.ClassMap.Strings,
			regex:   slices.Clone(s.state.ClassMap.Regex),
			vars:    slices.Clone(s.state.ClassMap.Vars),
			entry:   s.state.ClassMap.Entry,
		}
		if s.state.ClassMap.Names != nil {
			cm.names = &filterNames{
				filter:    maps.Clone(s.state.ClassMap.Names.Filter),
				attribute: maps.Clone(s.state.ClassMap.Names.Attribute),
			}
		}
		m.classMap = cm
	}
	if s.state.SandboxUsers != nil {
		m.sandboxUsers = fromSnapSandboxUserTable(s.state.SandboxUsers)
	}
	for k, name := range s.state.Seen {
		m.seen[fromSnapFileID(k)] = name
	}
	for name, id := range s.state.SeenAliases {
		m.seeName(name, fromSnapFileID(id))
	}

	// Patch moved template inodes if snapshot mountsDir moved across disks/dirs.
	for i := range m.mounts {
		mt := &m.mounts[i]
		mt.keptToUpper()
		if relocated[i] {
			inoMap := map[uint64]uint64{}
			for kRel, kv := range mt.kept {
				var st syscall.Stat_t
				if mt.statRaw(kRel, false, &st) == nil {
					inoMap[kv.ino] = st.Ino
					kv.ino = st.Ino
					mt.kept[kRel] = kv
				}
			}
			if len(mt.deferred) > 0 {
				newDef := make(map[uint64]deferredFile, len(mt.deferred))
				for oldIno, df := range mt.deferred {
					if nid, ok := inoMap[oldIno]; ok {
						newDef[nid] = df
					} else {
						var st syscall.Stat_t
						if mt.statRaw(df.rel, false, &st) == nil {
							newDef[st.Ino] = df
						} else {
							newDef[oldIno] = df
						}
					}
				}
				mt.deferred = newDef
			}
		}
		m.claim(mt)
		// Resume the same boot. Running m.boot here would hide saved
		// /var/run sockets and /tmp files behind fresh whiteouts.
	}

	dec := &snapDecoder{
		snap:      s,
		m:         m,
		cfg:       cfg,
		now:       now,
		procs:     map[uint32]*Process{},
		threads:   map[uint32]*thread{},
		ports:     map[uint32]*port{},
		works:     map[uint64]*workInterval{},
		shareds:   map[uint32]*sharedMemory{},
		spans:     map[uint32]*span{},
		fds:       map[uint32]fd{},
		statuses:  map[uint32]*status{},
		pipes:     map[uint32]*pipe{},
		pairs:     map[uint32]*socketPair{},
		sockets:   map[uint32]*socket{},
		kqs:       map[uint32]*userKqueue{},
		sems:      map[uint32]*namedSemaphore{},
		ttys:      map[uint32]*terminal{},
		fses:      map[uint32]*fseWatcher{},
		ioEntries: map[uint32]*ioEntry{},
		baseRemap: map[hostFile]hostFile{},
	}

	m.initProcessors(now, s.state.ProcessorTimes)
	if len(s.state.ProcessorTimes) == cpus {
		m.loadCache = s.state.LoadCache
	}
	m.deadline = dec.absTime(s.state.DeadlineNs)
	m.settling = dec.absTime(s.state.SettlingNs)
	if len(s.state.PathJobs) > 0 {
		if m.cfg.PathJobs == nil {
			return nil, fmt.Errorf("the snapshot has jobs launchd keeps alive by paths, and the run names none")
		}
		jobs, err := m.cfg.PathJobs()
		if err != nil {
			return nil, err
		}
		for _, saved := range s.state.PathJobs {
			at := slices.IndexFunc(jobs, func(j PathJob) bool { return j.key() == jobKey(saved.Label, saved.Agent) })
			if at < 0 {
				return nil, fmt.Errorf("the snapshot has launchd keeping %s alive by paths, and the run does not name it", saved.Label)
			}
			m.addPathJob(&pathJob{PathJob: jobs[at], due: dec.absTime(saved.DueNs), starting: saved.Starting})
		}
	}

	err = dec.decode()
	for _, f := range dec.frames { // the processes hold them now
		vmReleaseFrame(f)
	}
	if err != nil {
		m.Close()
		return nil, err
	}

	for i, domain := range m.serviceDomains() {
		var other *userDomain
		if i > 1 {
			other = m.userDomains[slices.Sorted(maps.Keys(m.userDomains))[i-2]]
		}
		for name, s := range domain {
			if s.first != "" && s.provider == nil && s.port != nil && !s.port.dead && !s.quiet {
				m.armFirstMessage(s, name, i == 1, other, nil)
			} else if s.provider != nil && s.provider.exited && s.canRestart(name) && s.port != nil && !s.port.dead && s.port.owner == nil {
				m.watchService(s)
			}
		}
	}
	cleanupOwned = false
	m.warming = false
	if err := m.attachNewMounts(cfg.Mounts); err != nil {
		m.Close()
		return nil, err
	}
	return m, nil
}

// Existing mount paths select writable overlays. A new --mount attaches
// a volume to the running system. Wait until decoding finishes because
// saved file locations refer to the original mount order by index.
func (m *Machine) attachNewMounts(specs []Mount) (err error) {
	if len(specs) == 0 {
		return nil
	}
	if err := CheckMounts(specs, m.user.home); err != nil {
		return err
	}
	var added []Mount
	for _, spec := range specs {
		path := canonical(spec.Guest)
		if !slices.ContainsFunc(m.mounts, func(mt mounted) bool { return mt.guest == path }) {
			added = append(added, spec)
		}
	}
	if len(added) == 0 {
		return nil
	}
	opened, err := openMounts(added)
	if err != nil {
		return err
	}
	defer guard(&err)
	m.mounts = append(m.mounts, opened...)
	for i := len(m.mounts) - len(opened); i < len(m.mounts); i++ {
		m.claim(&m.mounts[i])
	}
	slices.SortStableFunc(m.mounts, func(a, b mounted) int { return len(b.guest) - len(a.guest) })
	for _, p := range m.procs {
		p.mounts = m.mounts
	}
	for _, spec := range added {
		if !spec.Data {
			m.filesystemEvent(vqMount)
		}
	}
	return nil
}

func (s *Snapshot) prepareInstantiateMounts(cfg SnapshotRunConfig) (specs []Mount, owned []string, relocated []bool, err error) {
	relocated = make([]bool, len(s.state.Mounts))

	upperDataRoot := cfg.Data
	if upperDataRoot == "" && len(s.state.Mounts) > 0 {
		d, err := os.MkdirTemp("", "ipswrun-snap-upper-*")
		if err != nil {
			return nil, nil, nil, err
		}
		upperDataRoot = d
		owned = append(owned, d)
	}

	var homeHost string
	if cfg.Home != "" {
		homeHost = cfg.Home
	} else {
		h, err := os.MkdirTemp("", "ipswrun-snap-home-*")
		if err != nil {
			return nil, owned, nil, err
		}
		homeHost = h
		owned = append(owned, h)
	}

	// Build map of custom cfg.Mounts by cleaned guest path.
	extraByGuest := map[string]Mount{}
	for _, em := range cfg.Mounts {
		extraByGuest[canonical(em.Guest)] = em
	}

	for i, sm := range s.state.Mounts {
		baseSub := filepath.Join(s.mountsDir, filepath.FromSlash(sm.SubDir))
		var st syscall.Stat_t
		if syscall.Lstat(baseSub, &st) == nil && (uint64(st.Dev) != sm.BaseDev || st.Ino != sm.BaseIno) {
			relocated[i] = true
		}
		var upperHost string
		if sm.HasHome {
			upperHost = homeHost
			if err := os.MkdirAll(upperHost, 0o755); err != nil {
				return nil, owned, nil, err
			}
		} else if em, ok := extraByGuest[canonical(sm.Guest)]; ok {
			upperHost = em.Host
		} else {
			upperHost = filepath.Join(upperDataRoot, "volume", filepath.FromSlash(sm.SubDir))
			if err := os.MkdirAll(upperHost, 0o755); err != nil {
				return nil, owned, nil, err
			}
		}
		mtSpec := Mount{
			Guest:      sm.Guest,
			Host:       upperHost,
			Base:       baseSub,
			Data:       sm.Data,
			TemplateAt: sm.TemplateAt,
		}
		if s.state.MountsData {
			mtSpec.BaseRecord = filepath.Join(s.mountsDir, "filled")
			mtSpec.Record = filepath.Join(upperDataRoot, "filled")
		}
		if em, ok := extraByGuest[canonical(sm.Guest)]; ok {
			mtSpec.Template = em.Template
		} else if sm.Guest == preboot && sm.TemplateAt == preboot {
			mtSpec.Template, mtSpec.TemplateAt = prebootTemplate, preboot
		} else if tmpl, ok := cfg.Templates[canonical(sm.Guest)]; ok {
			mtSpec.Template = tmpl
		} else if !sm.HasHome && sm.Data && cfg.Cache != nil && cfg.System != nil {
			// Fallback template callback from cfg.System if cfg.Templates is unset.
			tmplPrefix := sm.TemplateAt
			if tmplPrefix == "" {
				tmplPrefix = canonical(sm.Guest)
				if !cfg.Cache.Platform.Embedded() {
					tmplPrefix = pathpkg.Join(dataTemplate, tmplPrefix)
				}
			}
			mtSpec.Template = func(rel string) (TemplateEntry, error) {
				sf, err := cfg.System(pathpkg.Join(tmplPrefix, rel))
				if err != nil {
					if errors.Is(err, fs.ErrNotExist) {
						return TemplateEntry{}, nil
					}
					return TemplateEntry{}, err
				}
				switch {
				case sf.Dir:
					names, err := sf.ReadDir()
					return TemplateEntry{Dir: true, Names: names, Inode: sf.Inode}, err
				case sf.Link != "":
					return TemplateEntry{Link: sf.Link, Inode: sf.Inode}, nil
				case sf.File != nil:
					file := sf.File
					return TemplateEntry{Size: file.Size(), Read: func() ([]byte, error) { return file.Pread(0, file.Size()) }, Inode: sf.Inode}, nil
				}
				return TemplateEntry{}, nil
			}
		}
		specs = append(specs, mtSpec)
	}
	return specs, owned, relocated, nil
}

func (d *snapDecoder) decode() error {
	sm := &d.snap.state
	m := d.m

	unlinked := sm.unlinkedFiles()
	if len(unlinked) != 0 || slices.ContainsFunc(sm.FDs, func(fd snapFD) bool { return fd.HostKind == "unlinked" }) {
		tmp, err := os.MkdirTemp("", "ipswrun-unlinked-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if d.unlinked, err = os.OpenRoot(tmp); err != nil {
			return err
		}
		defer d.unlinked.Close()
		if err := d.prepareUnlinked(unlinked); err != nil {
			return fmt.Errorf("restore unlinked files: %w", err)
		}
	}

	// Bind the times to the visible layer before the first copy-up.
	// A caller-supplied inode may have been edited or replaced.
	for _, saved := range sm.FileTimes {
		loc := saved.Loc
		if loc.Unresolved || loc.MountIdx < 0 || loc.MountIdx >= len(m.mounts) {
			continue
		}
		mt := &m.mounts[loc.MountIdx]
		var st syscall.Stat_t
		if mt.statRaw(loc.Rel, false, &st) != nil {
			continue
		}
		id, t := hostFileOf(&st), fileTimes(&st)
		changed := saved.Changed
		if !mt.hasOverlay() || mt.inUpper(cleanRel(loc.Rel)) {
			if saved.SourceID != toSnapHostFile(id) || saved.SourceMtime != t[1] {
				continue
			}
			if saved.SourceCtime != t[2] {
				changed = t[2]
			}
		}
		m.keepTimes(id, t, saved.Modified, changed)
	}

	// A descriptor opened on the base before its file is copied up would
	// read a different inode than the shared mapping. Promote first, before
	// opening any descriptors or assigning the restored inode numbers.
	writable := make(map[hostFileLoc]bool)
	for _, fd := range sm.FDs {
		if fd.HostKind == "mount" && fd.Access&3 != 0 {
			writable[fd.HostLoc] = true
		}
	}
	existing := make(map[uint32]bool)
	for _, file := range sm.MappedFiles {
		loc := file.HostLoc
		if loc.Unresolved || loc.MountIdx < 0 || loc.MountIdx >= len(m.mounts) {
			continue
		}
		mt := &m.mounts[loc.MountIdx]
		if !mt.hasOverlay() || mt.inUpper(cleanRel(loc.Rel)) {
			// A caller-supplied file can differ from the saved copy.
			existing[file.SharedID] = true
		} else if file.HasWriter || file.WriterPath != "" || writable[loc] {
			// A purely read-only file can stay in the snapshot base.
			if err := mt.ensureUpper(m, loc.Rel); err != nil {
				return fmt.Errorf("restore mapped file %s: %w", loc.Rel, err)
			}
		}
	}

	// Files with pending truncation need the same early promotion.
	for _, ps := range sm.Procs {
		for _, ts := range ps.Threads {
			if rw := ts.RangeWait; rw != nil && rw.Cut {
				if rw.Loc.Unresolved && d.unlinked != nil {
					if _, ok := d.baseRemap[fromSnapHostFile(rw.ID)]; ok {
						continue
					}
				}
				if rw.Loc.Unresolved || rw.Loc.MountIdx < 0 || rw.Loc.MountIdx >= len(m.mounts) {
					return errors.New("missing snapshot mount for pending truncation")
				}
				if err := m.mounts[rw.Loc.MountIdx].ensureUpper(m, rw.Loc.Rel); err != nil {
					return err
				}
			}
		}
	}

	// 1. Pre-allocate object tables so forward/cyclic references resolve cleanly.
	for _, sh := range sm.Shared {
		var s *sharedMemory
		if sh.Size > 0 {
			s = m.newShared(sh.Size) // zero, as a fresh mapping is
			if s == nil {
				return errors.New("mmap sharedMemory during restore failed")
			}
			for _, pg := range sh.Pages {
				if pg.Off+uint64(len(pg.Data)) > uint64(len(s.data)) {
					return fmt.Errorf("shared memory %d: a saved page at %#x is past its %#x bytes", sh.ID, pg.Off, len(s.data))
				}
				copy(s.data[pg.Off:], pg.Data)
			}
		} else {
			s = &sharedMemory{}
			m.shared = append(m.shared, s)
		}
		s.vmID = sh.VMID
		if sh.TrackReferences {
			s.references = make(map[uint64]bool, len(sh.References))
			maps.Copy(s.references, sh.References)
		}
		s.shmName, s.reusable = sh.ShmName, maps.Clone(sh.Reusable)
		s.refs, s.mode, s.uid, s.gid, s.sized = sh.Refs, sh.Mode, sh.UID, sh.GID, sh.Sized
		d.shareds[sh.ID] = s
	}
	for name, shID := range sm.NamedShared {
		m.named[name] = d.shared(shID)
		if s := m.named[name]; s != nil {
			s.shmName = name
		}
	}
	for _, sp := range sm.Spans {
		d.spans[sp.ID] = &span{of: d.shared(sp.SharedID), off: sp.Off, size: sp.Size, maxProt: sp.MaxProt}
	}
	for _, st := range sm.Statuses {
		d.statuses[st.ID] = &status{confinedPID: st.ConfinedPID, flags: st.Flags, descriptors: st.Descriptors, shmAddr: st.ShmAddr, at: st.At, seeks: st.Seeks, written: st.Written, locked: st.Locked, openEvt: st.OpenEvt}
	}
	for _, ns := range sm.NamedSems {
		s := &namedSemaphore{name: ns.Name, id: ns.ID, value: ns.Value, mode: ns.Mode, uid: ns.UID, gid: ns.GID}
		d.sems[ns.ObjID] = s
	}
	for _, tr := range sm.Terminals {
		lines := make([]typedLine, len(tr.Lines))
		for i, l := range tr.Lines {
			lines[i] = typedLine{size: l.Size, end: l.End}
		}
		t := &terminal{
			id: tr.ID, number: tr.Number, clock: m.clock,
			input: tr.Input, output: tr.Output, control: tr.Control, local: tr.Local,
			characters: tr.Chars, inSpeed: tr.InSpeed, outSpeed: tr.OutSpeed, size: tr.Size,
			column: tr.Column, lineColumn: tr.LineColumn, erasing: tr.Erasing, quoted: maps.Clone(tr.Quoted),
			line: slices.Clone(tr.Line), echoed: tr.Echoed, literal: tr.Literal,
			typed: slices.Clone(tr.Typed), lines: lines, shown: slices.Clone(tr.Shown),
			async: tr.Async, session: tr.Session, front: tr.Front, revoked: tr.Revoked, pinned: tr.Pinned,
			firsts: tr.Firsts, seconds: tr.Seconds, was: tr.Was, granted: tr.Granted,
			owner: tr.Owner, unlocked: tr.Unlocked, until: d.absTime(tr.UntilNs), changes: tr.Changes,
		}
		d.ttys[tr.ObjID] = t
		// Object IDs follow descriptor traversal, not /dev/ttysNNN.
		// Revoked descriptors can retain a terminal after its number
		// has been reused. Only live pairs own a slot in the namespace.
		if t.firsts != 0 || t.seconds != 0 {
			if t.number < 0 || t.number > 999 { // three digits in XNU's PTSD_TEMPLATE
				return fmt.Errorf("invalid terminal number %d", t.number)
			}
			for len(m.terminals) <= t.number {
				m.terminals = append(m.terminals, nil)
			}
			if m.terminals[t.number] != nil {
				return fmt.Errorf("duplicate terminal number %d", t.number)
			}
			m.terminals[t.number] = t
		}
	}
	for _, sp := range sm.Pipes {
		if sp.Alloc == 0 && !sp.FIFO {
			// Earlier snapshots recorded only the advertised capacity.
			// Preserve their growth behavior for partially used pipes.
			sp.Alloc = sp.Size
			if sp.Changes == 0 && len(sp.Data) == 0 && sp.Size == pipeSize {
				sp.Alloc = pipeBuf
			}
		}
		d.pipes[sp.ID] = &pipe{
			owner: sp.Owner, async: sp.Async,
			id: sp.SysID, data: slices.Clone(sp.Data), size: sp.Size, alloc: sp.Alloc, readers: sp.Readers, writers: sp.Writers,
			made: d.absTime(sp.MadeNs), written: d.absTime(sp.WritNs), read: d.absTime(sp.ReadNs), changes: sp.Changes,
			detached:      slices.Clone(sp.Detached),
			detachedAttrs: cloneValues(sp.DetachedAttrs, slices.Clone[[]byte]),
			detachedACL:   sp.DetachedACL.acl(),
			fifo:          sp.FIFO, named: d.remapHF(sp.Named, sp.NameLoc), mode: sp.Mode, path: sp.Path, ended: sp.Ended, openEvt: sp.OpenEvt,
		}
	}
	for _, pr := range sm.SockPairs {
		d.pairs[pr.ID] = &socketPair{id: pr.SysID, changes: pr.Changes}
	}
	for _, sk := range sm.Sockets {
		// Older checkpoints lack the flow state at each packet's
		// arrival. Current options cannot reconstruct that history.
		if sk.UDP != nil {
			for _, dg := range sk.UDP.Waiting {
				if dg.Overhead == 0 {
					return fmt.Errorf("socket %d: snapshot lacks UDP queue metadata", sk.ID)
				}
			}
		}
		d.sockets[sk.ID] = &socket{}
	}
	for _, uq := range sm.UserKqueues {
		d.kqs[uq.ID] = &userKqueue{changes: uq.Changes}
	}
	for _, fw := range sm.FSEWatchers {
		d.fses[fw.ID] = &fseWatcher{
			want: slices.Clone(fw.Want), depth: fw.Depth, dropped: fw.Dropped,
			compact: fw.Compact, entitled: fw.Entitled, skip: slices.Clone(fw.Skip), latest: fw.Latest,
		}
	}
	for _, fdS := range sm.FDs {
		switch fdS.FDType {
		case "hostFile":
			d.fds[fdS.ID] = &hostFileFD{host: -1}
		case "stdio":
			if fdS.StdioHost == 0 {
				d.fds[fdS.ID] = d.m.stdinFile()
			} else {
				d.fds[fdS.ID] = &stdioFile{host: fdS.StdioHost}
			}
		case "dir":
			d.fds[fdS.ID] = &dirFile{}
		case "data":
			d.fds[fdS.ID] = &dataFile{}
		case "cache":
			d.fds[fdS.ID] = &cacheFile{}
		case "shm":
			d.fds[fdS.ID] = &shmFile{}
		case "symlink":
			d.fds[fdS.ID] = &symlinkFD{}
		case "pipe":
			d.fds[fdS.ID] = &pipeFD{}
		case "socket":
			d.fds[fdS.ID] = &socketFD{}
		case "tty":
			d.fds[fdS.ID] = &ttyFD{}
		case "sem":
			d.fds[fdS.ID] = &semFD{}
		case "kqueue":
			if kq := d.kqs[fdS.KQID]; kq != nil {
				d.fds[fdS.ID] = kq
			} else {
				d.fds[fdS.ID] = &userKqueue{}
			}
		case "necp":
			d.fds[fdS.ID] = &necpSession{}
		case "necpClient":
			d.fds[fdS.ID] = &necpClientFD{}
		case "nexus":
			d.fds[fdS.ID] = &nexusController{}
		case "fseWatcher":
			if fw := d.fses[fdS.FSEID]; fw != nil {
				d.fds[fdS.ID] = fw
			} else {
				d.fds[fdS.ID] = &fseWatcher{}
			}
		case "fseDevice":
			d.fds[fdS.ID] = &fseDeviceFD{}
		default:
			return fmt.Errorf("unknown snapshot fd type %q", fdS.FDType)
		}
	}
	for _, ioe := range sm.IOEntries {
		d.ioEntries[ioe.ObjID] = &ioEntry{}
	}
	for _, ps := range sm.Procs {
		p := &Process{m: m}
		d.procs[ps.ID] = p
		if ps.Replaced {
			m.replaced = append(m.replaced, p)
		} else {
			m.procs = append(m.procs, p)
		}
		for _, ts := range ps.Threads {
			th := &thread{id: ts.ThreadNum}
			d.threads[ts.ID] = th
		}
	}
	if len(sm.LegacyIdle) != 0 {
		m.legacyIdle = make(map[string]*Job, len(sm.LegacyIdle))
		for key, saved := range sm.LegacyIdle {
			job, err := fromSnapJob(saved)
			if err != nil {
				return fmt.Errorf("decode idle legacy job %q: %w", key, err)
			}
			if job != nil {
				m.legacyIdle[key] = job
			}
		}
	}
	for _, id := range sm.LegacyRestarts {
		m.legacyRestarts = append(m.legacyRestarts, d.proc(id))
	}
	for _, sh := range sm.Shared {
		if sh.NamedEntry {
			d.shared(sh.ID).owner = &memoryOwner{task: d.proc(sh.OwnerID), tag: sh.LedgerTag, state: sh.Volatility, excluded: sh.Excluded, purgeable: sh.Purgeable, debug: sh.DebugEmpty, pages: maps.Clone(sh.Resident)}
		}
	}
	for _, pt := range sm.Ports {
		d.ports[pt.ID] = &port{m: m}
	}

	// 2. Wire Processes, threads, regions, RAM pages.
	for _, ps := range sm.Procs {
		if err := d.decodeProcess(&ps); err != nil {
			return err
		}
	}
	for _, ps := range sm.Procs {
		for _, ts := range ps.Threads {
			if ts.RangeWait != nil && ts.RangeWait.FollowsTID != 0 {
				if th := d.thread(ts.ID); th != nil && th.rangeWait != nil {
					if fth := d.thread(ts.RangeWait.FollowsTID); fth != nil {
						th.rangeWait.follows = fth.rangeWait
					}
				}
			}
		}
	}
	m.running = d.proc(sm.RunningID)

	// 3. Wire Machine-level tables referencing processes/ports/fds/sockets/files.
	m.host = d.port(sm.HostPortID)
	m.hostPriv = d.port(sm.HostPrivPortID)
	m.clocks = d.port(sm.ClocksPortID)
	m.pset = d.port(sm.PsetPortID)
	m.psetControl = d.port(sm.PsetCtlID)
	m.exceptions = d.port(sm.ExceptionsID)
	m.ioMain = d.port(sm.IOMainID)
	m.ioPower = d.port(sm.IOPowerPortID)
	m.ioPowerRoot = d.port(sm.IOPowerRootPortID)
	m.ioResources = d.port(sm.IOResPortID)
	m.ioRoot = d.ioEntries[sm.IORootID]

	for _, ioe := range sm.IOEntries {
		en := d.ioEntries[ioe.ObjID]
		en.id, en.name, en.location, en.placeholderLocation = ioe.ID, ioe.Name, ioe.Location, ioe.PlaceholderLocation
		en.properties, en.loaded = decodeIOProps(ioe.Properties), decodeIOProps(ioe.Loaded)
		for _, cid := range ioe.ChildIDs {
			en.children = append(en.children, d.ioEntries[cid])
		}
		en.parent = d.ioEntries[ioe.ParentID]
		en.root, en.kernelOnly, en.port, en.iterRefs = ioe.Root, ioe.KernelOnly, d.port(ioe.PortID), ioe.IterRefs
	}

	for _, ai := range sm.AuditSessions {
		v := auditInfo{auid: ai.Info.Auid, port: ai.Info.Port, kind: ai.Info.Kind, addr: ai.Info.Addr, flags: ai.Info.Flags}
		m.auditSessions[ai.ID] = &v
	}
	m.systemBootstrap = d.port(sm.SystemBootstrap)
	m.userBootstraps = make(map[uint32]*port)
	for uid, id := range sm.UserBootstraps {
		m.userBootstraps[uid] = d.port(id)
	}
	for sid, pid := range sm.AuditPorts {
		m.auditPorts[sid] = d.port(pid)
	}
	for pid, uuid := range sm.JobHandles {
		m.jobHandles[d.proc(pid)] = uuid
	}
	m.labelHandles = maps.Clone(sm.LabelHandles)
	for pid, pl := range sm.JobMonitors {
		list := make([]*port, len(pl))
		for i, portID := range pl {
			list[i] = d.port(portID)
		}
		m.jobMonitors[d.proc(pid)] = list
	}
	for name, svc := range sm.Services {
		m.services[name] = d.service(svc)
	}
	for name, svc := range sm.UserServices {
		m.userServices[name] = d.service(svc)
	}
	for uid, sd := range sm.UserDomains {
		ud := d.userDomain(uid)
		ud.audit, ud.asked = sd.Audit, cloneMapOrNew(sd.Asked)
		for name, svc := range sd.Services {
			ud.services[name] = d.service(svc)
		}
	}
	for _, c := range sm.Polls {
		m.polls = append(m.polls, d.decodeCarried(c))
	}
	if len(sm.NstatSources) != 0 {
		m.nstatSources = make(map[uint64]nstatSource, len(sm.NstatSources))
	}
	m.udpCounts = maps.Clone(sm.UDPCounts)
	for _, skc := range sm.AgentSessions {
		m.agentSessions = append(m.agentSessions, d.decodeKernControl(skc))
	}
	for _, ns := range sm.NamedSems {
		s := d.sems[ns.ObjID]
		for _, w := range ns.Waiters {
			s.waiters = append(s.waiters, namedWaiter{p: d.proc(w.ProcID), t: d.thread(w.TID), order: w.Order})
		}
	}
	for name, id := range sm.NamedSemsMap {
		m.semaphores[name] = d.sems[id]
		if s := m.semaphores[name]; s != nil {
			s.name = name
		}
	}
	for sid, tid := range sm.SessTerms {
		m.sessionTerminals[sid] = d.ttys[tid]
	}

	// Ports (after Procs, Threads, Entries, FDs are allocated).
	for _, pt := range sm.Ports {
		if err := d.decodePort(&pt); err != nil {
			return err
		}
	}
	// Reconnect in subscription order. Both ports already include the
	// rights held by the watch and any ping in flight.
	for _, w := range sm.IOWatches {
		if err := d.decodeIOWatch(w); err != nil {
			return err
		}
	}
	// Sockets.
	for _, sk := range sm.Sockets {
		d.decodeSocket(&sk)
		if s := d.sockets[sk.ID]; s.pair != nil {
			if provider, ok := sm.NstatSources[s.pair.id]; ok {
				m.nstatSources[s.pair.id] = nstatSource{provider, s}
			}
		}
		if c, ok := d.sockets[sk.ID].proto.(*kernControl); ok && !sk.Gone && c.unit != 0 {
			m.reserveControlUnit(c)
		}
	}
	for _, c := range m.agentSessions {
		if c.agentSocket == nil {
			return fmt.Errorf("snapshot network agent unit %d has no control socket", c.unit)
		}
	}
	// User kqueues.
	for _, uq := range sm.UserKqueues {
		d.decodeUserKqueue(&uq)
	}
	// FDs (also reopen host FDs cleanly after mounts/files are in place).
	for _, fdS := range sm.FDs {
		if err := d.decodeFD(&fdS); err != nil {
			return err
		}
	}
	// A blocked operation needs its decoded descriptor and socket
	// protocol to recover the right timeout action.
	for _, p := range d.procs {
		for _, t := range p.threads {
			restoreExpired(m, p, t)
		}
	}
	// Different stdio descriptors can share one open file description.
	for f := range d.fdOwners {
		f.base().status().descriptors = 0
	}
	for f, count := range d.fdOwners {
		f.base().state.descriptors += count
	}
	for _, ps := range sm.Procs {
		for _, ts := range ps.Threads {
			rw := ts.RangeWait
			if rw == nil || !rw.Cut {
				continue
			}
			hf, ok := d.proc(ps.ID).fds[rw.Number].(*hostFileFD)
			if !ok || hf.host < 0 || hf.state != d.statuses[rw.OwnerStID] {
				return errors.New("missing snapshot descriptor for pending truncation")
			}
			if hf.accessMode() == 0 {
				root, rel := d.unlinked, rw.ID.unlinkedName()
				if !rw.Loc.Unresolved {
					root, rel = m.mounts[rw.Loc.MountIdx].root, rw.Loc.Rel
				}
				writer, err := openCutWriter(root, rel, hf.host)
				if err != nil {
					return fmt.Errorf("reopen for pending truncation: %w", err)
				}
				hf.cutWriter = writer
			}
		}
	}
	// File descriptors & job sockets.
	for _, item := range sm.JobSockets {
		mp := map[string][]*socketFD{}
		for nm, ids := range item.Names {
			list := make([]*socketFD, 0, len(ids))
			for _, fid := range ids {
				if sf, ok := d.fds[fid].(*socketFD); ok {
					list = append(list, sf)
				}
			}
			mp[nm] = list
		}
		m.jobSockets[item.Label] = mp
	}
	if len(sm.SocketJobs) > 0 {
		if m.cfg.SocketJobs == nil {
			return errors.New("the snapshot has jobs launchd listens for by socket, and the run names none")
		}
		jobs, err := m.cfg.SocketJobs()
		if err != nil {
			return fmt.Errorf("restoring launchd socket jobs: %w", err)
		}
		// All listeners for a job share its start callback.
		jobByLabel := map[string]*SocketJob{}
		for i := range jobs {
			jobByLabel[jobKey(jobs[i].Label, jobs[i].Agent)] = &jobs[i]
		}
		for _, item := range sm.SocketJobs {
			job := jobByLabel[item.Label]
			if job == nil || job.Start == nil {
				return fmt.Errorf("the snapshot has launchd listening for %s, but the run cannot start it", item.Label)
			}
			s := d.sockets[item.SockID]
			if s == nil {
				return fmt.Errorf("missing snapshot socket %d for launchd job %s", item.SockID, item.Label)
			}
			m.socketJobs[s] = job
		}
	}
	if len(sm.KeepAliveKeys) != 0 || len(sm.IntervalDue) != 0 || len(sm.CalendarJobs) != 0 || len(sm.AtLoginKeys) != 0 {
		load := m.cfg.allAtLoad
		if load == nil {
			load = m.cfg.AtLoad
		}
		if load == nil {
			return errors.New("the snapshot has recurring jobs but no launchd loader")
		}
		jobs, err := load()
		if err != nil {
			return fmt.Errorf("restoring recurring jobs: %w", err)
		}
		m.keepAlive = make(map[string]LoadedJob)
		byKey := make(map[string]LoadedJob, len(jobs))
		for _, job := range jobs {
			key := jobKey(job.Label, job.Agent)
			byKey[key] = job
			if pending, ok := sm.CalendarJobs[key]; ok && job.calendar != nil && job.Start != nil {
				if err := m.addCalendarJob(job, d.absTime(pending)); err != nil {
					return err
				}
			}
			if due, ok := sm.IntervalDue[key]; ok && job.StartInterval > 0 && job.Start != nil {
				m.intervalJobs = append(m.intervalJobs, intervalJob{job, d.absTime(due)})
			}
			if job.KeepAlive && job.Start != nil && slices.Contains(sm.KeepAliveKeys, key) {
				m.keepAlive[key] = job
			}
		}
		if len(m.calendarJobs) != len(sm.CalendarJobs) {
			return errors.New("cannot restore all StartCalendarInterval jobs")
		}
		if len(m.intervalJobs) != len(sm.IntervalDue) {
			return errors.New("cannot restore all StartInterval jobs")
		}
		for _, key := range sm.KeepAliveKeys {
			if _, ok := m.keepAlive[key]; !ok {
				return fmt.Errorf("cannot restore KeepAlive job %q", key)
			}
		}
		for _, key := range sm.AtLoginKeys {
			job, ok := byKey[key]
			if !ok {
				return fmt.Errorf("cannot restore job %q, held for the login", key)
			}
			m.atLogin = append(m.atLogin, job)
		}
	}
	for key, due := range sm.SocketDue {
		m.scheduleActivation(key, d.absTime(due))
	}
	// Restore the subscriptions without enumerating already present services
	// again. Old snapshots recorded past launches, never pending matches.
	if len(sm.MatchLabels) != 0 || len(sm.MatchStarted) != 0 {
		if m.cfg.MatchJobs == nil {
			return errors.New("the snapshot has launch event jobs, and the run names none")
		}
		jobs, err := m.cfg.MatchJobs()
		if err != nil {
			return fmt.Errorf("restoring launch event jobs: %w", err)
		}
		if len(sm.MatchLabels) != 0 {
			byLabel := make(map[string]MatchJob, len(jobs))
			for _, job := range jobs {
				byLabel[job.key()] = job
			}
			jobs = make([]MatchJob, 0, len(sm.MatchLabels))
			for _, label := range sm.MatchLabels {
				job := byLabel[label]
				if job.Start == nil {
					return fmt.Errorf("the snapshot watches launch events for %s, but the run cannot start it", label)
				}
				jobs = append(jobs, job)
			}
		}
		if err := m.installMatchJobs(jobs); err != nil {
			return fmt.Errorf("restoring launch event jobs: %w", err)
		}
	}
	for label, saved := range sm.EventJobs {
		job := m.eventJobs[label]
		if job == nil {
			return fmt.Errorf("snapshot event streams lack launchd job %q", label)
		}
		job.tokens = cloneValues(saved.Tokens, maps.Clone)
		for stream, sv := range saved.Ports {
			q := d.port(sv.PortID)
			if q == nil {
				return fmt.Errorf("missing port %d for launchd job %q stream %q", sv.PortID, label, stream)
			}
			job.ports[stream] = &service{port: q, active: sv.Active}
		}
		m.bindEventJob(label)
	}
	if len(sm.PendingMatches) != 0 {
		m.pendingMatches = make(map[string]*MatchJob, len(sm.PendingMatches))
		for _, label := range sm.PendingMatches {
			i := slices.IndexFunc(m.matchJobs, func(j MatchJob) bool { return j.key() == label })
			if i < 0 || m.activationDue[label].IsZero() {
				return fmt.Errorf("snapshot pending launch event for %s lacks its job or deadline", label)
			}
			m.pendingMatches[label] = &m.matchJobs[i]
		}
	}
	for pnum, tp := range sm.TCPPorts {
		out := &tcpPort{held: map[*socket]bool{}, lingers: map[*socket]time.Time{}}
		for _, sid := range tp.Held {
			out.held[d.sockets[sid]] = true
		}
		for sid, un := range tp.Lingers {
			out.lingers[d.sockets[sid]] = d.absTime(un)
		}
		m.tcpPorts[pnum] = out
	}
	for slot, sid := range sm.TCPListeners {
		m.tcpListeners[tcpSlot{port: slot.Port, six: slot.Six, linkLocal: slot.LinkLocal}] = d.sockets[sid]
	}
	if err := d.restoreUDPPorts(sm); err != nil {
		return err
	}

	// FSEvents.
	for _, fw := range sm.FSEWatchers {
		w := d.fses[fw.ID]
		for _, ev := range fw.Queue {
			if fev := fromSnapFSEvent(ev); fev != nil {
				w.queue = append(w.queue, fev)
			}
		}
		if fw.Reader != nil {
			w.reader = &fseReader{
				p: d.proc(fw.Reader.ProcID), t: d.thread(fw.Reader.TID),
				order: fw.Reader.Order, buf: fw.Reader.Buf, room: fw.Reader.Room,
			}
		}
	}
	m.fse = fsEvents{
		linked: maps.Clone(sm.FSE.Linked),
	}
	for _, fid := range sm.FSE.WatcherIDs {
		m.fse.watchers = append(m.fse.watchers, d.fses[fid])
	}
	m.fse.last.kind, m.fse.last.pid, m.fse.last.path = sm.FSE.LastKind, sm.FSE.LastPID, sm.FSE.LastPath
	m.fse.last.time, m.fse.last.event = d.absTime(sm.FSE.LastNs), fromSnapFSEvent(sm.FSE.LastEvent)

	// SysV IPC.
	m.shm = sysvShm{lastFree: sm.Shm.LastFree, used: sm.Shm.Used, committed: sm.Shm.Committed}
	for i, sg := range sm.Shm.Segments {
		m.shm.segments[i] = segment{
			mode: sg.Mode, seq: sg.Seq, key: sg.Key, uid: sg.UID, gid: sg.GID, cuid: sg.CUID, cgid: sg.CGID,
			size: sg.Size, lpid: sg.LPID, cpid: sg.CPID, places: sg.Places, atime: sg.ATime, dtime: sg.DTime, ctime: sg.CTime,
			memory: d.shared(sg.MemoryID),
		}
	}
	m.sem = sysvSem{total: sm.Sem.Total, capMni: sm.Sem.CapMni, capMns: sm.Sem.CapMns, capMnu: sm.Sem.CapMnu}
	for _, ss := range sm.Sem.Sets {
		sems := make([]semaphore, len(ss.Sems))
		for i, sm := range ss.Sems {
			sems[i] = semaphore{value: sm.Value, pid: sm.PID}
		}
		set := semSet{
			mode: ss.Mode, seq: ss.Seq, key: ss.Key, uid: ss.UID, gid: ss.GID, cuid: ss.CUID, cgid: ss.CGID,
			sems: sems, otime: ss.OTime, ctime: ss.CTime,
		}
		for _, w := range ss.Waiters {
			ops := make([]semDone, len(w.Ops))
			for i, op := range w.Ops {
				ops[i] = semDone{num: op.Num, by: op.By, flags: op.Flags}
			}
			set.waiters = append(set.waiters, &semWaiter{
				p: d.proc(w.ProcID), t: d.thread(w.TID), id: w.ID, ops: ops,
				on: w.On, none: w.None, trying: w.Trying, order: w.Order,
			})
		}
		m.sem.sets = append(m.sem.sets, set)
	}
	m.msg = sysvMsg{headers: sm.Msg.Headers, segments: sm.Msg.Segments}
	for _, w := range sm.Msg.Waiters {
		m.msg.waiters = append(m.msg.waiters, &msgWaiter{
			p: d.proc(w.ProcID), t: d.thread(w.TID), order: w.Order, id: w.ID,
			send: w.Send, at: w.At, size: w.Size, kind: w.Kind, flags: w.Flags,
			forRoom: w.ForRoom, woken: w.Woken,
		})
	}
	for i, q := range sm.Msg.Queues {
		var owner *msgWaiter
		if q.OwnerIdx >= 0 && q.OwnerIdx < len(m.msg.waiters) {
			owner = m.msg.waiters[q.OwnerIdx]
		}
		msgs := make([]queued, len(q.Messages))
		for j, mq := range q.Messages {
			msgs[j] = queued{kind: mq.Kind, data: slices.Clone(mq.Data)}
		}
		m.msg.queues[i] = msgQueue{
			mode: q.Mode, seq: q.Seq, key: q.Key, uid: q.UID, gid: q.GID, cuid: q.CUID, cgid: q.CGID,
			messages: msgs, bytes: q.Bytes, room: q.Room, lspid: q.LSPID, lrpid: q.LRPID,
			stime: q.STime, rtime: q.RTime, ctime: q.CTime, owner: owner,
		}
	}

	// hostFile metadata maps.
	for _, kv := range sm.FIFOs {
		m.fifos[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.BoundSockets {
		m.sockets[d.remapHF(kv.ID, kv.Loc)] = d.sockets[kv.Val]
	}
	for _, kv := range sm.FIFOPipes {
		m.fifoPipes[d.remapHF(kv.ID, kv.Loc)] = d.pipes[kv.Val]
	}
	for _, kv := range sm.FileChanges {
		m.fileChanges[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Owners {
		m.owners[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Said {
		m.said[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Flags {
		m.flags[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Xattrs {
		xm := make(map[string][]byte, len(kv.Val))
		for k, v := range kv.Val {
			xm[k] = slices.Clone(v)
		}
		m.xattrs[d.remapHF(kv.ID, kv.Loc)] = xm
	}
	m.diskLevels = maps.Clone(sm.DiskLevels)
	if len(sm.APFSFlags) > 0 {
		m.apfsFlags = make(map[hostFile]uint64)
		for _, kv := range sm.APFSFlags {
			m.apfsFlags[d.remapHF(kv.ID, kv.Loc)] = kv.Val
		}
	}
	if len(sm.UPLPages) > 0 {
		m.uplPages = make(map[hostFile]map[uint64]bool)
		for _, kv := range sm.UPLPages {
			m.uplPages[d.remapHF(kv.ID, kv.Loc)] = maps.Clone(kv.Val)
		}
	}
	for _, kv := range sm.Purgeable {
		if m.purgeable == nil {
			m.purgeable = map[hostFile]uint64{}
		}
		m.purgeable[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Classes {
		m.classes[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	for _, kv := range sm.Containers {
		if m.containers == nil {
			m.containers = map[hostFile]bool{}
		}
		m.containers[d.remapHF(kv.ID, kv.Loc)] = kv.Val
	}
	m.packageExts = sm.PackageExts
	for _, kv := range sm.ACLs {
		if kv.Val != nil {
			m.acls[d.remapHF(kv.ID, kv.Loc)] = kv.Val.acl()
		}
	}
	for _, kv := range sm.Ranges {
		if m.ranges == nil {
			m.ranges = map[hostFile][]rangeLock{}
		}
		list := make([]rangeLock, len(kv.Val))
		for i, rl := range kv.Val {
			list[i] = rangeLock{
				wakeAll:     rl.WakeAll,
				confinedPID: rl.ConfinedPID,
				owner:       lockOwner{pid: rl.PID, file: d.statuses[rl.StID], whole: rl.Whole},
				from:        rl.From, to: rl.To, write: rl.Write,
			}
		}
		m.ranges[d.remapHF(kv.ID, kv.Loc)] = list
	}
	for _, mf := range sm.MappedFiles {
		nhf := d.remapHF(mf.HostID, mf.HostLoc)
		if m.mappedFiles == nil {
			m.mappedFiles = map[hostFile]*mappedFile{}
		}
		hostFDNum := -1
		if mf.HostLoc.Unresolved && d.unlinked != nil {
			h, err := openInRoot(d.unlinked, mf.HostID.unlinkedName(), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("reopen unlinked mapping: %w", err)
			}
			hostFDNum = h
		} else if !mf.HostLoc.Unresolved && mf.HostLoc.MountIdx >= 0 && mf.HostLoc.MountIdx < len(m.mounts) {
			mt := &m.mounts[mf.HostLoc.MountIdx]
			// Never write back into the snapshot's base.
			if !mt.hasOverlay() || mt.inUpper(cleanRel(mf.HostLoc.Rel)) {
				if h, err := mt.overlayOpenRead(mf.HostLoc.Rel, syscall.O_RDWR|syscall.O_CLOEXEC); err == nil {
					hostFDNum = h
				}
			}
			if hostFDNum < 0 {
				if h, err := mt.overlayOpenRead(mf.HostLoc.Rel, syscall.O_RDONLY|syscall.O_CLOEXEC); err == nil {
					hostFDNum = h
				}
			}
		}
		restored := &mappedFile{
			machine: m,
			shared:  d.shared(mf.SharedID), host: hostFDNum, shadow: slices.Clone(mf.Shadow),
			id: nhf, unsynced: maps.Clone(mf.Unsynced), evicted: maps.Clone(mf.Evicted),
		}
		if hostFDNum >= 0 && mf.SavedChange != nil {
			st := restored.stat()
			t := fileTimes(&st)
			// A freshly copied inode has a new ctime. A reused one must
			// still identify our own writeback, including both timestamps.
			if !existing[mf.SharedID] || (mf.SourceID == toSnapHostFile(hostFileOf(&st)) &&
				mf.SourceMtime == t[1] && mf.SourceCtime == t[2]) {
				modified := t[1]
				if mf.SavedMod != nil {
					modified = *mf.SavedMod
				}
				m.keepTimes(nhf, t, modified, *mf.SavedChange)
			}
		}
		if restored.shared == nil {
			return fmt.Errorf("missing shared memory %d for mapped file", mf.SharedID)
		}
		restored.shared.file = restored
		if mf.HasWriter || mf.WriterPath != "" {
			restored.writer = &hostFileFD{fdBase: fdBase{path: mf.WriterPath}, host: hostFDNum, fseGone: fromSnapFSEPart(mf.WriterGone)}
		}
		m.mappedFiles[nhf] = restored
		if hostFDNum >= 0 {
			// The mapping can be the only remaining reference. An
			// unlink after restore must retain its vnode metadata.
			m.regularFile(nhf)
		}
		if hostFDNum >= 0 && existing[mf.SharedID] {
			// The first guest access may precede any system call.
			m.reload(restored)
		}
	}

	for i := range unlinked {
		if err := d.detachUnlinked(&unlinked[i], i < len(sm.UnlinkedFiles)); err != nil {
			return fmt.Errorf("detach restored file: %w", err)
		}
	}

	// Regions were restored before their shared objects were bound
	// to host files. Rebuild the count that addRegion maintains.
	if len(m.mappedFiles) != 0 {
		for _, p := range d.procs {
			for _, r := range p.regions {
				if r.shared != nil && r.shared.file != nil {
					p.sharedFileRegions++
				}
			}
		}
	}

	// kextHost (if saved).
	if sm.HasKext && sm.Kext != nil {
		k, err := d.decodeKext(sm.Kext)
		if err != nil {
			return err
		}
		m.kext = k
		if err := m.setKextServicePorts(); err != nil {
			return err
		}
	}
	m.resetBeyond(d.beyond)

	return nil
}

func (d *snapDecoder) restoreUDPPorts(sm *snapshotMachine) error {
	m := d.m
	for pnum, ids := range sm.UDPPorts {
		list := make([]*socket, len(ids))
		for i, sid := range ids {
			list[i] = d.sockets[sid]
		}
		m.udpPorts[pnum] = list
	}
	// Older snapshots removed host-backed UDP sockets from the
	// port table. Preserve their visible binding without opening a
	// host socket. Only a later send with --network can do that.
	for _, sk := range sm.Sockets {
		if sk.UDP == nil || len(sk.UDP.Local) == 0 {
			continue
		}
		s := d.sockets[sk.ID]
		u := s.udpProto()
		valid := func(name []byte, port uint16) bool {
			return port != 0 && ((u.six && len(name) == 28 && name[1] == domainSix) ||
				(!u.six && len(name) == 16 && name[1] == domainInternet)) && be16(name[2:]) == port
		}
		if u == nil || !valid(u.local, u.port) || u.connected && (u.far == 0 || len(u.distant) != 0 && !valid(u.distant, u.far)) {
			return fmt.Errorf("socket %d: snapshot has an invalid outside UDP address", sk.ID)
		}
		if u.connected && (len(u.distant) == 0 || u.six && u.farOlder) {
			// A local reconnect used to retain the old host name.
			// Outside connections always saved their peer and never
			// used IPv4-mapped IPv6 addresses.
			u.local = nil
			if len(u.distant) == 0 {
				u.distant = nil
			}
		}
		u.any = !u.connected
		held := m.udpPorts[u.port]
		if slices.Contains(held, s) {
			continue
		}
		for _, other := range held {
			// An explicit loopback bind can coexist with an
			// outside association on the same port.
			if other == nil || other.udpProto() == nil {
				return fmt.Errorf("socket %d: invalid legacy UDP port %d", sk.ID, u.port)
			}
			// in_pcbconnect and in6_pcbconnect reject an identical
			// endpoint pair even when both sockets use SO_REUSEPORT.
			v := other.udpProto()
			if u.any || v.any || !u.outsidePeer() && !v.outsidePeer() ||
				sameUDPSource(u.local, v.local) && sameUDPSource(u.distant, v.distant) {
				return fmt.Errorf("socket %d: conflicting legacy UDP port %d", sk.ID, u.port)
			}
		}
		m.udpPorts[u.port] = append(held, s)
	}
	return nil
}

// resetBeyond resets the guest's ends of the connections the host had made beyond the machine
// when the snapshot was taken (ECONNRESET), which a restored machine does not have: as a
// kernel tells of a connection the other end dropped, so a program that keeps one makes it
// again.
func (m *Machine) resetBeyond(socks []*socket) {
	for _, s := range socks {
		t := s.tcpProto()
		if end := s.peer; end != nil && end.proto != nil {
			et := end.tcpProto()
			et.out, et.state, et.ended, et.host = nil, tcpDropped, true, t.host
			t.host.remote = end
		}
		if !t.closed && (t.state == tcpConnected || t.state == tcpConnecting) && len(m.procs) > 0 {
			m.procs[0].tcpReset(s, eCONNRESET)
		}
	}
}

func (d *snapDecoder) decodeCarried(c snapCarried) carried {
	return carried{port: d.port(c.PortID), disposition: c.Disposition, at: c.At, in: c.In, name: c.Name}
}

func (d *snapDecoder) decodeMachMessage(msg snapMachMessage) machMessage {
	mem := make([]outOfLine, len(msg.Memory))
	for i, o := range msg.Memory {
		mem[i] = fromSnapOutOfLine(o)
	}
	mm := machMessage{
		data: slices.Clone(msg.Data), reply: d.decodeCarried(msg.Reply),
		memory: mem, aux: slices.Clone(msg.Aux),
		audit:  msg.Audit,
		sender: msg.Sender, version: msg.Version, from: d.proc(msg.FromID), moved: msg.Moved, once: msg.Once,
	}
	for _, c := range msg.Rights {
		mm.rights = append(mm.rights, d.decodeCarried(c))
	}
	return mm
}

func (d *snapDecoder) decodeIOWatch(w snapIOWatch) error {
	self, to := d.port(w.Self), d.port(w.To)
	if self == nil || to == nil || self.dead {
		return fmt.Errorf("invalid IOKit notification ports %d, %d", w.Self, w.To)
	}
	it, ok := self.object.(*ioIterator)
	if !ok || it.watch != nil {
		return fmt.Errorf("invalid IOKit notification iterator %d", w.Self)
	}
	it.watch = &ioWatch{target: w.Target, notifier: w.Notifier, self: self, to: to, kind: w.Kind, match: slices.Clone(w.Match), reference: w.Reference, armed: w.Armed}
	d.m.ioWatches = append(d.m.ioWatches, it)
	return nil
}

func (d *snapDecoder) decodePort(pt *snapPort) error {
	q := d.ports[pt.ID]
	q.owner = d.proc(pt.OwnerID)
	q.name = pt.Name
	q.set = pt.Set
	q.due = d.absTime(pt.DueNs)
	if q.owner != nil && !q.due.IsZero() {
		q.owner.armedTimer(q)
	}
	q.context = pt.Context
	q.dead = pt.Dead
	q.memory = d.spans[pt.MemoryID]
	q.sends = pt.Sends
	q.made = pt.Made
	q.noSenders = d.port(pt.NoSenderID)
	q.pdrequest = d.port(pt.PDRequest)
	q.onces = pt.Onces
	q.seqno = pt.Seqno
	q.enqueued = pt.Enqueued
	q.filled = arrivedBy(pt.Filled)
	q.limit = pt.Limit
	q.zeroLimit = pt.ZeroLimit
	q.guarded = pt.Guarded
	q.strict = pt.Strict
	q.flags = pt.Flags
	if pt.Dnssd != nil {
		q.dnssd = &dnssdPort{listener: pt.Dnssd.Listener, reply: d.port(pt.Dnssd.ReplyID)}
	}
	for _, sid := range pt.SetIDs {
		q.sets = append(q.sets, d.port(sid))
	}
	for _, id := range pt.LineIDs {
		q.line = append(q.line, d.port(id))
	}
	for _, msg := range pt.Queue {
		q.queue = append(q.queue, d.decodeMachMessage(msg))
	}
	if pt.HasObject {
		obj, err := d.decodePortObject(pt.Object)
		if err != nil {
			return err
		}
		q.object = obj
	}
	return nil
}

func (d *snapDecoder) decodePortObject(o snapPortObject) (kernelObject, error) {
	switch o.Kind {
	case "ioMain":
		return ioMain{}, nil
	case "ioResources":
		return ioResources{}, nil
	case "powerRoot":
		return powerRoot{}, nil
	case "powerPlaneRoot":
		return powerPlaneRoot{}, nil
	case "interestObject":
		return interestObject{}, nil
	case "eventlink":
		s := o.Eventlink
		return &eventlink{peer: d.port(s.Peer), bound: d.thread(s.Bound), associated: s.Associated, wildcard: s.Wildcard, count: s.Count, threshold: s.Threshold}, nil
	case "workInterval":
		return d.workInterval(o.Work), nil
	case "powerConnection":
		return &powerConnection{m: d.m, closed: o.IOConnClos}, nil
	case "auditSession":
		return auditSessionObject{m: d.m, session: o.AuditSess}, nil
	case "taskToken":
		return taskToken{of: d.proc(o.TaskTokPID)}, nil
	case "ioEntry":
		return d.ioEntries[o.IOEntryID], nil
	case "ioWalk":
		lvls := make([]ioCursor, len(o.IOWalkLvls))
		for i, cl := range o.IOWalkLvls {
			ents := make([]*ioEntry, len(cl.EntryIDs))
			for j, eid := range cl.EntryIDs {
				ents[j] = d.ioEntries[eid]
			}
			lvls[i] = ioCursor{entries: ents, next: cl.Next, current: d.ioEntries[cl.CurrentID]}
		}
		return &ioWalk{from: d.ioEntries[o.IOWalkFrom], plane: o.IOWalkPlane, options: o.IOWalkOpts, level: lvls}, nil
	case "fileport":
		return &fileport{p: d.proc(o.FileportPID), file: d.ownedFD(o.FileportFD)}, nil
	case "kextRegistryIterator":
		return &kextRegistryIterator{obj: o.KextObjPtr}, nil
	case "kextObjPort":
		return &kextObjPort{objAddr: o.KextObjPtr, ident: o.KextObjIdent}, nil // k attached via setKextServicePorts
	case "kextInterest":
		// The kext host, whose interests name ports, is restored after the ports: the interest is
		// found once it is (setKextServicePorts).
		return kextInterestRef(o.KextIntNotifier), nil
	case "kextService":
		return kextService{class: o.KextSvcCls, obj: o.KextSvcObj, held: o.KextSvcHeld}, nil
	case "ioService":
		var drv Driver
		if o.IOSvcIndex >= 0 && o.IOSvcIndex < len(d.m.cfg.Drivers) {
			drv = d.m.cfg.Drivers[o.IOSvcIndex]
		}
		return ioService{driver: drv, index: o.IOSvcIndex}, nil
	case "ioIterator":
		var svcs []ioFound
		for _, item := range o.IOIterItems {
			switch item.Kind {
			case "entry":
				svcs = append(svcs, d.ioEntries[item.EntryID])
			case "power":
				svcs = append(svcs, powerRoot{})
			case "powerPlane":
				svcs = append(svcs, powerPlaneRoot{})
			case "resources":
				svcs = append(svcs, ioResources{})
			case "kext":
				svcs = append(svcs, kextService{class: item.Class, obj: item.ObjPtr, held: item.Held})
			case "driver":
				var drv Driver
				if item.Index >= 0 && item.Index < len(d.m.cfg.Drivers) {
					drv = d.m.cfg.Drivers[item.Index]
				}
				svcs = append(svcs, ioService{driver: drv, index: item.Index})
			}
		}
		return &ioIterator{m: d.m, services: svcs, next: o.IOIterNext}, nil
	case "ioConnection":
		switch o.IOConnKind {
		case "kext":
			uc := &kextUserClient{proc: d.proc(o.TaskTokPID), ptr: o.KextUCPtr, maps: slices.Clone(o.KextUCMaps), service: o.KextUCSvc}
			m := d.m
			class := o.KextUCSvc
			return &ioConnection{
				client:  uc,
				onClose: func() { m.ioKextConns[class]-- },
				closed:  o.IOConnClos,
			}, nil
		}
	case "kernelPort":
		kp := kernelPort{kind: o.KernelKind, of: d.proc(o.KernelOfID), thread: d.thread(o.KernelThID)}
		switch o.KernelSlot {
		case "m.hostPriv":
			kp.at = &d.m.hostPriv
		case "m.host":
			kp.at = &d.m.host
		case "m.clocks":
			kp.at = &d.m.clocks
		case "m.pset":
			kp.at = &d.m.pset
		case "m.psetControl":
			kp.at = &d.m.psetControl
		case "p.task":
			if kp.of != nil {
				kp.at = &kp.of.task
			}
		case "p.taskName":
			if kp.of != nil {
				kp.at = &kp.of.taskName
			}
		case "p.taskInspect":
			if kp.of != nil {
				kp.at = &kp.of.taskInspect
			}
		case "p.taskRead":
			if kp.of != nil {
				kp.at = &kp.of.taskRead
			}
		case "t.self":
			if kp.thread != nil {
				kp.at = &kp.thread.self
			}
		case "t.read":
			if kp.thread != nil {
				kp.at = &kp.thread.read
			}
		}
		return kp, nil
	case "excReply":
		// Threads are decoded before their ports. Reuse the thread's
		// exception so replies and send-once disposal share its lifetime.
		t := d.thread(o.ExcThreadID)
		if o.ExcDone || t == nil || t.exc == nil {
			return &excReplyPort{done: true}, nil
		}
		return &excReplyPort{proc: d.proc(o.ExcProcID), th: t, exc: t.exc}, nil
	}
	return nil, fmt.Errorf("unknown port object kind %q", o.Kind)
}

func (d *snapDecoder) decodeLocalBase(sk *snapSocket) localBase {
	return localBase{
		name:            slices.Clone(sk.Name),
		takes:           sk.Takes,
		flushed:         sk.Flushed,
		wasResized:      sk.WasResized,
		least:           sk.Least,
		bound:           sk.Bound,
		reuse:           sk.Reuse,
		reusePort:       sk.ReusePort,
		optionsWhenShut: sk.OptShut,
	}
}

func (d *snapDecoder) decodeRights(r snapRights) *rights {
	files := make([]fd, len(r.FDIDs))
	for i, id := range r.FDIDs {
		files[i] = d.ownedFD(id)
	}
	return &rights{files: files, at: r.At, size: r.Size}
}

func (d *snapDecoder) decodeLocalStream(sk *snapSocket) localStream {
	ls := localStream{
		localBase:  d.decodeLocalBase(sk),
		receiveLow: sk.ReceiveLow,
		lone:       sk.Lone,
		listening:  sk.Listening,
		backlog:    sk.Backlog,
		sends:      sk.Sends,
		peerCred:   slices.Clone(sk.PeerCred),
		listenCred: slices.Clone(sk.ListenCred),
		defunct:    sk.Defunct,
	}
	ls.buffers = sk.StreamBuffers.clone()
	ls.sendMBDelta, ls.sendMBUnknown = sk.SendMBDelta, sk.SendMBUnknown
	if len(sk.Data)+len(sk.Rights) != 0 && len(ls.buffers.Mbufs)+len(ls.buffers.Writes) == 0 {
		// Older snapshots lack the original boundaries. Reads and writes
		// continue, but proc_info must wait for the queue to drain.
		ls.buffers.Unknown = true
	}
	for _, r := range sk.Rights {
		ls.rights = append(ls.rights, d.decodeRights(r))
	}
	for _, psid := range sk.PendingIDs {
		ls.pending = append(ls.pending, d.sockets[psid])
	}
	return ls
}

func (d *snapDecoder) decodeSocket(sk *snapSocket) {
	s := d.sockets[sk.ID]
	s.pair = d.pairs[sk.PairID]
	s.peer = d.sockets[sk.PeerID]
	s.data = slices.Clone(sk.Data)
	s.cantSend = sk.CantSend
	s.cantReceive = sk.CantRecv
	s.second = sk.Second
	s.lastPID, s.lastUnique, s.lastUUID = sk.LastPID, sk.LastUnique, sk.LastUUID
	s.ioOwner, s.async = sk.IOOwner, sk.Async
	s.gone = sk.Gone
	s.draining = sk.Draining
	s.told = sk.Told
	s.privileged, s.selecting = sk.Privileged, sk.Selecting
	s.restrictions = sk.Restricted

	switch sk.ProtoKind {
	case "localStream":
		ls := d.decodeLocalStream(sk)
		s.proto = &ls
	case "dnsConn":
		dc := &dnsConn{localStream: d.decodeLocalStream(sk)}
		if sk.DNS != nil {
			dc.shared = sk.DNS.Shared
			dc.closed = sk.DNS.Closed
		}
		s.proto = dc
	case "datagrams":
		dg := &datagrams{localBase: d.decodeLocalBase(sk)}
		if sk.Datagram != nil {
			msgs := make([]datagram, len(sk.Datagram.Messages))
			for i, m := range sk.Datagram.Messages {
				msgs[i] = fromSnapDatagram(m)
				if m.With != nil {
					msgs[i].with = d.decodeRights(*m.With)
				}
			}
			dg.messages = msgs
			dg.bytes = sk.Datagram.Bytes
			dg.sends, dg.sendTimeout = sk.Datagram.Sends, sk.Datagram.SendTimeout
			if len(msgs) != 0 {
				dg.accountQueue(d.m)
			}
			dg.to = d.sockets[sk.Datagram.ToID]
			dg.reset = sk.Datagram.Reset
			dg.closed = sk.Datagram.Closed
			for _, fid := range sk.Datagram.FromIDs {
				dg.from = append(dg.from, d.sockets[fid])
			}
		}
		s.proto = dg
	case "tcp":
		if t := sk.TCP; t != nil {
			tp := &tcp{
				flow: t.Flow, anonymous: t.Anonymous, fromAny: t.FromAny,
				state: t.State, listening: t.Listening, backlog: t.Backlog,
				six: t.Six, only: t.Only, mapped: t.Mapped, linkLocal: t.LinkLocal, lone: t.Lone,
				hops: t.Hops, class: t.Class, hopped: t.Hopped, stamps: t.Stamps, service: t.Service,
				ports: t.Ports, port: t.Port, any: t.Any, far: t.Far, out: slices.Clone(t.Out),
				ending: t.Ending, first: t.First, ended: t.Ended, deaf: t.Deaf,
				finDeaf: t.FinDeaf,
				urgent:  t.Urgent,
				linger:  t.Linger, gives: t.Gives, tos: t.Tos, traffic: t.Traffic, failed: t.Failed, closed: t.Closed,
				resetBytes: t.ResetBytes, probe: d.absTime(t.ProbeNs),
				waits: d.absTime(t.WaitsNs), nodelay: t.Nodelay, ifscope: t.Ifscope, noGone: t.NoGone, reuse: t.Reuse, share: t.Share,
				alive: t.Alive, keep: t.Keep, local: slices.Clone(t.Local), distant: slices.Clone(t.Distant),
				patience: t.Patience, notSentLowat: t.NotSentLowat, necpUUID: t.NecpUUID, delegatedPID: t.DelegatedPID,
			}
			for _, pid := range t.PendingIDs {
				tp.pending = append(tp.pending, d.sockets[pid])
			}
			s.proto = tp
			if t.Probing {
				d.m.scheduleTCPProbe(s)
			}
			if t.Beyond {
				d.beyond = append(d.beyond, s)
				// A connection whose host's socket is closed, as one the host reset is: it says
				// what the host said of it last.
				tp.host = &outbound{hostConn: hostConn{m: d.m, s: s, gone: true}, said: t.Said, done: make(chan struct{})}
			}
		}
	case "udp":
		if u := sk.UDP; u != nil {
			queue := udpQueue{waiting: make([]udpDatagram, 0, len(u.Waiting))}
			for _, dg := range u.Waiting {
				queue.enqueuePacket(d.m.fromSnapUDPDatagram(dg))
			}
			m4 := make(map[ipv4McastKey]bool, len(u.Mcast4))
			for k, v := range u.Mcast4 {
				m4[ipv4McastKey{multi: k.Multi, iface: k.Iface}] = v
			}
			m6 := make(map[ipv6McastKey]bool, len(u.Mcast6))
			for k, v := range u.Mcast6 {
				m6[ipv6McastKey{addr: k.Addr, ifindex: k.Ifindex}] = v
			}
			info := u.Info
			// An IPv4 multicast can set LastOutIf to lo0 without
			// replacing a previous outside reservation (udp_output).
			if info.Headroom == udpRoomUnknown && u.Sent {
				info.Headroom = udpRoomExternal
			}
			s.proto = &udp{
				info:    info,
				tracked: u.Tracked,
				six:     u.Six, only: u.Only, mapped: u.Mapped, port: u.Port, any: u.Any, connected: u.Connected,
				far: u.Far, farOlder: u.FarOlder, udpQueue: queue, failed: u.Failed,
				reuse: u.Reuse, share: u.Share, necpUUID: u.NecpUUID, kept: maps.Clone(u.Kept),
				mcast4: m4, mcast6: m6,
				sends: u.Sends, takes: u.Takes, gives: u.Gives,
				local: slices.Clone(u.Local), distant: slices.Clone(u.Distant), ephemeral: u.Ephemeral, older: u.Older, sent: u.Sent, flow: u.Flow,
				noDefunct: u.NoDefunct,
			}
		}
	case "icmp":
		if ic := sk.ICMP; ic != nil {
			wait := make([]icmpDatagram, len(ic.Waiting))
			for i, dg := range ic.Waiting {
				wait[i] = icmpDatagram{
					data: slices.Clone(dg.Data), from: slices.Clone(dg.From),
					stamp: slices.Clone(dg.Stamp), monoStamp: slices.Clone(dg.MonoStamp),
					contStamp: slices.Clone(dg.ContStamp), beside: slices.Clone(dg.Beside),
				}
			}
			s.proto = &icmp{
				six: ic.Six, sends: ic.Sends, takes: ic.Takes, gives: ic.Gives,
				bound: ic.Bound, local: slices.Clone(ic.Local), connected: ic.Connected, distant: slices.Clone(ic.Distant),
				kept: maps.Clone(ic.Kept), filter6: ic.Filter6, waiting: wait, failed: ic.Failed, pgid: ic.PGID,
				raw: ic.Raw, proto: ic.Proto, cksum: ic.CksumAt - 1, flow: ic.Flow, noDefunct: ic.NoDefunct,
			}
			if pr := s.proto.(*icmp); !ic.Raw && ic.Proto == 0 { // of a snapshot from before raw sockets
				pr.proto = protoICMP
				if ic.Six {
					pr.proto = protoICMPv6
				}
				if _, ok := pr.kept[[2]uint64{levelSix, 4}]; !ok && pr.kept != nil {
					pr.kept[[2]uint64{levelSix, 4}] = 0xFFFFFFFF // IPV6_UNICAST_HOPS, not kept then: the kernel's
				}
			}
			d.m.rips = append(d.m.rips, s)
		}
	case "kernControl":
		if sk.Control != nil {
			kc := d.decodeKernControl(sk.Control)
			if kc.part == agentsID && !kc.boundOnly {
				kc.agentSocket = s
			} else if kc.nstat.Providers != 0 {
				d.m.nstatWatch(s)
			}
			s.proto = kc
		}
	case "route":
		rs := &routeSock{family: sk.Family, skipSelf: sk.RouteSkip, disconnected: sk.RouteLost}
		for _, kd := range sk.Kernel {
			rs.messages = append(rs.messages, fromSnapDatagram(kd))
		}
		s.proto = rs
	case "event":
		es := &eventSock{}
		if ef := fromSnapEventFilter(sk.Events); ef != nil {
			es.eventFilter = *ef
		}
		for _, kd := range sk.Kernel {
			es.messages = append(es.messages, fromSnapDatagram(kd))
		}
		s.proto = es
	}
}

func (d *snapDecoder) decodeKernControl(skc *snapKernControl) *kernControl {
	kc := &kernControl{boundOnly: skc.BoundOnly, nstat: skc.Nstat.clone(), receiveTime: skc.ReceiveTime, part: skc.Part, unit: skc.Unit, holds: skc.Holds, manyAgents: skc.ManyAgents}
	if kc.part == agentsID {
		if prev := d.agentUnits[kc.unit]; prev != nil {
			return prev
		}
		if d.agentUnits == nil {
			d.agentUnits = make(map[uint32]*kernControl)
		}
		d.agentUnits[kc.unit] = kc
	}
	for _, a := range skc.Answers {
		kc.answers = append(kc.answers, slices.Clone(a))
	}
	for _, ag := range skc.Agents {
		if ag == nil {
			continue
		}
		kc.agents = append(kc.agents, fromSnapNetAgent(ag))
	}
	return kc
}

func (d *snapDecoder) decodeUserKqueue(uq *snapUserKqueue) {
	k := d.kqs[uq.ID]
	k.eventSize = uq.EventSize
	for _, n := range uq.Notes {
		// Older snapshots marked all filesystem watches permanently idle.
		if n.Event.Filter == filterFS {
			n.Never = false
			n.Event.Flags |= evClear
			n.Event.Data = 0
		}
		var vw *vnodeWatch
		if n.Vnode != nil {
			vw = &vnodeWatch{
				file: d.remapHF(n.Vnode.File, n.Vnode.FileLoc),
				path: n.Vnode.Path, ident: n.Vnode.Ident, want: n.Vnode.Want, got: n.Vnode.Got, dispatched: n.Vnode.Dispatched,
			}
		}
		k.notes = append(k.notes, &knote{
			event: fromSnapKevent(n.Event), flags: n.Flags, disabled: n.Disabled, deferred: n.Deferred, last: n.Last, active: n.Active,
			deadline: d.absTime(n.DeadlineNs), period: n.Period, once: n.Once, seen: n.Seen, fresh: n.Fresh, never: n.Never,
			signals: n.Signals, fsEvents: n.FSEvents, procEvents: n.ProcEvents, vnode: vw, port: d.port(n.PortID),
			vanish: n.Vanish, vanished: n.Vanished,
		})
	}
}

// Earlier snapshots did not count references to image files or stdio.
// Count each owner once, including rights in transit. A pipeOp's own
// descriptor is borrowed, unlike the descriptors it sends.
func (d *snapDecoder) ownedFD(id uint32) fd {
	f := d.fds[id]
	switch f.(type) {
	case nil, *hostFileFD, interface{ isShared() bool }:
		// These files already have an independent reference count.
	default:
		if d.fdOwners == nil {
			d.fdOwners = make(map[fd]int)
		}
		d.fdOwners[f]++
	}
	return f
}

func (d *snapDecoder) decodeFD(fdS *snapFD) error {
	f := d.fds[fdS.ID]
	b := f.base()
	b.path = fdS.Path
	b.pos = fdS.Pos
	b.flags = fdS.Flags
	b.noSigpipe = fdS.NoSigpipe
	b.state = d.statuses[fdS.StatusID]

	switch v := f.(type) {
	case *hostFileFD:
		v.names = slices.Clone(fdS.Names)
		v.entries = maps.Clone(fdS.DirInfo)
		v.fseGone = fromSnapFSEPart(fdS.FSEGone)
		// A dup or a descriptor inherited by fork shares the same
		// open file description, including its host offset.
		if h, ok := d.reopened[fdS.StatusID]; ok {
			copy, err := syscall.Dup(h)
			if err != nil {
				return err
			}
			syscall.CloseOnExec(copy)
			v.host = copy
			if b.state != nil && b.state.regular != nil {
				b.state.regular.track(v)
			}
			break
		}
		hostFlags := int(fdS.Access&3) | syscall.O_CLOEXEC
		if b.state != nil && b.state.flags&flagAppend != 0 {
			hostFlags |= syscall.O_APPEND
		}
		switch fdS.HostKind {
		case "dev":
			h, err := syscall.Open(fdS.DevPath, int(v.flags&3)|syscall.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("reopen %s: %w", fdS.DevPath, err)
			}
			v.host = h
		case "mount":
			if fdS.HostLoc.MountIdx >= 0 && fdS.HostLoc.MountIdx < len(d.m.mounts) {
				mt := &d.m.mounts[fdS.HostLoc.MountIdx]
				rel := cleanRel(fdS.HostLoc.Rel)
				// The guest's descriptor holds no access mode: the host's does (see accessMode).
				var (
					h   int
					err error
				)
				if fdS.Access&3 != 0 && mt.hasOverlay() {
					if err = mt.ensureUpper(d.m, rel); err == nil {
						h, err = openInRoot(mt.root, rel, hostFlags, 0)
					}
				} else if mt.hasOverlay() {
					h, err = mt.overlayOpenRead(rel, hostFlags)
				} else {
					h, err = openInRoot(mt.root, rel, hostFlags, 0)
				}
				if err == nil {
					if fdS.SeekPos > 0 {
						_, _ = syscall.Seek(h, fdS.SeekPos, io.SeekStart)
					}
					v.host = h
				} else {
					v.host = -1
				}
			}
		case "unlinked":
			h, err := d.reopenUnlinked(fdS, hostFlags)
			if err != nil {
				return fmt.Errorf("reopen unlinked file: %w", err)
			}
			v.host = h
		case "guestExe":
			var exePath string
			for _, p := range d.m.procs {
				if p.exePath != "" {
					exePath = p.exePath
					break
				}
			}
			if exePath != "" {
				if h, err := syscall.Open(exePath, int(v.flags&3)|syscall.O_CLOEXEC, 0); err == nil {
					if fdS.SeekPos > 0 {
						_, _ = syscall.Seek(h, fdS.SeekPos, io.SeekStart)
					}
					v.host = h
				} else {
					v.host = -1
				}
			} else {
				v.host = -1
			}
		default:
			v.host = -1
		}
		if v.host >= 0 && (fdS.HostKind == "mount" || fdS.HostKind == "unlinked") {
			d.m.retainRegular(v, fdS.Access)
		}
		if v.host >= 0 && fdS.StatusID != 0 {
			if d.reopened == nil {
				d.reopened = make(map[uint32]int)
			}
			d.reopened[fdS.StatusID] = v.host
		}
	case *stdioFile:
	case *dirFile:
		v.names = slices.Clone(fdS.Names)
		v.entries = maps.Clone(fdS.DirInfo)
		v.inode = fdS.Inode
		if v.path != "" && d.m.cfg.System != nil {
			if sf, err := away(d.m.clock, func() (SystemFile, error) { return d.m.cfg.System(v.path) }); err == nil && sf.Dir {
				v.readDir = sf.ReadDir
			}
		}
	case *dataFile:
		v.inode = fdS.Inode
		v.data = slices.Clone(fdS.Data)
	case *cacheFile:
		v.inode = fdS.Inode
		if v.path != "" && d.m.cfg.System != nil {
			if sf, err := away(d.m.clock, func() (SystemFile, error) { return d.m.cfg.System(v.path) }); err == nil && sf.File != nil {
				v.cache = sf.File
			}
		}
		if v.cache == nil && v.path != "" {
			if cf := d.cacheFile(v.path); cf != nil {
				v.cache = cf
			}
		}
	case *shmFile:
		v.shared = d.shared(fdS.SharedID)
		// Each open file is decoded once. Its status includes every
		// duplicate, including those in snapshots predating VM tracking.
		if v.shared == nil || b.state == nil {
			return errors.New("missing POSIX shared memory object or open status")
		}
		v.shared.shmOpens += b.state.descriptors
	case *symlinkFD:
		v.target = fdS.SymTarget
		if fdS.SymID != (snapHostFile{}) {
			v.lockID = d.remapHF(fdS.SymID, fdS.SymIDLoc)
		}
		v.inode = fdS.Inode
		v.system = fdS.SymSystem
		if !fdS.SymSystem && fdS.SymLoc.MountIdx >= 0 && fdS.SymLoc.MountIdx < len(d.m.mounts) {
			v.root = d.m.mounts[fdS.SymLoc.MountIdx].root
			v.rel = fdS.SymLoc.Rel
		}
	case *pipeFD:
		v.refs = fdS.Refs
		v.pipe = d.pipes[fdS.PipeID]
		v.both = fdS.Both
	case *socketFD:
		v.refs = fdS.Refs
		v.sock = d.sockets[fdS.SockID]
	case *ttyFD:
		v.refs = fdS.Refs
		v.tty = d.ttys[fdS.TTYID]
		v.first = fdS.First
		v.own = fdS.Own
		v.dead = fdS.Dead
	case *semFD:
		v.refs = fdS.Refs
		v.sem = d.sems[fdS.SemID]
	case *userKqueue:
		// Notes & changes populated by decodeUserKqueue; fdBase set above.
	case *necpSession:
		if dec := fromSnapNecpSession(fdS.Necp); dec != nil {
			dec.fdBase = *b
			*v = *dec
		}
	case *necpClientFD:
		if dec := fromSnapNecpClientFD(fdS.NecpCli); dec != nil {
			dec.fdBase = *b
			*v = *dec
		}
	case *nexusController:
		if dec := fromSnapNexusController(fdS.Nexus); dec != nil {
			dec.fdBase = *b
			*v = *dec
		}
	case *fseWatcher:
		v.refs = fdS.Refs
	case *fseDeviceFD:
		v.refs = fdS.Refs
	}
	return nil
}

// The second argument is in X1, or X2 for syscall(number, ...).
func (ts *snapThread) psynchSequence() uint64 {
	if ts.Regs.X[16] == 0 && ts.Arg0 != 0 {
		return ts.Regs.X[2]
	}
	return ts.Regs.X[1]
}

// Snapshots predating CondSequences kept the L sequence for each
// waiter and the original (L,S) pair in its blocked syscall. Rebuild
// the queue as a whole before taking any signals or timeouts.
func (ps *snapProcess) restoreConds(p *Process) {
	p.conds = map[uint64]*condvar{}
	for addr, seq := range ps.CondSequences {
		p.conds[addr] = &condvar{lseq: seq[0], sseq: seq[1]}
	}
	for i := range ps.Threads {
		t := &ps.Threads[i]
		if t.State != waiting || t.Kind != waitCond {
			continue
		}
		if _, ok := ps.CondSequences[t.Key]; ok {
			continue
		}
		// limit(diverge): Old snapshots omit condition waits completed after the last saved L,S pair, so the last wake can miss ECVCLEARED.
		ls := t.psynchSequence()
		s := uint32(ls>>32) & rwCount
		cv := p.conds[t.Key]
		if cv == nil {
			p.conds[t.Key] = &condvar{lseq: t.CondSeq, sseq: s}
			continue
		}
		if seqHigher(t.CondSeq, cv.lseq) {
			cv.lseq = t.CondSeq
		}
		if seqHigher(s, cv.sseq) {
			cv.sseq = s
		}
	}
	for addr, pp := range ps.Conds {
		if len(pp) == 0 {
			continue
		}
		cv := p.conds[addr]
		onlyPreposts := cv == nil
		if onlyPreposts {
			cv = &condvar{lseq: pp[0].Hi}
			p.conds[addr] = cv
		}
		cv.preposts = make([]condPrepost, len(pp))
		var count uint32
		for i, cp := range pp {
			cv.preposts[i] = condPrepost{hi: cp.Hi, rem: cp.Rem, port: cp.Port}
			count += uint32(cp.Rem)
			if seqHigher(cp.Hi, cv.lseq) {
				cv.lseq = cp.Hi
			}
		}
		if onlyPreposts {
			// limit(diverge): Old snapshots with only preposts cannot identify other user-space waiters still entering psynch_cvwait.
			cv.sseq = cv.lseq - count*condIncrement
		}
	}
}

// Old snapshots could leave a caught, unblocked signal pending on
// a lock waiter. Resume the interruption without reposting to kqueue.
func (p *Process) resumeLockSignals() {
	if p.exited || p.stopped {
		return
	}
	for i, s := range p.pending {
		if p.sigactions[s.sig].handler <= sigIgnore {
			continue
		}
		t := s.to
		if t == nil {
			t = p.signalThread(s)
		}
		if t == nil || t.state != waiting || t.suspendCount != 0 || !s.takes(t) {
			continue
		}
		switch t.kind {
		case waitMutex, waitCond, waitUlock, waitRWLock:
			p.pending[i].to = t
			p.interrupt4(t, s.sig)
		}
	}
}

func (d *snapDecoder) decodeSignal(s snapPendingSignal) pendingSignal {
	return pendingSignal{
		sig: s.Sig, code: s.Code, status: s.Status, pid: s.PID, uid: s.UID,
		to: d.thread(s.ToTID), threadOnly: s.ThreadOnly, addr: s.Addr, excCode: s.ExcCode, esr: s.ESR, fault: s.Fault,
	}
}

// Older snapshots saved only the two commpage data pages. Rebuild the
// reservations when absent, but never overwrite an old user mapping or
// accept a hole in a split guard. Check this before creating an engine.
func (p *Process) restoreVMReservations(pages []snapPageRef) error {
	for _, ref := range pages {
		if va := ref.VPN * pageSize; reservedAddress(va) && !commPageData(va) {
			return fmt.Errorf("snapshot page at %#x in reserved VM space", va)
		}
	}
	next := uint64(commPageNest)
	for _, r := range p.regions {
		if r.kind != reservedRegion {
			if r.start < gpuEnd && r.end > commPageNest {
				return fmt.Errorf("snapshot mapping at %#x overlaps reserved VM space", r.start)
			}
			continue
		}
		base, limit := uint64(commPageNest), uint64(gpuStart)
		if next >= gpuStart {
			base, limit = gpuStart, gpuEnd
		}
		if r.start != next || r.end <= next || r.end > limit || r.end%pageSize != 0 ||
			r.into != next-base || r.prot() != 0 || r.maxProt() != 0 ||
			r.shared != nil || r.data != nil || r.file != nil {
			return fmt.Errorf("invalid snapshot VM reservation at %#x", r.start)
		}
		next = r.end
	}
	switch next {
	case commPageNest:
		p.reserveVM()
	case gpuEnd:
	default:
		return fmt.Errorf("incomplete snapshot VM reservations at %#x", next)
	}
	return nil
}

func (d *snapDecoder) decodeProcess(ps *snapProcess) error {
	p := d.procs[ps.ID]
	sysAny, err := decodeAnyGob(ps.SysctlsGob)
	if err != nil {
		return fmt.Errorf("decode process %s sysctls: %w", ps.Name, err)
	}
	sysMap, _ := sysAny.(map[string]any)
	exe := slices.Clone(ps.Exe)
	if exe == nil && ps.Path != "" && ps.Path != GuestExe && d.m.cfg.Program != nil {
		if loaded, _, err := away3(d.m.clock, func() ([]byte, bool, error) { return d.m.cfg.Program(ps.Path) }); err == nil {
			exe = loaded
		}
	}

	p.pid = ps.PID
	p.uid, p.gid = ps.UID, ps.GID
	p.groups, p.listed = slices.Clone(ps.Groups), slices.Clone(ps.Listed)
	p.name, p.label, p.cwd = ps.Name, ps.Label, ps.Cwd
	p.exe, p.path, p.exePath = exe, ps.Path, ps.ExePath
	p.identity, p.entitlements, p.entitlementsDER, p.signature = ps.Identity, ps.Entitlements, slices.Clone(ps.EntitleDER), slices.Clone(ps.Signature)
	p.signed, p.platform, p.signedFlags, p.extraCSFlags = ps.Signed, ps.Platform, ps.SignedFlags, ps.ExtraCSFlags
	p.platformID, p.sdk, p.textOff = ps.PlatformID, ps.SDK, ps.TextOff
	p.team, p.cdhash = ps.Team, ps.CdHash
	p.qtnID, p.qtnFlags, p.cpumonFatal = slices.Clone(ps.QtnID), ps.QtnFlags, ps.CPUMonFatal
	p.responsible = responsibleToken{
		uid: ps.Responsible.UID, gid: ps.Responsible.GID, pid: ps.Responsible.PID,
		version: ps.Responsible.Version, unique: ps.Responsible.Unique,
	}
	p.sandboxRefs = cloneMapOrNew(ps.SandboxRefs)
	p.sandboxNote = ps.SandboxNote
	p.nextSandboxRef = ps.NextSBRef
	p.cache = d.m.cfg.Cache
	p.dyld = d.m.dyld
	p.mounts = d.m.mounts
	p.system = d.m.cfg.System
	p.os = maps.Clone(ps.OS)
	p.trace, p.survey, p.vaultPassed = d.cfg.Trace || ps.Trace, d.cfg.Survey || ps.Survey, ps.VaultPassed
	p.brk = ps.Brk
	p.fds = map[uint64]fd{}
	for fdNum, fid := range ps.FDs {
		p.fds[fdNum] = d.ownedFD(fid)
	}
	p.nextPort = ps.NextPort
	p.exited, p.exitedDone, p.early = ps.Exited, ps.ExitedDone, ps.Early
	p.taskName, p.taskInspect = d.port(ps.TaskNameID), d.port(ps.TaskInspID)
	p.becoming, p.stopped, p.stopTold, p.continued, p.stopSignal = ps.Becoming, ps.Stopped, ps.StopTold, ps.Continued, ps.StopSig
	p.pastEnd, p.controlt, p.detached, p.demanded = ps.PastEnd, ps.ControlT, ps.Detached, ps.Demanded
	p.socketsTaken = cloneMapOrNew(ps.SocksTaken)
	job, err := fromSnapJob(ps.Plist)
	if err != nil {
		return fmt.Errorf("decode process %s plist: %w", ps.Name, err)
	}
	p.plist = job
	p.events = map[string]map[string]*xpcDictionary{}
	for k, ev := range ps.Events {
		em := map[string]*xpcDictionary{}
		for nm, sd := range ev {
			if sd != nil && !sd.Removed {
				if dict, err := xpcDecode(sd.Data, sd.Ports); err == nil {
					em[nm] = dict
				}
			} else {
				em[nm] = nil
			}
		}
		p.events[k] = em
	}
	for name, sd := range ps.Bootstraps {
		dict, err := xpcDecode(sd.Data, nil)
		if err != nil {
			return fmt.Errorf("decode process %s bootstrap of %s: %w", ps.Name, name, err)
		}
		if p.bootstraps == nil {
			p.bootstraps = map[string]*xpcDictionary{}
		}
		p.bootstraps[name] = dict
	}
	p.bootstrapNames = cloneMapOrNew(ps.BootNames)
	p.systemSession = ps.SysSession
	p.initialDomain = ps.BootDomain
	if p.initialDomain == 0 { // snapshots predating stored bootstrap domains
		p.initialDomain = initialBootstrap(p.uid, p.plist, p.systemSession)
	}
	if p.initialDomain == bootstrapOtherUser {
		p.domain = d.userDomain(ps.Domain)
		if p.plist != nil && p.plist.Agent {
			p.plist.domain = p.domain
		}
	}
	p.loginPrompt = ps.LoginPrompt
	p.userSession = ps.UserSession
	p.streamsAsked = cloneMapOrNew(ps.StreamsAsk)
	p.eventTokens = cloneValues(ps.EventTokens, maps.Clone)
	p.eventDirty = maps.Clone(ps.EventDirty)
	if len(ps.EventPolls) != 0 {
		p.eventPolls = make(map[string]carried, len(ps.EventPolls))
		for stream, c := range ps.EventPolls {
			right := d.decodeCarried(c)
			if right.port == nil {
				return fmt.Errorf("missing port %d for event poll %q", c.PortID, stream)
			}
			p.eventPolls[stream] = right
		}
	}
	if len(ps.EventPorts) != 0 {
		p.eventPorts = make(map[string]*service, len(ps.EventPorts))
		for stream, sv := range ps.EventPorts {
			q := d.port(sv.PortID)
			if q == nil {
				return fmt.Errorf("missing port %d for event stream %q", sv.PortID, stream)
			}
			p.eventPorts[stream] = &service{provider: p, port: q, active: sv.Active}
		}
	}
	p.coalitions, p.systemAudit, p.auditAsid, p.auditMasks = ps.Coalitions, ps.SysAudit, ps.AuditAsid, ps.AuditMasks
	p.exitCode, p.exitWhole, p.endSignal = ps.ExitCode, ps.ExitWhole, ps.EndSignal
	p.crash, p.crashInfo = ps.Crash, slices.Clone(ps.CrashInfo)
	p.itimer = intervalTimer{due: d.absTime(ps.ITimerDue), interval: ps.ITimerInt}
	p.fault, p.faultKind, p.checkProt, p.resume = ps.Fault, ps.FaultKind, ps.CheckProt, ps.Resume
	p.nextThread, p.yield, p.waits = ps.NextThread, ps.Yield, ps.Waits
	p.semaphores = cloneMapOrNew(ps.Semaphores)
	p.oldMutexes = !ps.ExactMutexes
	p.handoffs = cloneMapOrNew(ps.MutexHandoffs)
	for addr, n := range ps.Handoffs {
		if n > 0 {
			// limit(diverge): Old snapshots omit the sequence of a mutex handoff, so the next arriving waiter may consume it.
			p.handoffs[addr] = mutexHandoff{Count: n, Unsequenced: true}
		}
	}
	ps.restoreConds(p)
	p.kqueues, p.served = map[uint64]*kqueue{}, nil
	for kqID, sk := range ps.Kqueues {
		p.kqueues[kqID] = d.decodeProcKqueue(sk)
	}
	p.rwlocks = map[uint64]*rwlock{}
	for key, srw := range ps.RWLocks {
		rwl := &rwlock{
			lastUnlock:   srw.LastUnlock,
			lastSeqWord:  srw.LastSeqWord,
			nextSeqWord:  srw.NextSeqWord,
			overlapGuard: srw.OverlapGuard,
			resetSeen:    srw.ResetSeen,
			preposts:     srw.Preposts,
			prepostL:     srw.PrepostL,
			prepostS:     srw.PrepostS,
		}
		for qi := range srw.Queues {
			for _, w := range srw.Queues[qi] {
				rwl.queues[qi] = append(rwl.queues[qi], rwWaiter{seq: w.Seq, t: d.thread(w.TID)})
			}
		}
		p.rwlocks[key] = rwl
	}
	p.names = map[uint32]*right{}
	p.named = map[*port]uint32{}
	for name, r := range ps.Names {
		q := d.port(r.PortID)
		p.names[name] = &right{port: q, receive: r.Receive, sends: r.Sends, once: r.Once, deadName: d.port(r.DeadNameID), sendPossible: r.SendPossible}
		if q != nil && r.SendPossible == portSPRequest {
			q.armedSend = true
		}
		if q != nil && (r.Receive || r.Sends > 0) && !r.Once {
			p.named[q] = name
		}
	}
	p.eventData = ps.EventData
	p.ignored = cloneMapOrNew(ps.Ignored)
	for i := range ps.SigActions {
		sa := ps.SigActions[i]
		p.sigactions[i] = sigAction{handler: sa.Handler, tramp: sa.Tramp, mask: sa.Mask, flags: sa.Flags}
	}
	p.rlimits = cloneMapOrNew(ps.Rlimits)
	p.cmask, p.cmaskSet = ps.Cmask, ps.CmaskSet
	p.sfiManaged = ps.SFIManaged
	p.nice, p.darwinBG, p.darwinBGExt, p.caClientWork = ps.Nice, ps.DarwinBG, ps.DarwinBGExt, ps.CAClientWork
	p.kind, p.kindUnknown, p.role = ps.Kind, ps.KindUnknown, ps.Role
	p.managed = ps.Managed
	p.iopolicies = cloneMapOrNew(ps.IOPolicies)
	p.wqOpen, p.wqPending = ps.WQOpen, slices.Clone(ps.WQPending)
	p.wqAllowSigmask = ps.WQAllowSigmask
	p.threadStart, p.wqThread, p.pthreadSize = ps.ThreadStart, ps.WQThread, ps.PthreadSize
	p.tsdOffset, p.portOffset, p.dispatchQOffset = ps.TSDOffset, ps.PortOffset, ps.DispatchQOffset
	p.log = notes{}
	for _, l := range ps.Log[max(0, len(ps.Log)-noteKeep):] {
		p.log.add(noteEntry{text: l, thread: -1})
	}
	p.unknown = map[unknownMIG]int{}
	p.sysctls = sysMap
	p.stdout.WriteString(ps.Stdout)
	p.stderr.WriteString(ps.Stderr)
	p.usage = usage{events: ps.TaskEvents, wakes: ps.Wakes, writes: ps.Writes, user: ps.UsageUser, system: ps.UsageSys, minor: ps.UsageMinor, major: ps.UsageMajor, peak: ps.UsagePeak}
	p.charged = ps.Charged
	p.exitTicks, p.endResident, p.childUsage = ps.ExitTicks, ps.EndResident, ps.ChildUsage
	p.childrenUsed = used{
		user: time.Duration(ps.ChildUsed.User), system: time.Duration(ps.ChildUsed.System),
		most: ps.ChildUsed.Most, minor: ps.ChildUsed.Minor, major: ps.ChildUsed.Major, waits: ps.ChildUsed.Waits,
		signals: ps.ChildUsed.Signals, involuntary: ps.ChildUsed.Involuntary,
	}
	p.parent = d.proc(ps.ParentID)
	p.groupOrder = ps.GroupOrder
	d.m.groupSeq = max(d.m.groupSeq, p.groupOrder)
	p.pgroup, p.session, p.execed = ps.PGroup, ps.Session, ps.Execed
	p.began = d.absTime(ps.BeganNs)
	p.startedAt = d.m.clock.toWall(p.began) // by the time of day as it stands: a snapshot keeps the machine's clock
	if ps.KillSet || ps.KillDelay != 0 {
		p.legacyKillAt = p.began.Add(ps.KillDelay)
		p.legacyStopping = ps.LegacyStop
	}
	p.taskRead = d.port(ps.TaskReadID)
	p.policy = taskPolicy{suppression: ps.Policy.Suppression, role: ps.Policy.Role, base: ps.Policy.Base, override: ps.Policy.Override}
	p.target = d.thread(ps.TargetTID)
	for i, c := range ps.Registered {
		p.registered[i] = d.decodeCarried(c)
	}
	p.control = ps.Control
	p.dirtying, p.fdRoom = dirtyTracking(ps.Dirtying), ps.FDRoom
	p.networkUUID = ps.NetworkUUID
	p.lineage = lineage{
		uuid: ps.Lineage.UUID, unique: ps.Lineage.Unique, parentUnique: ps.Lineage.ParentUnique,
		version: ps.Lineage.Version, parentVersion: ps.Lineage.ParentVersion,
	}
	p.task, p.started, p.argc, p.ppid, p.reaped = d.port(ps.TaskID), ps.Started, ps.Argc, ps.PPID, ps.Reaped
	p.stdio = d.proc(ps.StdioID)
	if p.stdio == nil {
		p.stdio = p
	}
	p.cloexec = cloneMapOrNew(ps.Cloexec)
	p.guards = cloneMapOrNew(ps.Guards)
	p.guardVals = cloneMapOrNew(ps.GuardVals)
	p.images = slices.Clone(ps.Images)
	p.appClient = d.proc(ps.AppClientID)
	p.appInstance = ps.AppInstance
	for _, aid := range ps.AppInstanceIDs {
		if ap := d.proc(aid); ap != nil {
			p.appInstances = append(p.appInstances, ap)
		}
	}
	if len(ps.AppServices) > 0 {
		p.appServices = make(map[string]*service, len(ps.AppServices))
		for name, sv := range ps.AppServices {
			s := &service{provider: d.proc(sv.ProviderID), port: d.port(sv.PortID), active: sv.Active, failing: sv.Failing}
			if s.failing != "" {
				d.m.armFailing(p, s)
			}
			p.appServices[name] = s
		}
	}
	for _, ae := range ps.AIO {
		p.aio = append(p.aio, &aioEntry{byEvent: ae.ByEvent, cb: ae.CB, fd: ae.FD, err: ae.Err, ret: ae.Ret})
	}
	p.pageWise = ps.PageWise
	if len(ps.Along) > 0 {
		p.along = make(map[uint64]struct{}, len(ps.Along))
		for _, vpn := range ps.Along {
			p.along[vpn] = struct{}{}
		}
	}
	p.special = map[int32]specialPort{}
	for k, pid := range ps.Special {
		p.special[k] = specialPort{port: d.port(pid)}
	}
	p.excPorts = map[int]excAction{}
	for k, ea := range ps.ExcPorts {
		p.excPorts[k] = excAction{port: d.port(ea.PortID), behavior: ea.Behavior, flavor: ea.Flavor}
	}
	for _, rs := range ps.Restartable {
		p.restartable = append(p.restartable, restartable{from: rs.From, to: rs.To, back: rs.Back})
	}
	p.ring = fromSnapReclaimRing(ps.Ring)
	p.clofork = cloneMapOrNew(ps.Clofork)
	for i := range ps.Attached {
		at := ps.Attached[i]
		p.attached[i] = attachment{at: at.At, id: at.ID, in: at.In}
	}
	for _, su := range ps.SemUndo {
		p.semUndo = append(p.semUndo, semUndo{set: su.Set, num: su.Num, by: su.By})
	}
	p.cpu = cpuTimes{
		timers: [2]cpuTimer{
			{left: time.Duration(ps.CPU.Timers[0].Left), interval: time.Duration(ps.CPU.Timers[0].Interval)},
			{left: time.Duration(ps.CPU.Timers[1].Left), interval: time.Duration(ps.CPU.Timers[1].Interval)},
		},
		limit: ps.CPU.Limit, limited: ps.CPU.Limited,
		looked: d.absTime(ps.CPU.LookedNs), spun: ps.CPU.Spun, counting: ps.CPU.Counting, until: d.absTime(ps.CPU.UntilNs),
	}
	p.sugid = ps.Sugid
	p.privexec = ps.Privexec
	if ps.Raising != nil {
		o := *ps.Raising
		p.raising = &o
	}
	p.others = fromSnapOtherIDs(ps.Others)
	if ps.Itself != nil {
		p.itself = &identity{
			uid: ps.Itself.UID, gid: ps.Itself.GID,
			groups: slices.Clone(ps.Itself.Groups), listed: slices.Clone(ps.Itself.Listed),
			others: fromSnapOtherIDs(ps.Itself.Others),
		}
	}
	p.extensions = fromSnapExtensions(ps.Extensions)
	p.profile = ps.Profile
	p.cacheDir = ps.CacheDir
	p.cachePaths = map[string]dyldcache.File{}
	for _, cpath := range ps.CachePaths {
		if cf := d.cacheFile(cpath); cf != nil {
			p.cachePaths[cpath] = cf
		} else if d.m.cfg.System != nil {
			if sf, err := away(d.m.clock, func() (SystemFile, error) { return d.m.cfg.System(cpath) }); err == nil && sf.File != nil {
				p.cachePaths[cpath] = sf.File
			}
		}
	}
	p.inodes = cloneMapOrNew(ps.Inodes)
	p.slide, p.slideSet, p.imageInfo = ps.Slide, ps.SlideSet, ps.ImageInfo
	p.internalPages, p.externalPages = ps.InternalPages, ps.ExternalPages
	p.reusablePages = ps.ReusablePages
	p.dirs = ps.TaskDirs
	p.footprint = ps.Physical
	p.leafPages = make(map[uint64]uint16)
	p.mapped = map[uint64]pageSource{}

	p.execSignals = ps.ExecSignals
	for _, sig := range ps.Pending {
		p.pending = append(p.pending, d.decodeSignal(sig))
	}

	// The engine creates fresh page tables and replaces legacy commpage entries.
	for _, rs := range ps.Regions {
		if !p.exited && (rs.Name == "pagetables" || rs.Name == "commpage") {
			continue
		}
		r := &region{
			noRead: rs.NoRead, readOnly: rs.ReadOnly, noRun: rs.NoRun, copied: rs.Copied, forked: rs.Forked,
			start: rs.Start, end: rs.End, kind: rs.Kind, shared: d.shared(rs.SharedID),
			off: rs.Off, name: rs.Name, deny: rs.Deny, into: rs.Into, touched: rs.Touched, vmID: rs.VMID, fileMap: rs.FileMap,
			userWires: rs.UserWires, behavior: rs.Behavior, inherits: rs.Inherits, ioKit: rs.IOKit, purgeable: rs.Purgeable, debugEmpty: rs.DebugEmpty, volatile: rs.Volatile, tag: rs.Tag,
		}
		if rs.MapsFile != (snapHostFile{}) {
			r.mapsFile = d.remapHF(rs.MapsFile, rs.MapsFileLoc)
		}

		switch rs.DataKind {
		case "dyld":
			if rs.DataOff+rs.DataLen <= len(p.dyld) {
				r.data = p.dyld[rs.DataOff : rs.DataOff+rs.DataLen]
			}
		case "exe":
			if rs.DataOff+rs.DataLen <= len(p.exe) {
				r.data = p.exe[rs.DataOff : rs.DataOff+rs.DataLen]
			}
		case "raw":
			r.data = slices.Clone(rs.RawData)
		}
		if rs.FilePath != "" {
			if d.m.cfg.System != nil {
				if sf, err := away(d.m.clock, func() (SystemFile, error) { return d.m.cfg.System(rs.FilePath) }); err == nil && sf.File != nil {
					r.file = sf.File
				}
			}
			if r.file == nil {
				r.file = p.cachePaths[rs.FilePath]
			}
		}
		p.regions = append(p.regions, r)
	}

	// Create engine, restore mapped memory & commpage & thread contexts for live processes.
	if !p.exited {
		if err := p.restoreVMReservations(ps.Pages); err != nil {
			return err
		}
		uc, err := newEngine(d.m.backend, p)
		if err != nil {
			return err
		}
		p.uc = uc
		if err := p.setupMMU(); err != nil {
			return err
		}
		p.uc.setReg(regCPACREL1, 3<<20)
		p.setupCommpage()

		if ve, ok := p.uc.(*vmEngine); ok {
			batch := make([]vmPageRestore, 0, len(ps.Pages))
			for _, ref := range ps.Pages {
				if _, already := p.mapped[ref.VPN]; already {
					continue
				}
				va := ref.VPN * pageSize
				if ref.BlobIdx == -2 {
					r := p.findRegion(va)
					if r != nil && r.shared != nil {
						p.mapped[ref.VPN] = ref.Source
						p.uc.memMapHost(va, r.shared.data, r.off+(va-r.start), pageSize, p.pageProt(ref.VPN, ref.Prot))
					}
					continue
				}
				var data []byte
				if ref.BlobIdx >= 0 {
					data = d.snap.pageBytes(ref.BlobIdx)
				}
				if ref.Prot&2 == 0 && ref.BlobIdx >= -1 {
					// Not to be written: one frame for every process that has these bytes
					// there, as the shared cache's pages were before the save (shareCachePages).
					f, ok := d.frames[ref.BlobIdx]
					if !ok {
						if d.frames == nil {
							d.frames = map[int32]uint64{}
						}
						f = vmNewFrame(data)
						d.frames[ref.BlobIdx] = f
					}
					batch = append(batch, vmPageRestore{vpn: ref.VPN, prot: ref.Prot, frame: f})
					p.mapped[ref.VPN] = ref.Source
					continue
				}
				batch = append(batch, vmPageRestore{vpn: ref.VPN, prot: ref.Prot, data: data})
				p.mapped[ref.VPN] = ref.Source
			}
			ve.restorePagesBatch(batch)
		} else {
			for _, ref := range ps.Pages {
				if _, already := p.mapped[ref.VPN]; already {
					continue
				}
				va := ref.VPN * pageSize
				if ref.BlobIdx == -2 {
					r := p.findRegion(va)
					if r != nil && r.shared != nil {
						p.mapped[ref.VPN] = ref.Source
						p.uc.memMapHost(va, r.shared.data, r.off+(va-r.start), pageSize, p.pageProt(ref.VPN, ref.Prot))
					}
					continue
				}
				p.uc.memMap(va, pageSize, ref.Prot)
				if ref.BlobIdx >= 0 {
					p.uc.memWrite(va, d.snap.pageBytes(ref.BlobIdx))
				}
				p.mapped[ref.VPN] = ref.Source
			}
		}
	}
	for page, src := range p.mapped {
		if src != untrackedPage {
			p.leafPages[page/tableEntries]++
		}
	}
	if p.footprint.Total.Credit == 0 {
		p.rebuildFootprint()
	}

	// Threads.
	for _, ts := range ps.Threads {
		th := d.threads[ts.ID]
		th.user, th.system, th.dit, th.load = ts.User, ts.System, ts.DIT, ts.Load
		th.timerSeen = ts.TimerSeen
		if !ps.CPU.PerThread { // old snapshots already debited the combined process time
			th.timerSeen = th.timerTicks()
		}
		th.port, th.name = ts.Port, ts.Name
		if ts.Taken != nil {
			th.taken = &takenPlace{uid: ts.Taken.UID, gid: ts.Taken.GID, groups: slices.Clone(ts.Taken.Groups)}
		}
		th.importance, th.sigwait, th.sigwaitOut = ts.Importance, ts.SigWait, ts.SigWaitOut
		th.fixed, th.darwinBG = ts.Fixed, ts.DarwinBG
		th.constraint = ts.Constraint
		th.link = d.port(ts.Link)
		th.voucher = d.port(ts.Voucher)
		th.work = d.workInterval(ts.Work)
		if x := ts.Exc; x != nil {
			th.exc = &pendingException{
				sig: d.decodeSignal(x.Sig), excType: x.ExcType, code: x.Code,
				tryTask: x.TryTask, withState: x.WithState, reqID: x.ReqID,
			}
		} else if !ps.Exited && ts.State == waiting && ts.Kind == waitException {
			return fmt.Errorf("snapshot lacks pending Mach exception for thread %d of %s", ts.ID, ps.Name)
		}
		if ts.ExcFallback != nil {
			s := d.decodeSignal(*ts.ExcFallback)
			th.excFallback = &s
		}
		th.excPorts = map[int]excAction{}
		for k, ea := range ts.ExcPorts {
			th.excPorts[k] = excAction{port: d.port(ea.PortID), behavior: ea.Behavior, flavor: ea.Flavor}
		}
		th.self, th.read = d.port(ts.SelfPortID), d.port(ts.ReadPortID)
		th.pc, th.tsd = ts.PC, ts.TSD
		// limit(diverge): On older snapshots a cleared AMX state is indistinguishable from first use in subsequent fault reports.
		th.amxUsed = ts.AMXUsed || ts.AMX != nil
		th.amx = fromSnapAMX(ts.AMX)
		th.state, th.suspendCount = ts.State, ts.SuspendCount
		th.ulockOwner = ts.UlockOwner
		th.ulockOp, th.ulockObject, th.ulockOffset = ts.UlockOp, d.shared(ts.UlockObject), ts.UlockOffset
		th.kind, th.key, th.condSeq, th.ulockAddr, th.order = ts.Kind, ts.Key, ts.CondSeq, ts.UlockAddr, ts.Order
		th.mutexSeq = ts.MutexSeq
		if th.state == waiting && th.kind == waitMutex && th.mutexSeq == 0 {
			// Before MutexSeq, the saved syscall argument still has L.
			th.mutexSeq = uint32(ts.psynchSequence()) & rwCount
		}
		d.m.waitSeq = max(d.m.waitSeq, th.order)
		th.timerDelay, th.forced = ts.TimerDelay, ts.Forced
		th.deadline, th.late = d.absTime(ts.DeadlineNs), fromSnapResult(ts.Late)
		if ts.Answer != nil {
			a := fromSnapResult(*ts.Answer)
			th.answer = &a
		}
		th.relaunched = ts.Relaunched
		th.reply = ts.Reply
		th.receiving = fromSnapMessage(ts.Receiving)
		if s := ts.Sending; s != nil {
			q := d.port(s.PortID)
			if q == nil {
				return fmt.Errorf("missing destination port %d for pending Mach send", s.PortID)
			}
			th.sending = &pendingSend{port: q, call: *fromSnapMessage(&s.Call), sent: d.decodeMachMessage(*s.Sent)}
			d.m.sendWaiters++
		}
		if ts.Leaving != nil {
			lv := *ts.Leaving
			th.leaving = &lv
		}
		if ts.Suspended != nil {
			s := *ts.Suspended
			th.suspended = &s
		}
		th.waiting4 = fromSnapWaiting4(ts.Waiting4)
		if ts.Selecting != nil && ts.Polling == nil && th.state == waiting && th.kind == waitSelect {
			sel := &selecting{sets: ts.Selecting.Sets, stdinFD: d.stdinFD(ts.Selecting.StdinFD)}
			// Older snapshots saved the whole last word, including
			// padding, and skipped closed descriptors on each scan.
			// X0 has since received the result, but arg0 keeps nfds.
			// For syscall(number, ...) the first argument is in X1.
			nd := uint64(uint32(ts.Arg0))
			if ts.Regs.X[16] == 0 && ts.Arg0 != 0 {
				nd = uint64(uint32(ts.Regs.X[1]))
			}
			for i := range sel.asked {
				mask := slices.Clone(ts.Selecting.Asked[i])
				for n := range uint64(len(mask) * 8) {
					if nd != 0 && n >= nd || p.fds[n] == nil {
						mask[n/8] &^= 1 << (n % 8)
					}
				}
				sel.asked[i] = mask
			}
			th.selecting = sel
		}
		if ts.Polling != nil && th.state == waiting && th.kind == waitSelect {
			if ts.Polling.Count > maxFD || ts.Polling.Count*8 != uint64(len(ts.Polling.Entries)) {
				return fmt.Errorf("snapshot lacks the private descriptor array for a pending poll")
			}
			pl := &polling{fds: ts.Polling.FDs, entries: slices.Clone(ts.Polling.Entries), stdinFD: d.stdinFD(ts.Polling.StdinFD), stdinHangupSpent: ts.Polling.StdinHangupSpent, hasKQ: ts.Polling.HasKQ}
			if len(ts.Polling.Closed) != 0 {
				pl.closed = make(map[uint64]bool)
				for _, n := range ts.Polling.Closed {
					pl.closed[n] = true
				}
			}
			for _, qid := range ts.Polling.KQIDs {
				pl.kqs = append(pl.kqs, d.kqs[qid])
			}
			if len(ts.Polling.Vnodes) != 0 {
				pl.vnodes = make(map[uint64]*vnodeWatch)
				for _, w := range ts.Polling.Vnodes {
					pl.vnodes[w.Ident] = &vnodeWatch{file: d.remapHF(w.File, w.FileLoc), path: w.Path, ident: w.Ident, want: w.Want, got: w.Got}
				}
			}
			th.polling = pl
		}
		if ts.Kevent != nil {
			th.kevent = &keventWait{q: d.kqs[ts.Kevent.QID], events: ts.Kevent.Events, room: ts.Kevent.Room}
		}
		if ts.PipeOp != nil {
			po := ts.PipeOp
			intos := make([]stretch, len(po.Into))
			for i, st := range po.Into {
				intos[i] = stretch{addr: st.Addr, size: st.Size}
			}
			op := &pipeOp{
				sendfileLen: po.SendfileLen, trailerAt: po.TrailerAt,
				f: d.fds[po.FDID], into: intos, room: po.Room, data: slices.Clone(po.Data),
				done: po.Done, timed: d.thread(po.TimedID), had: po.Had, sending: po.Sending, flags: po.Flags,
				accepting: po.Accepting, address: po.Addr, length: po.Len, connecting: po.Connecting,
				opening: po.Opening, number: po.Number, trying: po.Trying, closing: po.Closing,
				setting: slices.Clone(po.Setting), from: slices.Clone(po.From), named: po.Named,
				marks: po.Marks, besideSize: po.BesideSize, message: po.Message,
				beside: slices.Clone(po.Beside), truncated: po.Truncated,
			}
			if po.BatchCount != 0 {
				op.list = &messageList{at: po.BatchAt, count: po.BatchCount}
			}
			for _, fid := range po.FileIDs {
				op.files = append(op.files, d.ownedFD(fid))
			}
			th.pipeOp = op
		}
		if ts.RangeWait != nil {
			rw := ts.RangeWait
			th.rangeWait = &rangeWait{
				id:    d.remapHF(rw.ID, rw.Loc),
				owner: lockOwner{pid: rw.OwnerPID, file: d.statuses[rw.OwnerStID], whole: rw.OwnerWhole},
				from:  rw.From, to: rw.To, write: rw.Write,
				on:  lockOwner{pid: rw.OnPID, file: d.statuses[rw.OnStID], whole: rw.OnWhole},
				seq: rw.Seq, woken: rw.Woken,
				opening: rw.Opening, number: rw.Number,
			}
			if rw.Cut {
				th.rangeWait.cut = p
			}
		}
		th.cwd = ts.Cwd
		th.cancel = ts.Cancel
		th.control = ts.BSDControl.clone()
		th.sigmask, th.deaf, th.altstack, th.onstack = ts.SigMask, ts.Deaf, ts.AltStack, ts.OnStack
		th.sleeping, th.arg0, th.pthread = ts.Sleeping, ts.Arg0, ts.Pthread
		if ts.HasServingKQ {
			th.serving = p.kqueues[ts.ServingKQKey]
		}
		if p.uc != nil {
			th.ctx = p.uc.newContext()
			if ve, ok := p.uc.(*vmEngine); ok {
				ve.writeContextRegsBatch(th.ctx, ts.Regs)
			} else {
				p.uc.save(th.ctx)
				writeEngineRegs(p.uc, th.ctx, ts.Regs)
			}
		}
		p.threads = append(p.threads, th)
	}
	p.current = d.thread(ps.CurrentTID)
	if p.uc != nil && p.current != nil && p.current.ctx != 0 {
		p.uc.restore(p.current.ctx)
	}
	p.resumeLockSignals()
	return nil
}

func (d *snapDecoder) decodeProcKqueue(sk snapKqueue) *kqueue {
	kq := &kqueue{
		fs:       d.kqs[sk.FSQueue],
		id:       sk.ID,
		timers:   map[uint64]*timer{},
		users:    map[uint64]kevent{},
		signals:  map[watchKey]*signalWatch{},
		ports:    map[watchKey]kevent{},
		pipes:    map[pipeWatch]kevent{},
		kqs:      map[pipeWatch]kevent{},
		vnodes:   map[pipeWatch]*vnodeSource{},
		procs:    map[watchKey]kevent{},
		servicer: d.thread(sk.ServicerID),
		woken:    maps.Clone(sk.Woken),
		owner:    d.thread(sk.OwnerID),
		made:     sk.Made,
	}
	if kq.woken == nil {
		kq.woken = map[uint64]bool{} // gob leaves out an empty map
	}
	for k, ev := range sk.Users {
		kq.users[k] = fromSnapKevent(ev)
	}
	if len(sk.Buckets) > 0 {
		kq.buckets = make(map[uint64]*thread, len(sk.Buckets))
		for b, tid := range sk.Buckets {
			if th := d.thread(tid); th != nil {
				kq.buckets[b] = th
			}
		}
	}
	for wk, ev := range sk.Ports {
		kq.ports[watchKey{ident: wk.Ident, udata: wk.Udata}] = fromSnapKevent(ev)
	}
	for pw, ev := range sk.Pipes {
		kq.pipes[pipeWatch{filter: pw.Filter, ident: pw.Ident, udata: pw.Udata}] = fromSnapKevent(ev)
	}
	for pw, ev := range sk.KQs {
		kq.kqs[pipeWatch{filter: pw.Filter, ident: pw.Ident, udata: pw.Udata}] = fromSnapKevent(ev)
	}
	for wk, ev := range sk.Procs {
		kq.procs[watchKey{ident: wk.Ident, udata: wk.Udata}] = fromSnapKevent(ev)
	}
	for _, ev := range sk.Errors {
		kq.errors = append(kq.errors, fromSnapKevent(ev))
	}
	for _, ev := range sk.Ready {
		kq.ready = append(kq.ready, fromSnapKevent(ev))
	}
	if sk.Request != nil {
		req := fromSnapKevent(*sk.Request)
		kq.request = &req
	}
	for k, tm := range sk.Timers {
		kq.timers[k] = &timer{event: fromSnapKevent(tm.Event), deadline: d.absTime(tm.DeadlineNs), armed: tm.Armed}
	}
	for k, sw := range sk.Signals {
		kq.signals[watchKey{ident: k.Ident, udata: k.Udata}] = &signalWatch{
			event: fromSnapKevent(sw.Event), count: sw.Count, disabled: sw.Disabled, deferred: sw.Deferred,
		}
	}
	for pw, vs := range sk.Vnodes {
		var vw *vnodeWatch
		if vs.Watch != nil {
			vw = &vnodeWatch{
				file: d.remapHF(vs.Watch.File, vs.Watch.FileLoc),
				path: vs.Watch.Path, ident: vs.Watch.Ident, want: vs.Watch.Want, got: vs.Watch.Got,
			}
		}
		kq.vnodes[pipeWatch{filter: pw.Filter, ident: pw.Ident, udata: pw.Udata}] = &vnodeSource{
			event:    fromSnapKevent(vs.Event),
			watch:    vw,
			deferred: vs.Deferred,
			vanished: vs.Vanished,
		}
	}
	return kq
}

func restoreExpired(m *Machine, p *Process, t *thread) {
	switch {
	case t.kind == waitRange && t.rangeWait != nil && !t.deadline.IsZero():
		t.expired = func() result {
			t.rangeWait = nil
			m.retryRanges()
			return timedOut
		}
	case t.kind == waitPipe && t.pipeOp != nil:
		op := t.pipeOp
		// An untimed datagram send can acquire its first timeout
		// after restore when a write wakeup retries the send.
		if t.deadline.IsZero() && op.timed != t {
			return
		}
		switch f := op.f.(type) {
		case *ttyFD:
			if op.timed == t {
				p.armTerminalExpiry(t)
			}
		case *socketFD:
			switch f.sock.proto.(type) {
			case *tcp, *udp, *icmp, *kernControl, *datagrams:
				p.armSocketExpiry(t)
			}
		}
	}
}

func (d *snapDecoder) cacheFile(path string) dyldcache.File {
	c := d.m.cfg.Cache
	if c == nil || path == "" {
		return nil
	}
	cacheName := c.Name
	if cacheName == "" {
		cacheName = CacheName
	}
	for _, baseDir := range []string{d.m.cfg.CacheDir, d.snap.state.CacheDir} {
		if baseDir == "" {
			continue
		}
		prefix := baseDir + "/" + cacheName
		if suffix, ok := strings.CutPrefix(path, prefix); ok {
			if cf, found := c.Files[suffix]; found {
				return cf
			}
		}
	}
	return nil
}

func cloneMapOrNew[M ~map[K]V, K comparable, V any](src M) M {
	if src == nil {
		return M{}
	}
	return maps.Clone(src)
}

// cloneValues copies a map one level deeper than maps.Clone, cloning each value with c.
func cloneValues[M ~map[K]V, K comparable, V any](in M, c func(V) V) M {
	if in == nil {
		return nil
	}
	out := make(M, len(in))
	for k, v := range in {
		out[k] = c(v)
	}
	return out
}

func subsliceRange(parent, sub []byte) (off, ln int, ok bool) {
	if len(parent) == 0 || len(sub) == 0 {
		return 0, 0, false
	}
	p0 := uintptr(unsafe.Pointer(&parent[0]))
	pEnd := p0 + uintptr(len(parent))
	s0 := uintptr(unsafe.Pointer(&sub[0]))
	sEnd := s0 + uintptr(len(sub))
	if s0 >= p0 && sEnd <= pEnd {
		return int(s0 - p0), len(sub), true
	}
	return 0, 0, false
}

func encodeAnyGob(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeAnyGob(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var v any
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func errFromText(s string) error {
	if s == "" {
		return nil
	}
	return errors.New(s)
}

// kextInterestRef stands, while a snapshot is restored, for the kext interest of that notifier.
type kextInterestRef uint64

func (kextInterestRef) released() {}
func (kextInterestRef) request(*Process, uint32, []byte) (migReply, bool) {
	stopf("a kext interest's port was used before the kext host was restored")
	return migReply{}, false
}

func (m *Machine) setKextServicePorts() error {
	if m.kext == nil {
		return nil
	}
	for _, q := range m.portsForKextFixup() {
		if ref, ok := q.object.(kextInterestRef); ok {
			ni := m.kext.interests[uint64(ref)]
			if ni == nil {
				return fmt.Errorf("missing kextInterest notifier %#x during restore", uint64(ref))
			}
			q.object = ni
		}
		if it, ok := q.object.(*ioIterator); ok {
			for i, item := range it.services {
				if s, ok := item.(kextService); ok {
					s.k = m.kext
					it.services[i] = s
				}
			}
		}
		if it, ok := q.object.(*kextRegistryIterator); ok {
			it.k = m.kext
		}
		if kop, ok := q.object.(*kextObjPort); ok {
			kop.k = m.kext
		}
		if ks, ok := q.object.(kextService); ok {
			ks.k = m.kext
			q.object = ks
		}
		if ic, ok := q.object.(*ioConnection); ok {
			if uc, ok := ic.client.(*kextUserClient); ok {
				uc.k = m.kext
			}
		}
	}
	return nil
}

func (m *Machine) portsForKextFixup() []*port {
	seen := map[*port]bool{}
	var out []*port
	// A port may be nowhere but in a message that waits to be received, as an interest's
	// provider is until its notification is read.
	var add func(q *port)
	add = func(q *port) {
		if q == nil || seen[q] {
			return
		}
		seen[q] = true
		out = append(out, q)
		for _, msg := range q.queue {
			add(msg.reply.port)
			for _, c := range msg.rights {
				add(c.port)
			}
		}
	}
	for _, it := range m.ioWatches {
		add(it.watch.self)
	}
	for _, p := range m.procs {
		for _, r := range p.names {
			if r != nil {
				add(r.port)
			}
		}
	}
	for _, p := range m.replaced {
		for _, r := range p.names {
			if r != nil {
				add(r.port)
			}
		}
	}
	if m.kext != nil {
		for _, q := range m.kext.objPorts {
			add(q)
		}
		for _, q := range m.kext.servicePorts {
			add(q)
		}
		for _, q := range m.kext.ipcPorts {
			add(q)
		}
	}
	return out
}

// Keep reference to unix package used for platform-portable alignment or future mmap hints.

// hostSaid is what the host says of a connection's socket now (TCP_INFO, TCP_CONNECTION_INFO),
// or said as it was closed.
// limit(snapshot): a restored connection beyond the machine is reset, and goes on saying what the
// host said of it when the snapshot was taken, where a Mac says what it did as it was reset.
func hostSaid(o *outbound) [2][]byte {
	if o == nil {
		return [2][]byte{}
	}
	if o.gone {
		return o.said
	}
	var said [2][]byte
	_ = o.control(func(fd int) { said = [2][]byte{hostTCPInfo(fd, 0x200, 424), hostTCPInfo(fd, 0x106, 112)} })
	return said
}

// nonZeroPages are the pages of data that are not all zero, each a copy.
func nonZeroPages(data []byte) []snapStoreChunk {
	var out []snapStoreChunk
	for off := 0; off < len(data); off += pageSize {
		b := data[off:min(off+pageSize, len(data))]
		if !isAllZero(b) {
			out = append(out, snapStoreChunk{Off: uint64(off), Data: slices.Clone(b)})
		}
	}
	return out
}
