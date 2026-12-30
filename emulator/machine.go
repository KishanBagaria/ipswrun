package emulator

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Machine is the one computer the guests of a run are processes of. They share its file system
// (the home, the mounts, what the build's system volume gives), its launchd and its clock, and
// take turns on it: each process has an engine of its own, and one thread of one process runs
// at a time (see threads.go). The first guest started is the one the run is for. The others
// are there to serve it, as the daemons of a real system are, and the run ends when the first
// exits.
type Machine struct {
	cfg         Config
	cpus        int // number of virtual CPUs (>= 1)
	processors  []processor
	loadCache   cpuLoadCache
	trust       trustCaches // the release's trust caches, read when first asked of
	backend     Backend     // resolved CPU backend (BackendUnicorn, BackendHypervisor, or BackendKVM)
	user        user        // whom the guests run as, and who owns the home: the platform's (see userOf)
	dyld        []byte      // the build's dyld, as the emulated CPU runs it
	mounts      []mounted   // the home among them; longest guest path first
	restoreRoot *volume     // selected system APFS volume, bound to its IOMedia before starting jobs
	// The Preboot and Data volumes added to the restore disk (addRestoreVolumes), bound with the
	// root; nil when none were.
	restorePreboot, restoreData *volume
	// The names volumes were given (setattrlist), by where they are mounted.
	volumeNames map[string]string

	procs []*Process
	// frozenBy is the process that froze a volume (F_FREEZE_FS), if one has, and frozenMount
	// where the volume is mounted (see freeze.go).
	frozenBy    *Process
	frozenMount string
	// dumpAsked is set by a signal to the host's process for a dump of the threads (threaddump.go).
	dumpAsked atomic.Bool
	// The pages of a shared cache that a process has read from the build (see cachePages).
	cachePages map[cachePage][]byte
	// The frames the processes point at for the pages of a shared cache they may not write, held
	// here until the machine closes (see shareCachePages).
	cacheFrames    map[cachePage]uint64
	framer         frameSharer
	coalitions     uint64                         // how many coalitions launchd has made for what it started (see newCoalition)
	nfsExports     []nfsExport                    // offline default exports in kernel list order
	bootIdentity   bootIdentity                   // shared by all processes until the next boot
	necpIDKey      [32]byte                       // per-boot application ID key (necp_client.go)
	workIntervals  uint64                         // how many work intervals have been made (see workintervals.go)
	coalitionsHeld map[uint64]bool                // the coalitions held in the background (see sysCoalitionPolicy)
	auditSessions  map[uint32]*auditInfo          // the audit sessions there are (see auditInfoOf)
	auditNext      uint32                         // the number the next audit session of the kernel's numbering has
	loginAudit     uint32                         // the audit session of the login at the screen, once the login window has made one (see auditSessionOf)
	auditPorts     map[uint32]*port               // the ports of the audit's sessions that somebody has a right to (see auditSessionPort)
	jobHandles     map[*Process]xpcUUIDValue      // the handles of launchd's jobs that were asked for (see jobHandle)
	labelHandles   map[string]xpcUUIDValue        // the handles of the user's agents that were asked for by label (see labelHandle)
	extensions     map[xpcUUIDValue]*extensionJob // the app extensions launchd was given as jobs (see extensionJob)
	extensionProcs map[*Process]*extensionJob     // and whose each of their processes is
	jobMonitors    map[*Process][]*port           // the ports that are told when a job ends (see jobEnded)
	marks          map[string]map[uint32]bool     // what root marked an interface as, by its name and the request that marks (see interfaceIoctl)
	nstatSources   map[uint64]nstatSource         // guest TCP/UDP sockets by socket pair ID (see nstat.go)
	udpCounts      map[uint64]udpCounters         // UDP traffic by socket pair ID (see nstat.go)
	nstatWatchers  map[*socket]bool               // control sockets watching these sources
	agentSessions  []*kernControl                 // the connections to the network's agents (see netagents.go)
	default6       uint32                         // the interface that is the default of the newer domain, once root has set it
	// diagnostic, once a program has set it, is the word in every process's commpage that says
	// what to log for diagnosticd (see migHostSetDiagnosticFlag). Until then it is 0, matching
	// XNU's boot default.
	diagnostic *uint32
	// exceptions is the port launchd gives a process it moves to another session, to send
	// what goes wrong in it to.
	exceptions   *port
	running      *Process                 // the process whose thread has, or last had, the turn
	services     map[string]*service      // what launchd knows (see launchd.go)
	shared       []*sharedMemory          // every memory of the host's that mappings share (see shared.go)
	named        map[string]*sharedMemory // those shm_open knows by a name
	shm          sysvShm                  // those of System V, kept by a number (see sysvshm.go)
	sem          sysvSem                  // System V semaphores (see sysvsem.go)
	msg          sysvMsg                  // System V message queues (see sysvmsg.go)
	fse          fsEvents                 // who watches the files' changes (see fsevents.go)
	turnOf       *thread                  // the thread that has the engine, and since when: see turn in cputimers.go
	turnSince    time.Time
	signalTurn   bool                           // a signal handler just took a turn ahead of the run queue
	xattrs       map[hostFile]map[string][]byte // the extended attributes of the home's and mounts' files (see metadata.go)
	ioMain       *port                          // what IOKit's searches are sent to, once a process has asked for it
	ioPower      *port                          // the port of the kernel's service for the system's power, once a process has it (power.go)
	identityBlob []byte                         // the five values the kernel keeps of the device's identity, each encoded (kext_identity.go)
	ioPowerRoot  *port                          // the port of the root of the power plane (IOPower:/), once a process has it
	ioResources  *port                          // the port of IOResources, once a process has it (resources.go)
	resources    map[string]any                 // the resources programs have published on it, by name
	bundles      *kernelBundles                 // what the kernelcache carries of its bundles, once read (resources.go)
	bundlesRead  bool                           // bundles was read, or the kernelcache has none
	kext         *kextHost                      // lazily loaded EL0 real-kext host (kext.go)
	stepping     bool                           // a thread of the running process is on the CPU now, and not between two turns
	asked        map[string]bool                // the services that were looked for among the build's own, once each
	// The user's domain of launchd: the agents' services, and which were looked for (see userDomain).
	userServices    map[string]*service
	userBootstraps  map[uint32]*port
	userDomains     map[uint32]*userDomain // the domains of other users, by uid (see userDomain)
	systemBootstrap *port
	askedOfUser     map[string]bool
	replaced        []*Process    // processes that are no longer among procs, to be closed with them
	finished        []*Process    // processes ended or replaced whose memory is yet to be given back (see ended.go)
	readFailures    atomic.Uint64 // reads of the release's files that failed (see readfail.go)
	deferred        []func()      // what a system call left to be done between stretches of emulation (see spawn.go)
	settleAsked     bool          // settleMapped is among them (see settleLater)
	login           *Process      // the user's login, while the run's first program waits for it (login.go)
	booting         []string      // the jobs a Mac starts at boot that the run's programs wait for (see booted)
	bootHeld        []*Process    // the run's programs that wait for them
	loginVerb       string
	// The sandbox profiles the kernel has by name, once its kernelcache has been read for them
	// (see kernelprofiles.go), or why they could not be.
	profiles             []string
	profilesErr          error
	sandboxSetClassCall  uint32 // Sandbox __mac_syscall number for _syscall_rootless_set_storage_class (260 on macOS 11-12, 261 on macOS 13+), cached from kernelcache
	sandboxBastionCall   uint32 // Sandbox __mac_syscall number of the bastion profile's call, from libsystem_sandbox
	sandboxBastionDone   bool
	protectedVolumeCalls [2]uint32 // Sandbox __mac_syscall numbers of rootless_protected_volume and its _fd, from libsystem_sandbox
	protectedVolumeDone  bool
	bastion              []byte // the profile XProtect watches by, as syspolicyd registered it; nil if none
	sandboxSetClassDone  bool
	classMap             *classMap // the kernel's map of storage classes, once read (see storageclass.go)
	classMapErr          error
	classMapRead         bool
	parserRules          *classMap // the kernel's rules for entering a parser, once read (see sandboxparser.go); read again after a snapshot
	parserRulesErr       error
	parserRulesRead      bool
	classNumbers         map[string]int         // the number each storage class was given when it was first met
	sandboxUsers         *sandboxUserTable      // iOS Sandbox 15/16 per-uid user state (see sandboxext.go)
	fifos                map[hostFile]bool      // the named pipes guests have made under the home and mounts (see sysMkfifo)
	activationDue        map[string]time.Time   // socket, registry and Mach launches delayed by launchd, by domain and label
	socketJobs           map[*socket]*SocketJob // whose each such socket is, of the jobs listened for from the start
	overrides            launchOverrides        // launchd settings at boot
	intervalJobs         []intervalJob
	calendarJobs         []calendarJob
	calendarZone         *time.Location
	keepAlive            map[string]LoadedJob // selected KeepAlive jobs with exit triggers by domain and label
	loadedStarted        bool                 // whether the jobs that start as they are loaded were started
	atLogin              []LoadedJob          // those of them that launchd loads once the user has logged in at the login window (see load)
	legacyIdle           map[string]*Job      // submitted jobs awaiting their first StartJob
	legacyRestarts       []*Process           // exited SubmitJob processes awaiting relaunch
	watchPaths           bool                 // a selected launchd job needs filesystem events
	pathJobs             []*pathJob           // the jobs launchd keeps alive by what paths are there (see launchdpaths.go)
	pathsLoaded          bool
	socketsLoaded        bool
	liveView             *liveView                         // the run's page of its display (live.go)
	inputLeft            int                               // the run's input not yet given to the machine (input.go)
	inputButtons         uint32                            // the trackpad's buttons held, as the input last had them
	eventJobs            map[string]*eventJob              // stream channels retained while a job is idle
	matchLoaded          bool                              // launchd has loaded the selected event jobs (launchdmatch.go)
	matchJobs            []MatchJob                        // those jobs
	pendingMatches       map[string]*MatchJob              // matches waiting for the restart interval
	closing              bool                              // the run is over and its processes are being let go
	held                 *[]uint64                         // while a list of datagrams is sent (sendmsg_x): the sockets whose waiters are told after
	socketEnv            map[string]string                 // inherited Aqua socket paths
	accounts             accounts                          // the local directory's users as last read (see accountOf)
	jobSockets           map[string]map[string][]*socketFD // the sockets launchd listens at for a job, by domain, label and socket name (see launchdsockets.go)
	sockets              map[hostFile]*socket              // the sockets guests have bound to names there (see sysBind)
	tcpProbes            map[*socket]bool                  // blocked TCP senders whose receivers shut down
	tcpPorts             map[uint16]*tcpPort               // who has each TCP port of this machine (see tcp.go)
	tcpListeners         map[tcpSlot]*socket               // the TCP sockets that listen, by port
	controlUnits         map[[2]uint32]bool                // reserved controller ID and unit pairs (see control.go)
	tcpTried6, tcpMade6  uint32                            // and to ::1
	outsideAsked         bool                              // the host was asked for its way out (outside.go)
	outsideIs            *outsideInterface
	tcpTried, tcpMade    uint32               // how often a TCP connection to 127.0.0.1 was tried, and twice how often one was made
	mbufs                mbufLayout           // cached socket layout, negative MSIZE if unknown
	udpPorts             map[uint16][]*socket // who has each UDP port of this machine (see udp.go)
	rips                 []*socket            // the raw sockets of the Internet, ICMP's datagram sockets among them (see rawip.go)
	udpGeneration        uint64
	udpLast              uint16                    // the last port the kernel chose for one
	tcpSecret            [32]byte                  // per-boot secret for tcp_new_isn
	tcpLast              uint16                    // the last port the kernel chose
	tcpLow, udpLow       uint16                    // the last port below 1024 it chose, of each
	fifoPipes            map[hostFile]*pipe        // the named pipes that are open, by the file that names each (see fifos.go)
	openRegular          map[hostFile]*openRegular // live regular files, even after their names go away
	mappedFiles          map[hostFile]*mappedFile  // the files that are mapped to be shared (see mappedfiles.go)
	mappedTimes          map[hostFile]mappedTimes  // timestamps hidden by writeback or denied by the host
	mappedWatch          *hostWatch                // what tells of their changes by the host, nil if nothing does (see refreshMapped)
	mappedWatchTried     bool                      // whether the host was asked for one
	mappedChecked        time.Time                 // last time shared files were checked for a host edit
	vnodeWatched         bool                      // a kqueue has watched a file for its changes (see kqvnode.go)
	vnodeFiles           map[hostFile]bool         // every host file a watch was made of, never fewer; nil until asked (see everWatched)
	// handed is what the multi-core coordinator took from events while a thread that holds the
	// lock waited for the host (waitsForHost), given to that thread (hostWait).
	handed       chan func()
	waitsForHost atomic.Bool
	// nextDue is the nearest deadline the last sweep found still ahead, and dueTold the one a
	// turn was last ended for: a process that enters the kernel once it has passed gives up its
	// turn, as one that a timer's interrupt finds running does on a Mac.
	nextDue, dueTold    time.Time
	vnodesMade          uint64                     // how many such watches were ever made (see vnodeWatches)
	fileWatched         bool                       // a kqueue has watched a regular file for reading or writing
	wasIdle             bool                       // nothing could run when the scheduler last looked: the thread that next can is one the machine woke for (profile)
	stdinWatched        bool                       // a read, a poll, a select or a kqueue has waited for one of the host's standard files to be read: until one has, no wait of the machine's looks for such (checkHostStdin)
	fileChanges         map[hostFile]uint64        // monotonic write/truncate counter per regular host file for EV_CLEAR & waking kevent waiters
	semaphores          map[string]*namedSemaphore // the semaphores that have a name (see semaphores.go)
	sessionTerminals    map[uint32]*terminal       // the terminal each session has for its own, by the session's number
	terminals           []*terminal                // the terminals there have been, by the number in each one's name (see terminals.go)
	owners              map[hostFile]Owner         // the owners of the home's and mounts' files that are not the guests' user's (see metadata.go)
	version             string                     // the kernel's own line of what it is, once its kernelcache has been read for it (see kernelversion.go)
	versionErr          error                      // or why it could not be read
	uuid                []byte                     // the kernel's own number, likewise (see kerneluuid.go)
	uuidErr             error
	logStrings          []byte // what the kernel says its messages are written from, likewise
	logStringsErr       error
	cpuType, cpuSubtype uint32 // the kernel's Mach-O cputype and cpusubtype, likewise (see kerneluuid.go)
	cpuRead             bool
	cpuErr              error
	layout              []byte // the kernel's unslid Mach-O load/exec address & size (24 bytes, see kerneluuid.go)
	layoutErr           error
	powerFlags          map[string]bool // published by IOPMrootDomain
	powerSettings       map[string]any  // private settings for drivers
	queuedSleepUUID     string
	zoneOffset          int64                        // how far the time zone is from UTC, as powerd told the kernel's power service (see power.go)
	powerAggressiveness map[uint32]uint32            // kPMSetAggressiveness / kPMGetAggressiveness values
	powerUserAssertions uint32                       // kPMSetUserAssertionLevels bitmask
	powerClamshellState uint32                       // kPMSetClamshellSleepState state
	pass                map[passKey]bool             // which directories who may search, as found until something changes (see searchable)
	passFragile         map[passKey]bool             // of those, what a name made may change: links, and names that are no directory or not there (see changedLinks)
	passChanges         uint64                       // how many times a mode, an owner or a name has changed
	passSeen            uint64                       // and how many of those pass was found after
	said                map[hostFile]uint16          // the permissions the data volume's template has for a file, where the host's file has others (see data.go)
	flags               map[hostFile]uint32          // the flags a file carries beside its mode, where it has any (see chflags)
	apfsFlags           map[hostFile]uint64          // APFS inode flags set by filesystem controls
	diskLevels          map[string][4]uint32         // free-space thresholds in blocks by volume mount
	purgeable           map[hostFile]uint64          // APFS purgeable flags (fsctl APFSIOC_MARK_PURGEABLE)
	logins              map[uint32]string            // the login names root has given sessions (setlogin), by session
	classes             map[hostFile]int8            // the class of protection of the files and directories that were given one (see protection.go)
	containers          map[hostFile]bool            // the folders that are apps' containers (see containers.go)
	acls                map[hostFile]*acl            // the access control lists of the files that have one (see acls.go)
	packageExts         packageExtensions            // the endings of the names of packages, as LaunchServices told the kernel (fsctl)
	resolver            uint32                       // the process that made itself the one the kernel asks who a user or a group is (identitysvc), if one has
	caches              [2]uint32                    // how many users and how many groups' members the kernel is to keep answers for: 500 and 250 at first, as a Mac's kernel says
	nextEventToken      uint64                       // last subscription token assigned by launchd
	polls               []carried                    // unattributed launchd poll rights from older snapshots
	multicastRoute      bool                         // root added the route for what is sent to many on the local net (see routesocket.go)
	trackers            map[trackerKey]*trackerEntry // the kernel's table of the domains addresses were found by (tracker.go)
	eventID             uint32                       // how many events the kernel has told of on its event sockets: the last one's number
	vmObjectID          uint32                       // last opaque VM object name assigned by this machine
	pipes               uint64                       // how many pipes were ever made: the next one's number
	psetControl         *port                        // default processor set control port
	hostPriv            *port                        // the privileged host port, distinct from host even in a root process
	host, clocks, pset  *port                        // the host's, clock's, and default processor set name ports, while any process has a right to them (see kernelports.go)
	seenAt              map[string]fileID            // the names those files were seen under (see seenNames)
	seenKids            map[string]map[string]bool   // each directory of those names, and of their directories, with what is in it of them (see seeName)
	seen                map[fileID]string            // where each file a guest has looked at is, by its number (see saw)
	keptSeen            bool                         // whether that has the files the data volume was started with (see keptObject)
	ranges              map[hostFile][]rangeLock     // the locks open files hold on parts of files (see rangelocks.go)
	lockNames           map[string]uint64            // the files of the system volume that were locked whole, by name
	imageDirCounts      map[string]int               // entry counts from the immutable system volume
	systemWritten       int64                        // when the system volume's files were last written; -1 if the image does not say (see systemTime)
	devTimes            map[string]devfsTimes        // the times of the device nodes the host answers for, once asked about or used (see devtimes.go)
	groupSeq            uint64                       // order in which processes enter process groups
	sendWaiters         int                          // recomputed when checking blocked Mach sends
	waitSeq             uint64                       // wait order across processes sharing a queue
	lockSeq             uint64                       // the last place given in a line of those that wait for such a lock
	uniques             uint64                       // how many processes were given a number of their own, after launchd's
	versions            uint32                       // how many versions were given, after launchd's (see lineage)
	sfi                 forcedIdle                   // selective forced idle timers and launchd policy
	launchdCPU          time.Duration                // bootstrap dispatch time for the task ledger
	launchdNice         int64                        // nice value of pid 1, which has no Process
	launchdUUID         *[16]byte                    // the UUID of the release's launchd, once a process has asked for it
	launchdPlatform     *uint32                      // the Mach-O platform of the release's launchd, once a process has asked for it
	started             uint32                       // how many processes were ever made: a pid is not given twice, whatever has ended since
	ioRoot              *ioEntry                     // the root of the I/O Registry, once a process has asked for it (see registry.go)
	utilStore           *utilStore                   // the device's own storage, once opened (see avp.go)
	ioLastID            uint64                       // last assigned IORegistryEntry ID after Root's 0x100000100 (see registry.go)
	ioPowerID           uint64                       // registry entry ID of IOPMrootDomain
	ioWatches           []*ioIterator                // IOServiceUserNotification registrations
	ioPowerIterRefs     int                          // live iterators referencing IOPMrootDomain
	ioPowerConns        int                          // open connections attached to IOPMrootDomain
	ioKextIDs           map[string]uint64            // registry entry IDs of kext-backed services the kernel cannot be asked of, by class
	ioKextIterRefs      map[string]int               // live iterators referencing each kext-backed service, by class
	ioKextConns         map[string]int               // open connections attached to each kext-backed service, by class
	cardInterfaces      []*kextIfnet                 // the interfaces of the machine's network cards, as their drivers attached them (kext_ifnet.go)
	bpfCount            int                          // how many bpf nodes have been made, past the first (bpf.go)
	bpfs                map[int]*bpfDev              // the bpf devices open, by minor
	interfaceOrder      []uint32                     // the interfaces' order, by their numbers, as root set it (SIOCSIFORDER)
	routes6             []*route6                    // the routes of the newer domain the kernel made of the card's addresses (cardnet6.go)
	ndrvOpen            int                          // the network driver sockets not yet closed (ndrv.go)
	netTimers           []netTimer                   // what the network layer does at a time of its own (cardnet6.go)
	lastIfIndex         uint32                       // the number of the last interface attached, the loopback's 1 before any
	routes4             []*route4                    // the routes of the Internet beyond the loopback, on a machine with a card (cardroute.go)
	ioDriverIDs         []uint64                     // registry entry IDs parallel to cfg.Drivers
	ioDriverIterRefs    []int                        // live iterators referencing each Config.Drivers entry
	ioDriverConns       []int                        // open connections attached to each Config.Drivers entry
	clock               *clock
	deadline            time.Time // of the run, as every time here by the machine's clock
	settling            time.Time // once the main guest has exited: when the daemons are no longer waited for
	// Cached pages acquired through guest file writes.
	uplPages map[hostFile]map[uint64]bool
	// What the host does for connections beyond the machine (see outbound.go): its sockets
	// that are open, what goroutines that wait on them post for the machine to do, and what is
	// closed when the run is over.
	hosts      map[*outbound]bool
	dgramHosts map[*outboundDgram]bool
	// hostTTY, if non-nil, bridges the run's controlling terminal (/dev/ttys000) to the host
	// terminal (see hosttty.go).
	hostTTY *hostTTY
	// hostStdin, if non-nil, watches host stdin (fd 0) for readiness when a guest waits on a
	// piped/socket standard input in poll, select, or kqueue (see hostinput.go).
	hostStdin    *hostStdin
	stdinChanges uint64   // monotonic counter bumped on host stdin reads and readiness wakeups
	dnsActive    int      // in-flight host DNS lookups under --network (see dns.go)
	hasMain      bool     // whether m.procs[0] is the foreground Main guest (false before Main or after warmup cleanup)
	warming      bool     // true while warming a Machine before taking a snapshot
	skipSettle   bool     // exit immediately when Main exits instead of waiting for background daemon SIGTERM settle
	warmTarget   *Process // temporary warmup guest being waited on during RunUntilIdle
	warmIdleAt   time.Time
	ownedDirs    []string
	ctx          context.Context // what the run is until (see runUntil), nil if nothing ends it
	thread       *hostThread     // the one its engine is used on, where it is not the caller's to keep to one
	stdin        *os.File        // the guests' standard input (openStdin)
	ownsStdin    bool
	stdinPipe    *os.File              // the end of it that is written to, where a reader fills it
	stdinErr     atomic.Pointer[error] // what that reader failed with
	// jobStarts is how often a job was started from its plist, by domain and label.
	jobStarts       map[string]int
	userSessions    map[uint32]bool // the users whose domains a process had launchd make (routine 839)
	events          chan func()
	quit            chan struct{}
	quitted         bool
	traceState      *traceState
	missingServices map[missingServiceKey]int
	stopWatch       *stopWatch
	stopReason      atomic.Pointer[string] // why a stop condition ended the run; nil until one does
	stopPosted      atomic.Bool
	// Multi-core execution state (used when cpus > 1 on native hypervisor/KVM backends).
	mu            sync.Mutex
	schedCond     *sync.Cond
	kextBusy      bool
	kextCond      *sync.Cond
	kextRPCWaits  int // kext calls waiting for a reply from a program (mcWaitKextReply)
	mcVCPUs       []*vmVCPU
	activeCores   int
	mcDone        bool
	mcTimedOut    atomic.Bool
	mcErr         error
	mcWake        chan struct{}
	mcNextWake    time.Time
	mcMaintNeeded bool
	mcRRProc      int
}

// Guest is one program to run as a process.
type Guest struct {
	Executable string   // host path of the Mach-O (arm64, linked against the cache); for RunBuild, with SystemPrefix its path in the build
	Image      []byte   // the Mach-O itself, if it is one of the build's and not a file of the host's: Executable is then its path in the guest
	Dir        string   // initial guest directory, with ~/ relative to the guest home
	Args       []string // after argv[0]
	Env        []string // its whole environment
	// Services are the Mach services it provides: the names it may check in with launchd, which
	// keeps what is sent to them until it does.
	Services      []string
	Root          bool        // it runs as root, not as the guests' user
	userDomain    bool        // launchd started it as the user's agent: its services are the user's (see Machine.userDomain)
	domain        *userDomain // launchd started it as an agent of another user's domain, whose its services are
	unstartable   bool        // and that user has no account to start it as (see ofDomain)
	SystemSession bool        // it belongs to launchd's System session rather than a user's (LimitLoadToSessionType: System)
	// Owner, if not nil, is the user and group it runs as instead: a daemon's own.
	Owner *Owner
	// Groups, if any, are the groups it is in besides its own.
	Groups []uint32
	// Job, if not nil, is what its launchd plist says of it that launchd says back to a job that
	// checks in the old way (see launchdCheckIn).
	Job       *Job
	client    *Process               // the process it is an Application service bundle's process of, whose own its services are
	readImage func() ([]byte, error) // reserved Mach service whose executable is still in the restore image
	// Of an Application service bundle's: that its client may have several processes of it,
	// and which of them this is, as its client named it (see appService).
	instances bool
	joins     bool // an Application service bundle's process is in its client's audit session (JoinExistingSession)
	instance  string
}

// Job is what a launchd plist says of a daemon, of what launchd says back to it.
type Job struct {
	Label        string
	Program      string   // the plist's, or the first of its arguments
	Arguments    []string // ProgramArguments as the plist has them
	Transactions bool     // EnableTransactions is true
	legacy       bool     // started by launch_msg SubmitJob
	KeepAlive    bool     // KeepAlive is true (not a dictionary of conditions)
	Sockets      bool     // it has sockets launchd is to listen at
	Agent        bool     // it is an agent's plist
	Session      string   // LimitLoadToSessionType, where it is one name
	environment  []string // launchd entries before domain defaults and exec flags
	events       map[string]any
	plist        *launchdJob // the plist it was read from (see jobAttrs)
	domain       *userDomain // of an agent of another user's domain (see userDomain)
}

// key is what the job is known by among launchd's: its label in its domain.
func (j *Job) key() string {
	if j.domain != nil {
		return jobKey(j.Label, true) + "\x00" + strconv.FormatUint(uint64(j.domain.uid), 10)
	}
	return jobKey(j.Label, j.Agent)
}

// LoadedJob describes startup and exit triggers for a selected launchd job.
type LoadedJob struct {
	StartInterval time.Duration
	calendar      any  // StartCalendarInterval dictionary or array
	KeepAlive     bool // evaluate restarts after exit, even without a waiting client
	waitForDemand bool // no implicit first launch
	Label         string
	Services      []string
	Agent         bool
	Start         func() (*Guest, error) // resolve the selected plist, including jobs without services
	Boot          bool                   // one a Mac has started at boot: the run's programs wait for it (see booted)
	Aqua          bool                   // an agent of the Aqua session: loaded once a user has logged in at the login window, in a run that has one
}

// startLoaded has launchd start the jobs it starts as it loads them, once, as the first program
// starts, without waiting for messages to their services.
func (m *Machine) startLoaded() {
	if m.loadedStarted || m.cfg.AtLoad == nil {
		return
	}
	m.loadedStarted = true
	m.load(m.cfg.AtLoad)
}

// startLoadedToo has launchd start the jobs listed as it loads them, if it has started those it
// started as it loaded the rest: of a machine restored with an identity it was saved without,
// those that start because it has one. A job one of whose services a guest of the snapshot
// already provides in its domain is left to that guest.
func (m *Machine) startLoadedToo(list func() ([]LoadedJob, error)) (err error) {
	defer guard(&err)
	if m.loadedStarted {
		m.load(func() ([]LoadedJob, error) {
			jobs, err := list()
			return slices.DeleteFunc(slices.Clone(jobs), m.servicesProvided), err
		})
	}
	return nil
}

// servicesProvided is whether a live process provides one of the job's services in its domain.
func (m *Machine) servicesProvided(job LoadedJob) bool {
	return slices.ContainsFunc(job.Services, func(name string) bool { return m.liveProvider(name, job.Agent) != nil })
}

// liveProvider is the process that provides the service in the system's domain, or the user's,
// if it has not exited.
func (m *Machine) liveProvider(name string, user bool) *Process {
	s := m.services[name]
	if user {
		s = m.userServices[name]
	}
	if s == nil || s.provider == nil || s.provider.exited {
		return nil
	}
	return s.provider
}

// jobKeys are the keys of the jobs, in their order.
func jobKeys(jobs []LoadedJob) []string {
	var keys []string
	for _, job := range jobs {
		keys = append(keys, jobKey(job.Label, job.Agent))
	}
	return keys
}

// load has launchd load the jobs listed that start as they are loaded.
func (m *Machine) load(list func() ([]LoadedJob, error)) {
	jobs, err := away(m.clock, list)
	if err != nil {
		stopf("looking for the build's jobs that start as they are loaded: %v", err)
	}
	for _, job := range jobs {
		key := jobKey(job.Label, job.Agent)
		// A Mac's launchd loads the agents of the Aqua session as a user logs in at the login
		// window (create_and_switch_to_per_session_launchd, see routineLoginPrompt), after the
		// login window has made their home: before, there is no Aqua session to load them in.
		if job.Aqua && m.cfg.LoginWindow && m.loginAudit == 0 {
			m.atLogin = append(m.atLogin, job)
			continue
		}
		if job.Start == nil && (job.KeepAlive || job.StartInterval > 0 || job.calendar != nil) {
			stopf("recurring job %q requires Start", job.Label)
		}
		if job.calendar != nil {
			if err := m.addCalendarJob(job, time.Time{}); err != nil {
				stopKind(StopUnimplemented, "launchd calendar for %s: %v", job.Label, err)
			}
		}
		if job.StartInterval > 0 {
			m.intervalJobs = append(m.intervalJobs, intervalJob{job, m.clock.now().Add(job.StartInterval)})
		}
		if job.KeepAlive {
			if m.keepAlive == nil {
				m.keepAlive = make(map[string]LoadedJob)
			}
			m.keepAlive[key] = job
		}
		if job.waitForDemand {
			continue
		}
		if m.jobRunningOrStarting(key) {
			continue
		}
		if job.Boot && !m.warming {
			m.booting = append(m.booting, key)
		}
		if job.Start == nil {
			if len(job.Services) == 0 || m.cfg.Launch == nil {
				stopf("RunAtLoad job %q requires Start or a service and Config.Launch", job.Label)
			}
			m.onDemand(job.Services[0], job.Agent, true)
			continue
		}
		m.launchLoaded(job)
	}
}

// holdForBoot has a program of the run, which has not yet run, wait while jobs a Mac starts at
// boot are starting (see booted).
func (m *Machine) holdForBoot(p *Process) {
	if len(m.booting) == 0 {
		return
	}
	p.hold()
	m.bootHeld = append(m.bootHeld, p)
}

// hold has the process's threads wait until release.
func (p *Process) hold() {
	for _, t := range p.threads {
		t.suspendCount++
	}
	p.quiet = false
}

// release lets the threads hold made wait go on.
func (p *Process) release() {
	for _, t := range p.threads {
		if t.suspendCount > 0 {
			t.suspendCount--
		}
		p.syncThread(t)
	}
	p.quiet = false
}

// booted lets the run's programs go on once each job a Mac starts at boot waits for messages:
// it has ended or not started, or none of its threads can run, none is in a driver, none waits
// to send or for the answer to what it sent, and nothing is left to be done that would start or
// wake it. A Mac starts these before any program that is a client of theirs exists (keybagd takes
// messages before it has made the queue it hands them to, so one waiting as it starts can end
// it); so are they here, before the run's programs and the user's login. It is looked at as the
// processes are (sweep), and costs nothing once they have gone on.
func (m *Machine) booted() {
	if len(m.booting) == 0 || len(m.deferred) != 0 {
		return
	}
	for _, key := range m.booting {
		if !m.jobRunningOrStarting(key) {
			continue
		}
		p := m.lastJob(key, nil)
		if p == nil || p.stopped || p.inKextRPC {
			return
		}
		for _, t := range p.threads {
			if t.state == runnable || t.runningOn != nil || t.state == waiting && (t.kind == waitSend || t.kind == waitPort && t.receiving != nil && t.receiving.option&machSendMsg != 0) {
				return
			}
		}
	}
	m.booting = nil
	for _, p := range m.bootHeld {
		p.release()
	}
	m.bootHeld = nil
}

func (m *Machine) jobRunningOrStarting(key string) bool {
	if due, reserved := m.activationDue[key]; reserved && due.IsZero() {
		return true
	}
	prev := m.lastJob(key, nil)
	return prev != nil && !prev.exited
}

func (m *Machine) launchLoaded(job LoadedJob) {
	g, err := away(m.clock, job.Start)
	if err != nil {
		stopf("loading launchd job %s: %v", job.Label, err)
	}
	if g == nil {
		return
	}
	// Reserve service-less jobs too, before a second trigger can fire.
	m.scheduleActivation(jobKey(job.Label, job.Agent), time.Time{})
	m.demand(nil, job.Label, g, job.Agent)
}

// SocketJob is a daemon or agent of the build's that has sockets launchd listens at: its label, the
// Sockets of its plist, and how it is found to be started.
type SocketJob struct {
	Agent   bool
	Label   string
	Sockets map[string]any
	Start   func() (*Guest, error)
}

func (j MatchJob) key() string { return jobKey(j.Label, j.Agent) }

// MatchJob is a job selected for I/O Registry matches or published launch events.
type MatchJob struct {
	Agent    bool
	Label    string
	Matching []map[string]any
	Events   map[string]any // LaunchEvents from the selected plist
	Start    func() (*Guest, error)
}

// Owner is a user and its group, by their numbers.
type Owner struct{ UID, GID uint32 }

// thinDyld extracts the single arm64 slice of dyld matching cacheName's ABI.
func thinDyld(raw []byte, cacheName string) ([]byte, error) {
	var dyld []byte
	var err error
	if cacheName == "dyld_shared_cache_arm64" {
		dyld, err = thin(raw, cpuSubtypeARM64All, cpuSubtypeARM64E)
	} else {
		dyld, err = thin(raw, cpuSubtypeARM64E)
	}
	if err != nil {
		return nil, fmt.Errorf("dyld: %w", err)
	}
	return dyld, nil
}

// machineBackend is the backend and number of CPUs cfg asks for, with the backend loaded.
func machineBackend(cfg Config) (Backend, int, error) {
	backend, err := ResolveBackend(cfg.Backend)
	if err != nil {
		return backend, 0, err
	}
	cpus := max(cfg.CPUs, 1)
	if cpus > 1 {
		if backend == BackendUnicorn {
			return backend, 0, fmt.Errorf("--cpus %d requires the hypervisor or kvm backend (unicorn runs on a single CPU)", cpus)
		}
		if maxN := vmMaxHostVCPUs(); cpus > maxN {
			return backend, 0, fmt.Errorf("--cpus %d exceeds the host hypervisor limit of %d", cpus, maxN)
		}
	}
	if backend == BackendUnicorn {
		if err := loadUnicorn(cfg.Unicorn); err != nil {
			return backend, 0, err
		}
	}
	return backend, cpus, nil
}

// NewMachine makes a machine with no process yet. RunBuild and RunFromSnapshot keep the machine they
// make on a thread of its own; who makes one here or with Instantiate, and has it on Unicorn, locks the
// goroutine that uses it to one (runtime.LockOSThread; see hostThread).
func NewMachine(cfg Config) (*Machine, error) {
	backend, cpus, err := machineBackend(cfg)
	if err != nil {
		return nil, err
	}
	if _, has := avpPCIeAt[cfg.OS["model"]]; len(cfg.Input) != 0 && !has {
		return nil, fmt.Errorf("a run's input is for a device with a keyboard and a trackpad that are modelled (--device VirtualMac2,1), and this is %q", cfg.OS["model"])
	}
	if _, has := avpGfxAt[cfg.OS["model"]]; cfg.Live != "" && !has {
		return nil, fmt.Errorf("a live display is for a device with a display that is modelled (--device VirtualMac2,1), and this is %q", cfg.OS["model"])
	}
	if cpus > 1 && cfg.Window {
		// limit(resource): a run's window is for a machine of one CPU (--cpus 1): the one login tried with four showed nothing
		return nil, fmt.Errorf("a run's window is for a machine of one CPU, and this has %d", cpus)
	}
	if cfg.Window {
		if _, has := avpGfxAt[cfg.OS["model"]]; !has {
			return nil, fmt.Errorf("a window is for a device with a display that is modelled (--device VirtualMac2,1), and this is %q", cfg.OS["model"])
		}
		if backend == BackendUnicorn {
			return nil, fmt.Errorf("a window has the program's first thread, which the unicorn backend needs: it is for the hypervisor backend")
		}
		if err := windowAvailable(); err != nil {
			return nil, err
		}
	}
	if cfg.RestoreDisk != nil {
		if cfg.Disk != "" {
			return nil, fmt.Errorf("the machine has only one disk slot")
		}
		if size := cfg.RestoreDisk.Size(); size <= 0 || size%virtioBlkSector != 0 {
			return nil, fmt.Errorf("restore disk: invalid size %d for %d-byte sectors", size, virtioBlkSector)
		}
	}
	if _, has := avpPCIeAt[cfg.OS["model"]]; (cfg.Disk != "" || cfg.RestoreDisk != nil) && !has {
		return nil, fmt.Errorf("a disk is given to a machine with a bus it is a device of (VirtualMac2,1), which %s is not", cfg.OS["model"])
	}
	var cacheName string
	if cfg.Cache != nil {
		cacheName = cfg.Cache.Name
	}
	dyld, err := thinDyld(cfg.Dyld, cacheName)
	if err != nil {
		return nil, err
	}
	u := userOf(cfg.Cache.Platform)
	if err := CheckMounts(cfg.Mounts, u.home); err != nil {
		return nil, err
	}
	if err := CheckTraceConfig(cfg.TraceFilter); err != nil {
		return nil, err
	}
	sw, err := newStopWatch(cfg.Stop)
	if err != nil {
		return nil, err
	}
	mounts, err := openMounts(append([]Mount{{Guest: u.home, Host: cfg.Home, Data: true}}, cfg.Mounts...))
	if err != nil {
		return nil, err
	}
	m := &Machine{cfg: cfg, cpus: cpus, backend: backend, user: u, dyld: dyld, mounts: mounts, skipSettle: cfg.SkipSettle, traceState: newTraceState(cfg.Trace, cfg.TraceFilter), stopWatch: sw, services: map[string]*service{}, userServices: map[string]*service{}, asked: map[string]bool{}, askedOfUser: map[string]bool{}, named: map[string]*sharedMemory{}, xattrs: map[hostFile]map[string][]byte{}, owners: map[hostFile]Owner{}, said: map[hostFile]uint16{}, flags: map[hostFile]uint32{}, classes: map[hostFile]int8{}, acls: map[hostFile]*acl{}, caches: [2]uint32{100, 100}, fifos: map[hostFile]bool{}, sockets: map[hostFile]*socket{}, fifoPipes: map[hostFile]*pipe{}, clock: newClock()}
	m.bootIdentity = newBootIdentity()
	m.initNecpIDKey()
	if err := m.openStdin(cfg.Stdin); err != nil {
		m.Close()
		return nil, err
	}
	if err := m.bootMounts(); err != nil {
		m.Close()
		return nil, err
	}
	return m, nil
}

// Reading a data template can stop before the first process exists,
// for example when an offline image lacks part of /private/var/db.
func (m *Machine) bootMounts() (err error) {
	defer guard(&err)
	for i := range m.mounts {
		mt := &m.mounts[i]
		mt.keptToUpper()
		m.claim(mt)
		m.boot(mt)
	}
	m.overrides.System, err = m.readLaunchOverrides("disabled.plist")
	if err == nil {
		m.overrides.User, err = m.readLaunchOverrides(fmt.Sprintf("disabled.%d.plist", m.user.uid))
	}
	return err
}

func (m *Machine) warmIdlePast(now time.Time) bool {
	if m.warmIdleAt.IsZero() {
		m.warmIdleAt = now
		return false
	}
	return now.Sub(m.warmIdleAt) >= 300*time.Millisecond
}

// Spawn makes a process of a guest, ready to run from dyld's entry point. Two guests may not
// provide the same service. A stop raised as the process is made, launchd starting the jobs it
// starts as it loads them among it, is the error.
func (m *Machine) Spawn(g Guest) (p *Process, err error) {
	m.thread.do(func() { p, err = m.spawn(g) })
	return p, err
}

func (m *Machine) spawn(g Guest) (p *Process, err error) {
	defer guard(&err)
	for _, name := range g.Services {
		if s := m.services[name]; s != nil && s.provider == nil && s.demanded {
			return nil, fmt.Errorf("the service %s is reserved by launchd", name)
		} else if s != nil && s.provider != nil {
			return nil, fmt.Errorf("the service %s is provided by both %s and %s", name, s.provider.exePath, g.Executable)
		}
	}
	if p, err = m.start(g); err == nil {
		m.holdForBoot(p)
	}
	return p, err
}

// start makes the process of a guest, and makes it the provider of its services.
func (m *Machine) start(g Guest) (p *Process, err error) {
	if g.readImage != nil {
		if g.Image, err = away(m.clock, g.readImage); err != nil {
			return nil, err
		}
		if g.Image == nil {
			return nil, fmt.Errorf("missing service executable %s in the restore image", g.Executable)
		}
	}
	image := g.Image
	if image == nil {
		if image, err = os.ReadFile(g.Executable); err != nil {
			return nil, err
		}
	}
	if refusedProgram(image) == eBADARCH {
		return nil, fmt.Errorf("guest executable: %w", errOtherProcessor)
	}
	path := GuestExe
	if g.Image != nil {
		path = canonical(g.Executable)
	}
	mainSlot := !m.hasMain && !m.warming
	if p, err = m.newProcess(g.Executable, image, path); err != nil {
		return nil, err
	}
	if mainSlot {
		if len(m.procs) > 1 {
			copy(m.procs[1:], m.procs[:len(m.procs)-1])
			m.procs[0] = p
		}
		m.hasMain = true
		if m.restoreRoot != nil {
			if m.backend == BackendUnicorn {
				m.bindRestoreRoot()
			} else {
				vmDo(m.bindRestoreRoot)
			}
		}
	}
	if mainSlot && m.cfg.Terminal != nil {
		m.attachHostTTY(p, m.cfg.Terminal)
	}
	// The first guest can itself be a job selected by a launch trigger.
	regularJob := g.Job != nil && !g.Job.legacy && g.instance == "" && g.client == nil
	if regularJob {
		m.scheduleActivation(g.Job.key(), time.Time{})
	}
	m.loadJobSockets(p)
	m.loadMatchJobs()
	m.startLoaded()
	m.loadPathJobs()
	p.lineage = m.descend(launchdLineage, p.uuid)
	if g.Root {
		p.uid, p.gid = 0, 0
	}
	if g.Owner != nil {
		p.uid, p.gid = g.Owner.UID, g.Owner.GID
	}
	p.groups = g.Groups
	env, err := p.jobUserEnv(g.Env, g.Job)
	if err != nil {
		m.procs = slices.DeleteFunc(m.procs, func(x *Process) bool { return x == p })
		if mainSlot {
			m.hasMain = false
		}
		p.Close()
		return nil, err
	}
	if dir := g.Dir; dir != "" {
		if rest, ok := strings.CutPrefix(dir, "~/"); ok {
			dir = m.user.home + "/" + rest
		}
		if errno := p.changeDirectory(dir); errno != 0 {
			m.procs = slices.DeleteFunc(m.procs, func(x *Process) bool { return x == p })
			if mainSlot {
				m.hasMain = false
			}
			p.Close()
			return nil, fmt.Errorf("chdir %q: guest errno %d", dir, -errno)
		}
	}
	p.initialDomain = initialBootstrap(p.uid, g.Job, g.SystemSession)
	if g.domain != nil {
		p.initialDomain, p.domain, p.auditAsid = bootstrapOtherUser, g.domain, g.domain.audit
	}
	if g.Image != nil {
		p.raise(p.raisedBy(path))
	}
	p.systemSession, p.plist = g.SystemSession, g.Job
	// A job is the kind of process its plist says. A program run by hand is of its terminal's
	// kind, an app's, as measured in a terminal of a Mac's (over ssh it is none, sshd being
	// none). A framework's service bundle's process that is a job of the system's or a user's
	// is adaptive, or an app if its main thread runs an application's loop: launchd says so of
	// each such a Mac runs (routine 712's process-type, 1536 or 256, macOS 27.2: see
	// serviceBundleAttrs).
	switch {
	case g.Job == nil:
		p.kind = 0x100
	case g.Job.plist != nil && g.Job.plist.ext != nil:
		p.kind = uint32(g.Job.plist.ext.kind) // an extension is the kind launchd says it is (see extensionAttrs)
	case g.Job.plist != nil && g.Job.plist.submitted != nil:
		p.kind = 0x100 // an app a manager of processes had launchd start: spawn type app, as launchctl says of System Settings opened from the Dock (macOS 27.2, a virtual Mac)
	case g.Job.plist != nil && g.Job.plist.application:
		p.kind = 0x100 // an app, as launchctl says of nsattributedstringagent (spawn type 1) in a virtual machine (macOS 27.2)
	case g.Job.plist != nil && g.Job.plist.xpcService && g.Job.plist.service["RunLoopType"] == "_NSApplicationMain":
		p.kind = 0x100 // a service bundle whose main thread runs an application's loop is an app, as launchctl says of ColorSampler and CursorUIViewService (spawn type 1, macOS 27.2, see serviceBundleAttrs)
	case g.Job.plist != nil && g.Job.plist.xpcService:
		p.kind = 0x600
	case g.Job.plist == nil:
		p.kindUnknown = "a job with no plist to say its kind"
	default:
		kind, spelt, known := g.Job.plist.kind()
		if p.kind = uint32(kind); !known {
			p.kindUnknown = "a job of kind " + spelt
		}
	}
	if g.Job != nil && !g.Job.Agent && !p.cache.Platform.Embedded() {
		// The session of a Mac's daemon is logged in as the user its job runs as, by name: root,
		// or the plist's UserName (as getlogin has it in daemons run as root, _lp and _audiomxd
		// in a virtual machine, macOS 27.2). An iPhone's was not measured.
		name := "root"
		if g.Job.plist != nil && g.Job.plist.UserName != "" {
			name = g.Job.plist.UserName
		}
		if m.logins == nil {
			m.logins = map[uint32]string{}
		}
		m.logins[p.sessionOf()] = name
	}
	p.systemAudit = g.SystemSession || (g.Job != nil && !g.Job.Agent)
	p.responsible = responsibleToken{uid: p.uid, gid: p.gid, pid: p.pid, version: p.version, unique: p.unique}
	p.coalitions = m.jobCoalitions(p, &g)
	if regularJob {
		if m.jobStarts == nil {
			m.jobStarts = map[string]int{}
		}
		key := g.Job.key()
		m.jobStarts[key]++
		delete(m.activationDue, key)
		delete(m.pendingMatches, key)
		m.pathJobStarted(key)
		for i := range m.intervalJobs {
			if j := &m.intervalJobs[i]; jobKey(j.Label, j.Agent) == key {
				j.due = time.Time{}
			}
		}
		// Another trigger can satisfy a calendar launch waiting on the throttle.
		for i := range m.calendarJobs {
			if j := &m.calendarJobs[i]; j.throttled && jobKey(j.Label, j.Agent) == key {
				j.arm(m.clock, m.clock.now(), m.calendarZone)
			}
		}
		if m.eventJobs[key] != nil {
			if prev := m.lastJob(key, p); prev != nil && prev.exited {
				p.events, prev.events = prev.events, nil
			}
			m.bindEventJob(key)
		}
	}
	services := m.services
	if g.userDomain { // an agent launchd started for the user (see userDomain)
		services = m.userServices
	}
	if g.domain != nil { // an agent of another user's domain (see userDomain)
		services = g.domain.services
	}
	if g.client != nil { // an Application service bundle's, its client's alone
		services, p.appClient, p.appInstance = g.client.appServices, g.client, g.instance
		p.serviceAuditSession(g)
		g.client.appInstances = append(g.client.appInstances, p)
	}
	if g.client == nil {
		p.appInstance = g.instance // of a daemon that has instances, which of them (see instanceService)
	}
	for _, name := range g.Services {
		name += g.instance
		if s := services[name]; s != nil { // looked up already, and waited for (see onDemand)
			if s.port != nil {
				s.port.onPost = nil
			}
			s.first = ""
			s.provider = p
		} else {
			// Not reserved first: what the job's plist says of the name holds all the same.
			base := strings.TrimSuffix(name, g.instance)
			services[name] = &service{provider: p, hidden: g.Job.hides(base), quiet: g.Job.serviceOptions(base).quiet}
		}
	}
	defer guard(&err)
	if p.plist != nil && p.plist.Agent && p.plist.Sockets {
		m.makeJobSockets(p)
	}
	argv0 := p.path
	// ProgramArguments can name the process independently of Program.
	// For a script, prepareProgram has already replaced it with the interpreter.
	if g.Job != nil && g.Job.Program == g.Executable && len(g.Job.Arguments) > 0 {
		argv0 = g.Job.Arguments[0]
	}
	err = p.load(append([]string{argv0}, g.Args...), p.socketEnvironment(env), false)
	if err != nil && mainSlot {
		m.procs = slices.DeleteFunc(m.procs, func(x *Process) bool { return x == p })
		m.hasMain = false
	}
	return p, err
}

// Main is the guest the run is for: the first one started, or nil if no foreground guest is attached.
func (m *Machine) Main() *Process {
	if len(m.procs) == 0 || !m.hasMain {
		return nil
	}
	return m.procs[0]
}

// Processes are every guest that was started, the main one first.
func (m *Machine) Processes() []*Process { return m.procs }

// Close releases every process, the memory they shared, and the mount roots, and removes the
// directories the run was not given and made itself.
func (m *Machine) Close() {
	m.thread.do(m.close)
	m.thread.end()
	m.thread = nil
}

func (m *Machine) close() {
	vmReport()
	m.closeMapped()
	m.hostClose()
	m.closing = true // nobody waits any more: a file closed now wakes no one (see streamChanged)
	for _, p := range append(m.procs, m.replaced...) {
		p.Close()
	}
	if m.kext != nil {
		m.kext.close()
		m.kext = nil
	}
	if m.utilStore != nil && m.utilStore.file != nil {
		m.utilStore.file.Close()
	}
	m.utilStore = nil
	for _, s := range m.shared {
		s.free()
	}
	m.shared = nil
	m.cachePages = nil // drop views before returning frames to the allocator
	for _, ipa := range m.cacheFrames {
		m.framer.releaseFrame(ipa)
	}
	m.cacheFrames = nil
	for _, o := range m.openRegular {
		if o.reader != nil {
			o.reader.Close()
		}
	}
	m.openRegular = nil
	m.closeStdin()
	m.keepUnmounted()
	closeMounts(m.mounts)
	m.mounts = nil
	removeAll(m.ownedDirs)
	m.ownedDirs = nil
}

// Run runs the guests until the main one exits. Any other end (a fault, something unimplemented,
// the timeout, nothing left that could run) is a *StopError, and Diagnostics describes it. The
// timeout is time the guests had: what the host spends fetching for them is not counted (see
// clock).
func (m *Machine) Run(timeout time.Duration) (err error) {
	m.thread.do(func() { err = m.runGuests(timeout) })
	return err
}

func (m *Machine) runGuests(timeout time.Duration) error {
	defer m.watchDumps()()
	m.profile()
	m.lockProfile()
	if m.multiCore() {
		return m.runMultiCore(timeout)
	}
	return m.runThere(timeout, false, nil)
}

// runThere is run, on the thread of the virtual CPU where the machine has one of the host's
// (see vmDo): what the run does between a guest's turns, to its registers above all, is then
// done where they are, and not handed over to that thread piece by piece.
func (m *Machine) runThere(timeout time.Duration, warm bool, warmTarget *Process) (err error) {
	if m.backend == BackendUnicorn || vm.host == nil || vm.vcpuCount.Load() == 0 {
		return m.run(timeout, warm, warmTarget)
	}
	if leased := vmDoRun(m.context(), func() { err = m.run(timeout, warm, warmTarget) }); leased != nil {
		return leased
	}
	return err
}

func (m *Machine) run(timeout time.Duration, warm bool, warmTarget *Process) (err error) {
	defer m.guard(&err)
	if !warm && len(m.procs) == 0 {
		return fmt.Errorf("machine has no runnable processes")
	}
	if warm && len(m.procs) == 0 {
		return nil
	}
	if m.hostTTY != nil {
		if err := m.hostTTY.start(); err != nil {
			return fmt.Errorf("terminal: %w", err)
		}
		defer m.hostTTY.close()
	}
	m.warming = warm
	m.warmTarget = warmTarget
	defer func() { m.warming = false; m.warmTarget = nil; m.warmIdleAt = time.Time{} }()
	m.deadline = m.clock.now().Add(timeout)
	if !warm {
		if err := m.startLive(); err != nil {
			return fmt.Errorf("the live display: %w", err)
		}
		defer m.stopLive()
		m.startInput()
	}
	if warmTarget != nil {
		m.running = warmTarget
	} else {
		m.running = m.procs[0]
	}
	// As in mcMaintenanceLocked, create jobs queued at load before the
	// foreground guest can query the process list or message a service.
	// limit(unmeasured): Native macOS started a service-less RunAtLoad agent once. Ordering relative to the foreground guest and iOS timing are unmeasured.
	if (len(m.deferred) != 0 || !m.running.canContinue()) && !m.schedule() {
		return nil
	}
	for {
		if m.stopTriggered() {
			return nil
		}
		p := m.running
		if t := p.current; t.leaving != nil && t.canRun() { // its exit has waited long enough
			p.exitCode, p.exited = *t.leaving, true
		} else if !p.exited && !p.step() {
			return nil
		}
		if p.exited {
			m.exitWith(p)
		}
		if m.stopTriggered() {
			return nil
		}
		if (p.exited || p.reschedule()) && !m.schedule() {
			return nil
		}
	}
}

// exitWith is exit for a process that exited or was killed, saying which.
func (m *Machine) exitWith(p *Process) {
	how := fmt.Sprintf("with status %d", p.exitCode)
	if p.endSignal != 0 {
		how = fmt.Sprintf("by signal %d", p.endSignal)
	}
	m.exit(p, how)
}

// exit is what follows a process's end, however it came to it: its rights end with it, and if
// it is the guest the run is for, the others have only a while longer.
func (m *Machine) exit(p *Process, how string) {
	if p.exitedDone {
		return
	}
	p.exitedDone = true
	p.exitTicks = m.clock.ticks()
	if m.frozenBy == p {
		// limit(unmeasured): what becomes of a freeze (F_FREEZE_FS) whose process ends without thawing
		p.unimplemented("ending with the volumes frozen (F_FREEZE_FS)", nil)
		m.thaw()
	}
	if p == m.login {
		defer m.loggedIn(p, how)
	}
	p.early = !m.warming && len(m.procs) > 0 && p != m.procs[0] && p != m.login && !m.procs[0].exited && p.parent == nil // the login ends before the run's program goes on
	p.exited = true
	p.quiesce(false)
	p.abandonIO()
	p.note("exited %s", how)
	p.leaveEventStreams()
	p.detachEventJob()
	m.returnJobPorts(p, true)
	p.reap()
	if m.kext != nil {
		m.kext.releaseProcess(p)
	}
	m.unlockProcess(p.pid)
	for _, n := range slices.Sorted(maps.Keys(p.fds)) { // and its files, with the locks on them
		p.closeFD(n)
	}
	p.shmEnds()
	p.semEnds()
	p.leaveSession()
	m.orphanedStops(p)
	m.settleMapped()
	m.endedMemory(p)
	if parent := p.parent; parent != nil && !parent.exited {
		if parent.noChildWait() {
			parent.collectChild(p, nil)
		}
		told := pendingSignal{sig: sigChild, code: codeChildExited, status: int32(p.exitCode), pid: p.pid, uid: p.uid}
		if p.endSignal != 0 {
			told.code, told.status = codeChildKilled, int32(p.endSignal)
		}
		parent.sendSignal(told)
	}
	m.childExited(p)
	m.exitWatched(p)
	m.jobEnded(p)
	m.intervalJobEnded(p)
	m.socketJobEnded(p)
	m.pathJobEnded(p)
	p.endAppInstances()
	m.checkExitStop(p, how)
	if !m.warming && len(m.procs) > 0 && p == m.procs[0] {
		if m.skipSettle {
			return
		}
		// The others are asked to end, as launchd asks its daemons when they are no longer
		// wanted, and have a while to do what they do about that. One that keeps track of its
		// work in hand and has none is killed, as the kernel does it for launchd (terminate).
		m.settling = m.clock.now().Add(settleTime)
		for _, other := range m.live() {
			if other.terminate() == sigKill {
				other.note("sent SIGKILL, as it keeps track of its work in hand and has none")
				other.sendSignal(pendingSignal{sig: sigKill, status: sigKill, pid: launchdPID})
			} else if other.signalled(sigTERM) {
				other.note("sent SIGTERM")
			}
		}
	}
}

const sigTERM = 15

// settleTime is how long the daemons may go on after the guest has exited. What a daemon was
// asked to do it may do later, as a daemon that keeps something writes it a moment after it is given,
// and on a real system it is still there to do it. Here the run goes on until no daemon has
// anything left to do or to wait for, or until this much time has passed.
const settleTime = 5 * time.Second

// process is the process with a pid, if it has not exited.
func (m *Machine) process(pid uint32) *Process {
	for _, p := range m.procs {
		if p.pid == pid && !p.exited {
			return p
		}
	}
	return nil
}

// live are the processes that have not exited.
func (m *Machine) live() []*Process {
	var out []*Process
	for _, p := range m.procs {
		if !p.exited {
			out = append(out, p)
		}
	}
	return out
}

// XNU sets a BSD AST on the recipient and kicks its processor if it
// is running. A queued recipient in a guest with only one or two CPUs
// can otherwise wait a full quantum for every peer in front of it.
// limit(diverge): The scheduler can advance one pending handler between ordinary turns, without modeling XNU's dynamic priorities.
// Keep the ordinary cursor in place so a signal flood cannot starve it.
func (m *Machine) nextHandler(ordinary *thread) (*Process, *thread) {
	if m.signalTurn || ordinary == nil {
		m.signalTurn = false
		return nil, nil
	}
	var process *Process
	var target *thread
	for _, p := range m.procs {
		if len(p.pending) == 0 || p.exited || p.stopped || p.inKextRPC {
			continue
		}
		for _, s := range p.pending {
			t := s.to
			if t == nil || t.runningOn != nil || p.sigactions[s.sig].handler <= sigIgnore ||
				!s.takes(t) || !p.dispatchable(t) {
				continue
			}
			if t == ordinary {
				return nil, nil
			}
			if target == nil || t.ready < target.ready {
				process, target = p, t
			}
		}
	}
	m.signalTurn = target != nil
	return process, target
}

// next is the thread whose turn it is once the running one gave its turn up: of all that can
// run, in any process, the one that has been able to longest, the one that just gave its turn
// up while it still could going behind the rest. That is a Mac's run queue for threads of one
// priority, first in and first out (osfmk/kern/sched_prim.c), and all threads are of one here
// (limits.md): a thread a timer or a message woke waits for those that were woken before it,
// and not for every thread of every process that happens to come after the running one.
func (m *Machine) next() (*Process, *thread) {
	if p := m.running; p != nil && p.current != nil && p.current.canRun() {
		p.current.ready = runnableSeq.Add(1)
	}
	var process *Process
	var first *thread
	for _, p := range m.procs {
		if p.exited || p.stopped || p.inKextRPC {
			continue
		}
		for _, t := range p.threads {
			if p.dispatchable(t) && (first == nil || t.ready < first.ready) {
				process, first = p, t
			}
		}
	}
	if p, t := m.nextHandler(first); t != nil {
		return p, t
	}
	return process, first
}

// earlier is the one of two times that comes first, a zero time being none.
func earlier(a, b time.Time) time.Time {
	if b.IsZero() || !a.IsZero() && !b.Before(a) {
		return a
	}
	return b
}

// schedule is called between stretches of emulation once a thread gave up its turn: it brings in
// the next thread that can run, of any process, sleeping until the nearest deadline if none can.
// False is the end of the run: the guest has exited, and the others are at rest or out of time.
const warmIdleTimerWindow = 250 * time.Millisecond

func (m *Machine) schedule() bool {
	// A thread that gave its turn up, its time being up or a time having come for another, has
	// given it up whatever a system call of its left to be done.
	gaveUp := false
	if m.running != nil {
		gaveUp = m.running.yield
		m.running.yield = false
		m.running.stir()
	}
	warmTarget := m.warmTarget
	for {
		m.giveBackEnded()
		m.hostEvents() // what the host has brought meanwhile
		if m.stopTriggered() {
			return false
		}
		// What a system call left to be done. The thread that made it has not given up its
		// turn for that: it goes on, as a parent does before the child it started first runs.
		did := len(m.deferred) > 0
		m.runDeferred()
		if m.stopTriggered() {
			return false
		}
		if p := m.running; did && !gaveUp && p != nil && !p.exited && !p.stopped && !p.inKextRPC && p.canContinue() {
			p.switchTo(p.current)
			return true
		}
		m.turnOf = nil    // a new quantum even if the same thread wakes first
		var main *Process // the run's program, after what was left to be done (an execve of it makes another)
		if !m.warming && len(m.procs) > 0 {
			main = m.procs[0]
		}
		now := m.clock.now()
		began := time.Now()
		until, live, stuck := m.sweep(now)
		m.nextDue = until
		spent.sweep.Add(int64(time.Since(began)))
		spent.sweeps.Add(1)
		if m.stopTriggered() {
			return false
		}
		if len(m.deferred) > 0 {
			continue // what serving the processes left to be done, such as the end of one a timer's signal ended
		}
		warmSettled := m.warming && (warmTarget == nil || warmTarget.exited)
		if warmSettled && !live {
			return false
		}
		// What a guest sent beyond the machine and the host has not taken yet is waited for, for
		// as long as the daemons are (or, for a run that does not wait for them, as long as the
		// run may go on), as a kernel goes on sending what a program that exited had sent.
		inTime := now.Before(m.runLimit())
		owed := !m.warming && main.exited && inTime && m.hostOwes()
		if !m.warming && main.exited && (!live || m.skipSettle || !inTime) && !owed {
			return false
		}
		if p, t := m.next(); t != nil {
			if m.wasIdle {
				m.wasIdle = false
				profileWoke(p, t)
			}
			p.switchTo(t)
			m.running = p
			return true
		}
		m.wasIdle = true
		if warmSettled && !m.hostBusy() && (until.IsZero() || until.Sub(now) > warmIdleTimerWindow || m.warmIdlePast(now)) {
			return false
		}
		// A thread that waits for what the host may yet bring from beyond the machine is not
		// one that nothing can wake: the host is waited for, until a thread's time is up or
		// the run's.
		mainAlive := !m.warming && !main.exited
		if mainAlive && m.checkHostStdin() {
			continue
		}
		if owed || (mainAlive || m.warming) && m.hostLive() {
			limit := earlier(until, m.runLimit())
			if m.cfg.FastClock && !m.warming && !owed && !m.hostLiveExternal() && !until.IsZero() && until.Sub(m.clock.now()) > 100*time.Millisecond {
				// Only paravirtualized graphics is live and a real guest timer is pending:
				// wait briefly for in-flight GPU completion, then warp to the guest timer (never
				// directly to m.deadline when no guest timer is pending).
				grace := earlier(limit, m.clock.now().Add(50*time.Millisecond))
				if m.hostWait(grace) {
					continue
				}
				if m.stopTriggered() {
					return false
				}
				if m.clock.advanceTo(limit) {
					continue
				}
			}
			if !m.hostWait(limit) && !m.clock.now().Before(m.deadline) && (m.warming || !main.exited) {
				stopKind(StopTimeout, "timed out with every thread waiting, and nothing come from beyond the machine")
			}
			continue
		}
		if m.idle(until, stuck) {
			return false
		}
		if m.cfg.FastClock && !m.warming && !until.IsZero() {
			if m.clock.advanceTo(earlier(until, m.deadline)) {
				continue
			}
		}
		m.hostWait(until) // or for what the host brings sooner
	}
}

// runDeferred runs what system calls left to be done, and what that left in turn.
func (m *Machine) runDeferred() {
	for len(m.deferred) > 0 {
		do := m.deferred[0]
		m.deferred = m.deferred[1:]
		do()
	}
}

// sweep runs what is due at now: a driver's timers, the processes' own, and the end of the
// waits whose time is up. until is the nearest deadline still ahead, live whether any process
// is left, and stuck whether a thread waits for what nothing can bring.
func (m *Machine) sweep(now time.Time) (until time.Time, live, stuck bool) {
	if m.kext != nil {
		if m.kextBusy {
			until = m.kext.nextTimer() // another vCPU is in the driver: its timers wait for it
		} else {
			until = m.kext.runTimers(now) // what a driver left to be run at a later time
		}
	}
	if len(m.tcpProbes) != 0 {
		until = earlier(until, m.tcpProbeTimers(now))
	}
	if len(m.netTimers) != 0 {
		until = earlier(until, m.runNetTimers(now))
	}
	if m.sendWaiters != 0 {
		m.resumeSends(now)
	}
	until = earlier(until, m.startActivationJobs(now))
	until = earlier(until, m.startIntervalJobs(now))
	until = earlier(until, m.startCalendarJobs(now))
	until = earlier(until, m.startPathJobs(now)) // the jobs launchd held back
	many := m.multiCore()
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		if !p.legacyKillAt.IsZero() {
			if now.Before(p.legacyKillAt) {
				until = earlier(until, p.legacyKillAt)
			} else {
				p.sendSignal(pendingSignal{sig: sigKill, status: sigKill, pid: launchdPID})
				continue
			}
		}
		// A process that nothing has touched since it was last looked at (see quiet), and
		// that has nothing due yet, is as it was then: with some sixty processes of which a
		// few are at work, most looks at most of them found nothing. On more than one CPU a
		// process with a thread on one is looked at each time, as it is at work; a thread that
		// leaves its CPU stirs its process (see vcpuWorker), as the turn's end does on one.
		if p.quiet && (!many || !p.onCPU()) && (p.quietUntil.IsZero() || p.quietUntil.After(now)) {
			until, stuck, live = earlier(until, p.quietUntil), stuck || p.quietStuck, true
			continue
		}
		p.quiet = true // unless serving it, or waking a thread of it, ends that
		next, own, polls := p.serve(now), false, p.inKextRPC
		ended := true
		for _, t := range p.threads {
			t.of = p
			ended = ended && t.state == dead
			if t.state != dead && t.suspendCount > 0 {
				own = true
			}
			if t.state != waiting {
				continue
			}
			// A wait in kevent, or in poll with a kqueue, is looked at each time (serveKevents).
			polls = polls || t.kind == waitKevent || t.kind == waitSelect && t.polling != nil && t.polling.hasKQ
			switch {
			case t.deadline.IsZero():
				// A wait for a message or a signal, or for the kernel to ask the resolver of
				// users something, may go on for good: that is a service with no client. Any other wait with no end is one that nothing can end.
				own = own || t.kind != waitPort && t.kind != waitSignal && t.kind != waitResolver &&
					!(t.kind == waitSelect && t.selecting != nil && t.selecting.empty())
			case !t.deadline.After(now):
				p.timerWake(t.timerDelay)
				late := t.late
				if s := t.sending; t.kind == waitSend && s != nil {
					p.returnSend(s)
				} else if t.kind == waitCond {
					late = p.condError(t, eTIMEDOUT)
				} else if t.kind == waitSelect && t.polling != nil {
					late = p.finishPoll(t, 0)
				} else if t.kind == waitSelect && t.selecting != nil {
					late = p.selectTimeout(t)
				} else if t.expired != nil {
					late, t.expired = t.expired(), nil
				}
				t.answer = &late
				t.wake()
			default:
				next = earlier(next, t.deadline)
			}
		}
		if ended {
			m.exit(p, "with its last thread") // as if main had returned 0
		}
		// And a queue that the state of a descriptor or another queue can make ready is
		// looked at each time, as nothing says when that state changes. (A watch of a file
		// is told what happened to it, which ends the quiet: see vnodeWatches.)
		for _, q := range p.lively {
			polls = polls || len(q.pipes) != 0 || len(q.kqs) != 0
		}
		// And one that has events and no thread for them yet is tried again each time.
		for _, q := range p.kqueues {
			polls = polls || (len(q.ready) != 0 || q.request != nil) && q.servicer == nil && q.owner == nil
		}
		p.quiet = p.quiet && p.still && !polls
		p.quietUntil, p.quietStuck = next, own
		until, stuck = earlier(until, next), stuck || own
		live = live || !p.exited
	}
	if len(m.legacyRestarts) > 0 {
		until = earlier(until, m.restartLegacy(now))
	}
	if m.sfi.active() {
		until = earlier(until, m.sweepSFI(now))
	}
	m.booted()
	return until, live, stuck
}

// runLimit is when the run ends whatever its guests do: its deadline, or the end of settling once
// the main guest has exited, if that comes first.
func (m *Machine) runLimit() time.Time {
	if !m.warming && len(m.procs) > 0 && m.procs[0].exited && !m.skipSettle {
		return earlier(m.settling, m.deadline)
	}
	return m.deadline
}

// idle is a run with no thread to run and nothing from the host to wait for. True is its end;
// a run nothing can go on with stops; false is a wait until until.
func (m *Machine) idle(until time.Time, stuck bool) bool {
	switch {
	case !m.warming && len(m.procs) > 0 && m.procs[0].exited && (until.IsZero() || until.After(m.runLimit())):
		return true
	case until.IsZero() && m.anyStopped():
		stopf("nothing left to run: what could run is stopped by a signal, and nothing will set it going")
	case until.IsZero() && !stuck:
		stopKind(StopIdle, "nothing left to run: every thread waits for a Mach message or for work, and nothing here will send one. A service waiting for a client ends this way")
	case until.IsZero():
		stopf("deadlock: no thread can run, and nothing is due that would let one")
	case !until.Before(m.deadline):
		stopKind(StopTimeout, "timed out with every thread waiting")
	}
	return false
}

// Diagnostics describes a run that stopped: what the process that had the turn was doing, and
// where the threads of the others are.
func (m *Machine) Diagnostics() (s string) {
	m.thread.do(func() { s = m.diagnostics() })
	return s
}

func (m *Machine) diagnostics() string {
	if m.running == nil {
		return ""
	}
	out := []string{m.running.diagnostics()}
	if waiting := m.running.unreceived(); waiting != "" {
		out = append(out, waiting)
	}
	for _, p := range m.live() {
		if p != m.running {
			out = append(out, fmt.Sprintf("  threads of %s (pid %d):", p.label, p.pid), p.threadList())
			if waiting := p.unreceived(); waiting != "" {
				out = append(out, waiting)
			}
		}
	}
	if len(m.procs) > 1 {
		out = append([]string{fmt.Sprintf("  in %s (pid %d):", m.running.label, m.running.pid)}, out...)
	}
	return strings.Join(out, "\n")
}
