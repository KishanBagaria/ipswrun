package emulator

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

// A process starts another with posix_spawn: a program of the build's, of the home or of a
// mount, or its own, as a process of its own on the machine, with the descriptors it is left by
// its parent and what it is told to do with them. The parent learns how it ended with wait4.
// What a Mac's kernel does was measured with tests/kernel/proc/spawn.c. fork and execve, which make a
// process of a running one's memory or put a program in its place, are not here.

const (
	eCHILD        = 10
	eNOEXEC       = 8
	eBADARCH      = 86
	eBADMACHO     = 88
	waitNoHang    = 0x1
	waitStopped   = 0x2  // WUNTRACED: of children that were stopped (see stops.go)
	waitContinued = 0x10 // WCONTINUED: and of those that went on again

	// What a child is to be started with, of its attributes' flags (POSIX_SPAWN_…).
	spawnResetIDs       = 0x1
	spawnSetPgroup      = 0x2
	spawnSetSigdef      = 0x4
	spawnSetSigmask     = 0x8
	spawnSetExec        = 0x40
	spawnNanoAllocator  = 0x200 // _POSIX_SPAWN_NANO_ALLOCATOR: tell it to use the allocator of small blocks
	spawnSetSID         = 0x400
	spawnCloexecDefault = 0x4000

	spawnActionSize = 1040 // of one thing to do with a descriptor (_psfa_action_t)

	fdCloexec = 0x1 // FD_CLOEXEC
)

// waiting4 is a wait4 that waits: for which child, and where to say how it ended.
type waiting4 struct {
	pid            int32
	status, rusage uint64
	options        uint64
	group          uint32 // of one that waits for the children of a group: which
	// Of waitid, which says more and may ask for less: where its siginfo goes, whether it
	// asks of children that ended at all, and whether what it is told is left to be told
	// again (WNOWAIT).
	info       uint64
	id         bool
	unended    bool
	leave      bool
	noChildren bool // it asks of a group or a child that no child is
}

// program is the executable at a path, and the name to run it under; or the error posix_spawn
// answers with for a path that cannot be run.
func (p *Process) fileToRun(path string) ([]byte, int64) {
	if p.slashedFile(path) {
		return nil, -eNOTDIR
	}
	abs := p.absolute(path)
	if len(p.pathsGiven) < 8 && !slices.Contains(p.pathsGiven, abs) {
		p.pathsGiven = append(p.pathsGiven, abs)
	}
	return p.fileToRunAt(abs, 0)
}

// fileToRunAt is fileToRun of a path that so many links under the home or a mount led to: one
// that leads out of its folder, to the system's files or another mount, is followed as any name
// is (measured of links to /usr/bin/true, to /usr/bin and to the root), and one too many is ELOOP.
func (p *Process) fileToRunAt(abs string, links int) ([]byte, int64) {
	if abs == p.path {
		return p.exe, 0
	}
	if errno := p.refusals[abs]; errno != 0 { // a step up in its path could not be taken (see upward)
		return nil, -errno
	}
	if p.blockedAt(abs) || p.lastLinkClosed(abs) { // from the source and not measured: a program is found as any name is
		return nil, -eACCES
	}
	var image []byte
	for _, m := range p.mounts {
		if !under(abs, m.guest) {
			continue
		}
		if to, _, leads := m.leadsOut(m.rel(abs)); leads {
			if links == 32 { // MAXSYMLINKS
				return nil, -eLOOP
			}
			return p.fileToRunAt(canonical(to), links+1)
		}
		break
	}
	switch t, ok := p.lookup(abs); {
	case ok && t.kind == dirFD:
		return nil, -eACCES
	case ok && t.kind == hostFD && t.root != nil:
		var st syscall.Stat_t
		if err := t.statRaw(true, &st); err != nil {
			return nil, hostErrno(err)
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR || st.Mode&0o111 == 0 {
			return nil, -eACCES
		}
		p.m.beforeReadAt(t)
		var err error
		if image, err = t.readFile(); err != nil {
			return nil, hostErrno(err)
		}
	case ok && t.kind == hostFD:
		p.m.beforeReadAt(t)
		var err error
		if image, err = os.ReadFile(t.host); err != nil {
			return nil, hostErrno(err)
		}
	default:
		// Of the build: any of its programs can be run, whatever of it the guest may read.
		if p.m.cfg.Program == nil {
			return nil, -eNOENT
		}
		data, dir, err := away3(p.m.clock, func() ([]byte, bool, error) { return p.m.cfg.Program(abs) })
		switch {
		case err != nil:
			p.readFailed(fmt.Sprintf("read %s: %v", abs, err), "EIO")
			return nil, -eIO
		case dir:
			return nil, -eACCES
		case data == nil:
			return nil, -eNOENT
		}
		image = data
	}
	return image, 0
}

// program is what is to be run for a path and the arguments it is given: the program at the
// path, or for a script, a file that begins with #!, the program its first line names, which is
// started with the words after it on that line, the script's path, and the script's arguments
// after its name. It answers with the program, its path, and what it is started with.
func (p *Process) program(path string, argv []string) ([]byte, string, []string, int64) {
	image, errno := p.fileToRun(path)
	if errno != 0 {
		return nil, "", nil, errno
	}
	p.raising = p.raisedBy(path)
	if words, ok := scriptLine(image); ok {
		p.raising = nil // a script's bits are not taken: from the source (kern.sugid_scripts is 0)
		if len(words) == 0 {
			return nil, "", nil, -eNOEXEC
		}
		if image, errno = p.fileToRun(words[0]); errno != 0 {
			return nil, "", nil, errno
		}
		if _, nested := scriptLine(image); nested {
			// XNU exec_shell_imgact rejects nested #! interpreters with ENOEXEC (IMGPF_INTERPRET),
			// as measured on macOS 27.2.1 for both posix_spawn and execve.
			return nil, "", nil, -eNOEXEC
		}
		argv = append(append(slices.Clone(words), path), argv[min(1, len(argv)):]...)
		path = words[0]
	}
	if errno := refusedProgram(image); errno != 0 {
		return nil, "", nil, -errno
	}
	if _, err := macho.NewFatFile(bytes.NewReader(image)); err != nil {
		if _, err := machoHeaders(bytes.NewReader(image)); err != nil {
			return nil, "", nil, -eNOEXEC
		}
	}
	if _, err := thin(image, 0, cpuSubtypeARM64E); err != nil {
		return nil, "", nil, -eBADARCH
	}
	return image, p.absolute(path), argv, 0
}

// errOtherProcessor is of a program that has code for other processors alone.
var errOtherProcessor = errors.New("a Mach-O of another processor's, with no arm64 slice")

// refusedProgram is why the kernel does not run a Mach-O, by its headers, or 0: ENOEXEC of one
// that is no program, EBADARCH of one of another processor's or byte order, and of a fat one,
// EBADMACHO if its slices are twice of one processor, overlap or are not all in the file, and
// EBADARCH if none is arm64's. In this order, as the kernel's source has it (exec_mach_imgact,
// exec_fat_imgact) and as measured in a virtual machine without Rosetta on macOS 27.3
// (tests/kernel/proc/otherarch.c).
func refusedProgram(image []byte) int64 {
	const (
		header32, swapped32, swapped64 = 0xFEEDFACE, 0xCEFAEDFE, 0xCFFAEDFE
		executable, fatHeader, fatArch = 2, 8, 20
	)
	// The kernel reads a page, with zeros after a shorter file's end.
	page := make([]byte, pageSize)
	copy(page, image)
	thin := func(head []byte) int64 {
		switch le.Uint32(head) {
		case swapped32, swapped64:
			return eBADARCH
		case header32, machHeader64:
			if le.Uint32(head[12:]) != executable {
				return eNOEXEC
			}
			if types.CPU(le.Uint32(head[4:])) != cpuARM64 {
				return eBADARCH
			}
		}
		return 0
	}
	if be := binary.BigEndian; be.Uint32(page) == 0xCAFEBABE {
		count := uint64(be.Uint32(page[4:]))
		if count > (pageSize-fatHeader)/fatArch {
			return eBADMACHO
		}
		type slice struct {
			cpu, subtype uint32
			start, end   uint64
		}
		var slices []slice
		arm := -1
		for i := range count {
			a := page[fatHeader+i*fatArch:]
			s := slice{be.Uint32(a), be.Uint32(a[4:]), uint64(be.Uint32(a[8:])), 0}
			s.end = s.start + uint64(be.Uint32(a[12:]))
			if s.start < fatHeader+count*fatArch || s.end > uint64(len(image)) {
				return eBADMACHO
			}
			for _, o := range slices {
				if s.cpu == o.cpu && s.subtype == o.subtype || s.start < o.end && o.start < s.end {
					return eBADMACHO
				}
			}
			if types.CPU(s.cpu) == cpuARM64 && arm < 0 {
				arm = int(i)
			}
			slices = append(slices, s)
		}
		if arm < 0 {
			return eBADARCH
		}
		head := make([]byte, 32)
		copy(head, image[slices[arm].start:slices[arm].end])
		return thin(head)
	}
	return thin(page)
}

const scriptLineBytes = 512

// scriptLine is the words of a script's first line after its #!, and whether the file is one.
func scriptLine(file []byte) ([]string, bool) {
	line, ok := bytes.CutPrefix(file[:min(len(file), scriptLineBytes)], []byte("#!"))
	if !ok {
		return nil, false
	}
	line, _, _ = bytes.Cut(line, []byte("\n"))
	return strings.Fields(string(line)), true
}

// away3 is away for a fetch of two results.
func away3[A, B any](c *clock, fetch func() (A, B, error)) (a A, b B, err error) {
	_, err = away(c, func() (struct{}, error) {
		var e error
		a, b, e = fetch()
		return struct{}{}, e
	})
	return a, b, err
}

// strings reads a list of pointers to strings that ends with none: arguments, or an environment.
func (p *Process) strings(addr uint64) []string {
	var out []string
	for ; addr != 0 && len(out) < 1<<16; addr += 8 {
		at := p.u64(addr)
		if at == 0 {
			break
		}
		out = append(out, p.written(at)) // an argument is no path to the kernel, whatever it begins with
	}
	return out
}

// The guest's 8 GiB qualifies for scale_setup's 4 GiB increments.
// XNU bsd_scale_setup scales arm64's NPROC (1000) and gives a user
// two thirds of it. The host's 128 GiB reaches the cap of 16.
// limit(unmeasured): kern.maxproc and kern.maxprocperuid use XNU's normal boot scaling at the guest memory size. The limits were measured on macOS, not an iPhone.
const (
	maxProc       = 1000 * min(16, guestMemory/(4<<30))
	maxProcPerUID = maxProc * 2 / 3
)

// XNU kern_fork.c counts the real user and reserves the last slot for
// root. Unreaped children still count. The kernel task itself does not.
// The user is the calling thread's (kauth_getruid), which is another's
// where the thread has taken its place (settid), and a process is that
// user's by its own credentials (chgproccnt at fork and at reaping), so
// root's process whose thread it is is not counted as the user's, as
// measured as root (macOS 27.2; tests/kernel/system/threadnproc.c).
func (p *Process) processLimitReached() bool {
	uid := p.ids().ruid
	total, owned := 1, uint64(0) // launchd
	for _, q := range p.m.procs {
		if q.there() {
			total++
			if q.ownIDs().ruid == uid {
				owned++
			}
		}
	}
	return total >= maxProc || uid != 0 && (total >= maxProc-1 || owned >= p.rlimit(rlimitNproc)[0])
}

// ownFileOf gives a process started by p from the guest's own executable, which is a file of the
// host's, the file it is: p's, or if p is another program the run's first process's.
func (child *Process) ownFileOf(p *Process) {
	if main := p.m.Main(); p.path != GuestExe && main != nil {
		p = main
	}
	if child.path == GuestExe && p.path == GuestExe {
		child.exePath = p.exePath
	}
}

// sysPosixSpawn is posix_spawn(&pid, path, description, arguments, environment).
func sysPosixSpawn(p *Process, a []uint64) int64 {
	path := p.cstr(a[1])
	var flags uint16
	var policy uint32
	var kind uint32 // psa_apptype: the kind of process to start it as, if one is said
	var actions []byte
	var ports []portAction
	if a[2] != 0 {
		desc := p.read(a[2], 48)
		if size, attr := le.Uint64(desc), le.Uint64(desc[8:]); attr != 0 && size >= 2 {
			flags = uint16(p.u32(attr))
			if size >= 36 { // psa_pcontrol
				if action := p.u32(attr + 32); action <= 3 {
					policy = action
				}
			}
			if size >= 40 {
				kind = p.u32(attr + 36)
			}
		}
		if size, at := le.Uint64(desc[16:]), le.Uint64(desc[24:]); at != 0 {
			actions = p.read(at, size)
			if size < 8 || size != 8+uint64(le.Uint32(actions[4:]))*spawnActionSize {
				p.unimplemented("posix_spawn with file actions laid out another way", a)
				return -eINVAL
			}
		}
		var errno int64
		if ports, errno = p.readPortActions(le.Uint64(desc[32:]), le.Uint64(desc[40:]), a); errno != 0 {
			return errno
		}
	}
	// The kinds a job of launchd's is of and an app with no face, each measured to be started
	// and to say its role as its kind does; a driver's, and the older bits, stop.
	if kind != 0 && (kind&^0xf00 != 0 || kind > 0x600) {
		p.unimplemented(fmt.Sprintf("posix_spawn of a process of kind %#x", kind), a)
		return -eNOSYS
	}
	if other := flags &^ (spawnResetIDs | spawnSetPgroup | spawnSetSigdef | spawnSetSigmask | spawnSetExec | spawnNanoAllocator | spawnSetSID | spawnCloexecDefault); other != 0 {
		p.unimplemented(fmt.Sprintf("posix_spawn with the flags %#x", other), a)
		return -eINVAL
	}
	if flags&spawnSetExec != 0 && p.takenStops("posix_spawn(POSIX_SPAWN_SETEXEC)", a) {
		return -eNOSYS
	}
	image, abs, argv, errno := p.program(path, p.strings(a[3]))
	raising := p.raising
	if errno != 0 {
		return errno
	}
	// The rest is done between two stretches of emulation and not inside this one: a new
	// process is a new engine, which is not to be made, or started, from within another's.
	env, parent, t, cwd := p.strings(a[4]), p.current, p.current, p.workingDirectory()
	// The group it is to be in: its parent's, or one it is told, which with 0 is one of its own.
	sigdefault, sigmask, group, ownGroup := uint32(0), parent.sigmask, p.group(), false
	if a[2] != 0 && flags&(spawnSetPgroup|spawnSetSigdef|spawnSetSigmask) != 0 {
		attr := p.read(p.u64(a[2]+8), 16)
		if flags&spawnSetPgroup != 0 {
			// As setpgid has it, and as measured (tests/kernel/proc/spawngroup.c): a group below zero
			// is EINVAL, and one that no process of the session is in EPERM; nothing is started.
			group = le.Uint32(attr[12:])
			switch ownGroup = group == 0; {
			case int32(group) < 0:
				return -eINVAL
			case !ownGroup && !p.groupThere(group):
				return -ePERM
			}
		}
		if flags&spawnSetSigdef != 0 {
			sigdefault = le.Uint32(attr[4:])
		}
		if flags&spawnSetSigmask != 0 {
			sigmask = le.Uint32(attr[8:])
		}
	}
	if flags&spawnSetExec != 0 {
		p.m.deferred = append(p.m.deferred, func() {
			p.bindCurrent(t)
			was, why := p.kind, p.kindUnknown
			if kind != 0 {
				p.kind, p.kindUnknown = kind, ""
			}
			if errno := p.execWith(abs, cwd, image, argv, env, actions, ports, flags, sigdefault, sigmask, group, ownGroup, raising, policy); errno != 0 {
				p.kind, p.kindUnknown = was, why
				t.answer = &result{x0: uint64(-errno), carry: true}
				t.wake()
			}
		})
		p.wait(waitSpawn, 0, time.Time{}, result{})
		return 0
	}
	// In XNU kern_exec.c, POSIX_SPAWN_SETPGROUP runs before POSIX_SPAWN_SETSID: if pgroup == 0,
	// the child becomes a process group leader (pgid == pid) and setsid() then fails with EPERM;
	// if pgroup != 0 (another existing group in parent's session), setsid() succeeds and gives
	// the child its own session and group (measured on macOS 27.2.1).
	if flags&spawnSetSID != 0 && flags&spawnSetPgroup != 0 && ownGroup {
		return -ePERM
	}
	p.m.deferred = append(p.m.deferred, func() {
		takeOff := p.wearOf(t) // whom the thread that asked has taken the place of, the new process is
		child, errno := p.spawn(abs, cwd, image, argv, env, actions, ports, flags, sigdefault, sigmask, raising)
		takeOff()
		var pid uint32
		if errno == 0 {
			pid = child.pid
			child.control.Policy = policy
			if kind != 0 {
				child.kind, child.kindUnknown = kind, ""
			}
			if flags&spawnSetSID != 0 {
				child.session, child.pgroup, child.controlt = 0, 0, false
			} else if child.pgroup = group; ownGroup {
				child.pgroup = 0
			}
		}
		if errno == 0 && a[0] != 0 {
			p.write(a[0], le32(pid))
		}
		t.answer = &result{x0: uint64(-errno), carry: errno != 0}
		t.wake()
	})
	p.wait(waitSpawn, 0, time.Time{}, result{})
	return 0
}

// spawn makes the process, or returns the error it could not be started for.
func (p *Process) spawn(abs, cwd string, image []byte, argv, env []string, actions []byte, ports []portAction, flags uint16, sigdefault, sigmask uint32, raising *Owner) (*Process, int64) {
	if p.processLimitReached() {
		return nil, -eAGAIN
	}
	child, err := p.m.newProcess(abs, image, abs)
	if err != nil {
		stopf("posix_spawn of %s: %v", abs, err)
	}
	child.ownFileOf(p)
	p.shmSpawned()
	p.cpuCopied(child)
	child.parent, child.ppid, child.execed = p, p.pid, true
	child.lineage = p.m.descend(p.lineage, child.uuid)
	child.cwd = cwd // the directory of the thread that started it
	p.handOn(child, false)
	// What a new program keeps of its parent's signals: those it ignores, and those the thread
	// that started it blocks, unless it is told otherwise.
	p.keepIgnored(child, sigdefault)
	child.current.sigmask = sigmask
	if errno := child.inherit(p, actions, flags&spawnCloexecDefault != 0); errno != 0 {
		p.m.discard(child)
		return nil, errno
	}
	p.startSpecial(child)
	if errno := p.doPortActions(child, ports); errno != 0 {
		p.m.discard(child)
		return nil, errno
	}
	child.execIDs(flags, raising)
	child.secureStdio()
	if err := child.load(argv, env, flags&spawnNanoAllocator != 0); err != nil {
		p.m.discard(child)
		return nil, -eNOEXEC
	}
	child.inheritRegistered(p)
	p.m.forkWatched(p.pid)
	p.note("  started %s as pid %d", abs, child.pid)
	return child, 0
}

// inherit gives a new process its parent's descriptors, does with them what it was told to, and
// closes those it is not to have. When forExec is true (POSIX_SPAWN_SETEXEC), O_CLOFORK descriptors
// are preserved unless confined and clofork marks carry over.
func (p *Process) inherit(parent *Process, actions []byte, closeAll bool) int64 {
	return p.inheritFDs(parent, actions, closeAll, false)
}

func (p *Process) inheritFDs(parent *Process, actions []byte, closeAll, forExec bool) int64 {
	p.inherits(parent)
	p.fds = map[uint64]fd{}
	for n, f := range parent.fds {
		if !forExec && parent.clofork[n] {
			continue // what is marked not to be handed on across fork
		}
		dup, keep, err := inheritFD(f, forExec)
		if err != nil {
			return hostErrno(err)
		}
		if !keep {
			continue
		}
		p.fds[n] = dup
		if forExec && parent.clofork[n] {
			if p.clofork == nil {
				p.clofork = map[uint64]bool{}
			}
			p.clofork[n] = true
		}
		if closeAll || parent.cloexec[n] {
			p.cloexec[n] = true
		}
	}
	const open, closing, dup2, inheriting, chdir = 0, 1, 2, 3, 5
	for at := 8; at < len(actions); at += spawnActionSize {
		action := actions[at : at+spawnActionSize]
		kind, n := le.Uint32(action), uint64(le.Uint32(action[4:]))
		var errno int64
		switch kind {
		case open:
			flags, mode := uint64(le.Uint32(action[8:])), uint64(le.Uint16(action[12:]))
			path, _, _ := bytes.Cut(action[14:], []byte{0})
			told := p.opening(string(path), flags) // a file it makes or empties is told of as of any open
			var watched func(int64)
			if p.m.vnodeWatched {
				watched = vnodeTeller{p: p}.opened(string(path), flags)
			}
			opened := p.doOpen(string(path), flags, mode)
			if told != nil {
				told(opened)
			}
			if watched != nil {
				watched(opened)
			}
			if errno = min(opened, 0); errno == 0 && uint64(opened) != n {
				errno = min(p.dupFD(uint64(opened), n, true), 0)
				p.closeFD(uint64(opened))
			}
			delete(p.cloexec, n)
		case closing:
			errno = p.closeFD(n)
		case dup2:
			to := uint64(le.Uint32(action[8:]))
			if errno = min(p.dupFD(n, to, true), 0); errno == 0 {
				delete(p.cloexec, to)
			}
		case inheriting:
			if p.fds[n] == nil {
				errno = -eBADF
			}
			delete(p.cloexec, n)
		case chdir:
			path, _, _ := bytes.Cut(action[8:], []byte{0})
			errno = p.changeDirectory(string(path))
		default:
			parent.unimplemented(fmt.Sprintf("posix_spawn file action %d", kind), nil)
			errno = -eINVAL
		}
		if errno != 0 {
			return errno
		}
	}
	for _, n := range slices.Sorted(maps.Keys(p.cloexec)) {
		p.closeFD(n)
	}
	return 0
}

// discard takes back a process that was never started.
func (m *Machine) discard(p *Process) {
	for _, n := range slices.Sorted(maps.Keys(p.fds)) {
		p.closeFD(n)
	}
	m.procs = slices.DeleteFunc(m.procs, func(q *Process) bool { return q == p })
	m.replaced = append(m.replaced, p)
}

// children are the processes p started that it has not yet been told the end of.
func (p *Process) children() []*Process {
	var out []*Process
	for _, q := range p.m.procs {
		if q.parent == p && !q.reaped {
			out = append(out, q)
		}
	}
	return out
}

// sysWait4 is wait4(pid, &status, options, &usage): how a child ended, once one has. It waits
// for one to, unless told not to.
func sysWait4(p *Process, a []uint64) int64 {
	pid := int32(a[0])
	// XNU ignores unrelated bits, but rejects a group it cannot negate.
	// Measured on macOS 27.2.1 (tests/kernel/proc/waitfault.c).
	if pid == math.MinInt32 {
		return -eINVAL
	}
	// Any child (-1), one, those of the caller's group (0) or those of a group. Of several
	// that have something to tell, the one started last is told first, as measured.
	w := &waiting4{pid: pid, status: a[1], rusage: a[3], options: a[2]}
	switch {
	case pid == 0:
		w.group = p.group()
	case pid < -1:
		w.group = uint32(-pid)
	}
	return p.waitFor(w)
}

// waitFor answers a wait4 or a waitid with a child that has something to tell, or waits for
// one, unless told not to.
func (p *Process) waitFor(w *waiting4) int64 {
	found := false
	children := p.children()
	slices.Reverse(children)
	for _, child := range children {
		if !w.wants(child) {
			continue
		}
		if found = true; child.exited && !w.unended {
			return p.reapChild(child, w)
		}
		if status, ok := w.changed(child); ok { // one that was stopped, or set going: what it has used is not said
			return p.tellChanged(child, w, status)
		}
	}
	switch {
	case !found:
		return -eCHILD
	case w.options&waitNoHang != 0:
		return 0
	}
	p.current.waiting4 = w
	p.wait(waitChild, 0, time.Time{}, result{})
	return 0
}

func (w *waiting4) wants(child *Process) bool {
	if w.noChildren {
		return false
	}
	if w.group != 0 {
		return child.group() == w.group
	}
	return w.pid <= 0 || uint32(w.pid) == child.pid
}

// waitCopy also checks the parent's protections when a child wakes a blocked
// waiter, outside the parent's syscall.
func (p *Process) waitCopy(addr uint64, data []byte) bool {
	prev := p.checkProt
	p.checkProt = true
	defer func() { p.checkProt = prev }()
	return p.writes(addr, data)
}

func (t *thread) finishChildWait(r int64) {
	t.waiting4 = nil
	if r < 0 {
		t.answer = &result{x0: uint64(-r), carry: true}
	} else {
		t.answer = &result{x0: uint64(r)}
	}
	t.wake()
}

// reapChild tells a parent how a child ended, which is the last that is heard of it.
func (p *Process) reapChild(child *Process, w *waiting4) int64 {
	if w.id {
		// As measured: the signal that ended it, or all of the status it left with but its
		// top byte, which wait4 says the low byte of.
		code, status := uint32(cldExited), child.exitWhole&0xFFFFFF
		if child.endSignal != 0 {
			code, status = cldKilled, uint32(child.endSignal)
		}
		if !p.waitCopy(w.info, childInfo(child, code, status)) {
			return -eFAULT
		}
		if w.leave {
			return 0
		}
	}
	if w.status != 0 && !p.waitCopy(w.status, le32(child.status())) {
		return -eFAULT
	}
	its := child.used()
	its.add(child.childrenUsed) // XNU kern_exit.c stores the sum in the zombie
	if w.rusage != 0 && !p.waitCopy(w.rusage, its.bytes()) {
		return -eFAULT
	}
	if !p.noChildWait() {
		p.childrenUsed.add(its)
	}
	p.collectChild(child, w)
	if w.id {
		return 0
	}
	return int64(child.pid)
}

const saNoChildWait = 0x20

func (p *Process) noChildWait() bool {
	a := p.sigactions[sigChild]
	return a.flags&saNoChildWait != 0 || a.handler == sigIgnore
}

// collectChild is also called at exit for SA_NOCLDWAIT. As measured on
// macOS 27.3.1, those children count in proc_pid_rusage but not getrusage.
func (p *Process) collectChild(child *Process, w *waiting4) {
	p.childUsage.add(child)
	child.reaped = true
	// Another thread that waits for what there is now no child to tell of is told so, as the
	// source has it (the wait is begun again, and finds none): not measured.
	for _, t := range p.waiters(waitChild, 0) {
		if o := t.waiting4; o != nil && o != w && !slices.ContainsFunc(p.children(), o.wants) {
			t.finishChildWait(-eCHILD)
		}
	}
}

const (
	cldExited    = 1 // CLD_EXITED
	cldKilled    = 2 // CLD_KILLED
	cldStopped   = 5 // CLD_STOPPED
	cldContinued = 6 // CLD_CONTINUED

	waitExited    = 0x4  // WEXITED
	waitIDStopped = 0x8  // WSTOPPED
	waitNoWait    = 0x20 // WNOWAIT
)

// childInfo is the siginfo waitid fills for a child: SIGCHLD, why, the child and its status,
// and nothing else, the user among what is left zero, as measured.
func childInfo(child *Process, code, status uint32) []byte {
	info := make([]byte, 104)
	le.PutUint32(info[0:], sigChild)
	le.PutUint32(info[8:], code)
	le.PutUint32(info[12:], child.pid)
	le.PutUint32(info[20:], status)
	return info
}

// sysWaitid is waitid(kind, id, &siginfo, options): of any child (P_ALL), one (P_PID) or those
// of a group (P_PGID), what wait4 tells and more of it, of the kinds asked for and no others:
// those that ended (WEXITED), were stopped (WSTOPPED) or set going again (WCONTINUED), left to
// be told again if asked (WNOWAIT). It answers 0, and writes nothing when told not to wait
// and there is nothing to tell. As measured on macOS 27.2.1 (tests/kernel/proc/waitid.c) and
// as the source has it: a kind that is none of the three is any child; a group or a child
// below zero, nothing asked for, and a bit that names nothing are EINVAL. On macOS 27.2.1,
// 0x40 with WNOHANG alone reported a SIGSTOP but neither a continuation nor an exit.
// The source rejects the bit and we do not know which kernels accept it.
func sysWaitid(p *Process, a []uint64) int64 {
	kind, id, options := uint32(a[0]), int32(a[1]), a[3]&0xFFFFFFFF
	switch {
	case options == 0, options&^(waitNoHang|waitExited|waitIDStopped|waitContinued|waitNoWait|0x40) != 0:
		return -eINVAL
	case (kind == 1 || kind == 2) && id < 0:
		return -eINVAL
	case options&0x40 != 0:
		p.unimplemented("waitid with the option 0x40", a)
		return -eNOSYS
	}
	w := &waiting4{pid: -1, info: a[2], options: options & (waitNoHang | waitContinued), id: true, unended: options&waitExited == 0, leave: options&waitNoWait != 0}
	if options&waitIDStopped != 0 {
		w.options |= waitStopped
	}
	switch kind {
	case 1: // P_PID
		w.pid, w.noChildren = id, id == 0
	case 2: // P_PGID
		w.group, w.noChildren = uint32(id), id == 0
	}
	return p.waitFor(w)
}

// childExited gives the threads of a parent that wait for a child the one that has just ended.
func (p *Process) finishVfork() {
	if done := p.vforkDone; done != nil {
		p.vforkDone = nil
		done()
	}
}

func (m *Machine) childExited(child *Process) {
	child.finishVfork()
	parent := child.parent
	if parent == nil || parent.exited {
		return
	}
	for _, t := range parent.waiters(waitChild, 0) {
		if w := t.waiting4; w != nil && w.wants(child) && !child.reaped && !w.unended {
			t.finishChildWait(parent.reapChild(child, w))
		}
	}
}

// sysGetppid is the process's parent, which is launchd once the one it came of has ended.
func sysGetppid(p *Process, a []uint64) int64 { return int64(p.parentPID()) }

func (p *Process) parentPID() uint32 {
	if p.parent != nil && p.parent.exited {
		return launchdPID
	}
	return p.ppid
}

// sysExecve is execve(path, arguments, environment): the program takes the place of the one that
// called, as the same process: with its pid, its parent and children, and the descriptors it is
// to keep. It answers only if the program cannot be run.
func sysExecve(p *Process, a []uint64) int64 {
	image, abs, argv, errno := p.program(p.cstr(a[0]), p.strings(a[1]))
	if errno != 0 {
		return errno
	}
	raising := p.raising
	// Its other threads end with the program they were of, whatever they were doing and
	// whichever thread asks, as measured (tests/kernel/proc/threadexec.c).
	env, t := p.strings(a[2]), p.current
	p.m.deferred = append(p.m.deferred, func() {
		p.bindCurrent(t)
		if errno := p.exec(abs, image, argv, env, raising); errno != 0 {
			t.answer = &result{x0: uint64(-errno), carry: true}
			t.wake()
		}
	})
	p.wait(waitSpawn, 0, time.Time{}, result{})
	return 0
}

// exec puts a new process in the place of p in the machine.
func (p *Process) exec(abs string, image []byte, argv, env []string, raising *Owner) int64 {
	return p.execWith(abs, p.cwd, image, argv, env, nil, nil, 0, 0, p.current.sigmask, 0, false, raising, 0)
}

// execInheritedCSFlags translates sticky CS_EXEC_SET_* flags from a parent/prior image into
// active CS_* flags on the new image, matching XNU bsd/kern/kern_exec.c:1575-1583 and measured
// on macOS 27.2.1.
func execInheritedCSFlags(from uint32) uint32 {
	const (
		csHard               = 0x00000100
		csKill               = 0x00000200
		csEnforcement        = 0x00001000
		csExecSetHard        = 0x00100000
		csExecSetKill        = 0x00200000
		csExecSetEnforcement = 0x00400000
	)
	var out uint32
	if from&csExecSetHard != 0 {
		out |= csHard
	}
	if from&csExecSetKill != 0 {
		out |= csKill
	}
	if from&csExecSetEnforcement != 0 {
		out |= csEnforcement
	}
	return out
}

// execWith implements execve and posix_spawn(POSIX_SPAWN_SETEXEC): replaces p in place with a new
// image, optionally applying spawn file actions, CLOEXEC_DEFAULT, signal defaults/mask, pgroup, and setsid.
func (p *Process) execWith(abs, cwd string, image []byte, argv, env []string, actions []byte, ports []portAction, flags uint16, sigdefault, sigmask, group uint32, ownGroup bool, raising *Owner, policy uint32) int64 {
	closeAll, setPgroup, setSID := flags&spawnCloexecDefault != 0, flags&spawnSetPgroup != 0, flags&spawnSetSID != 0
	p.quiesce(true)
	m := p.m
	at := slices.Index(m.procs, p)
	next, err := m.newProcess(abs, image, abs)
	if err != nil {
		stopf("execve of %s: %v", abs, err)
	}
	next.ownFileOf(p)
	m.procs = m.procs[:len(m.procs)-1] // where newProcess put it
	// forkproc clears p_pcaction. Plain exec retains the delay flag;
	// POSIX_SPAWN_SETEXEC installs the supplied policy and clears delay.
	next.control.Policy = policy
	next.control.DelayIdleSleep = flags&spawnSetExec == 0 && p.control.DelayIdleSleep
	next.pid, next.parent, next.ppid, next.began, next.startedAt = p.pid, p.parent, p.ppid, p.began, p.startedAt
	next.cwd, next.usage, next.early, next.pgroup, next.childrenUsed = cwd, p.usage, p.early, p.pgroup, p.childrenUsed
	if setPgroup {
		if ownGroup {
			next.pgroup = 0
		} else {
			next.pgroup = group
		}
	}
	next.waits, next.childUsage = p.waits, p.childUsage
	next.charged = [2]time.Duration{p.usage.user, p.usage.system} // all of it by threads that are gone
	p.handOn(next, false)
	next.plist, next.demanded = p.plist, p.demanded // launchd's job is the process, whatever program it becomes
	next.legacyKillAt, next.legacyStopping = p.legacyKillAt, p.legacyStopping
	next.role = p.role
	next.controlt = p.controlt // the same process
	p.keepIgnored(next, sigdefault)
	next.current.sigmask, next.itimer, next.execed = sigmask, p.itimer, true
	p.cpuLook() // a timer that ran out as it came here has its signal wait with the others
	p.execPending(next)
	customFDs := len(actions) > 0 || closeAll
	if customFDs {
		if errno := next.inheritFDs(p, actions, closeAll, true); errno != 0 {
			m.discard(next)
			return errno
		}
	}
	p.startSpecial(next) // a new task, made from this one
	if errno := p.doPortActions(next, ports); errno != 0 {
		m.discard(next)
		return errno
	}
	next.execIDs(flags, raising)
	if err := next.load(argv, env, flags&spawnNanoAllocator != 0); err != nil {
		m.discard(next)
		return -eNOEXEC
	}
	// In XNU (kern_exec.c:4485-4510), POSIX_SPAWN_SETEXEC applies POSIX_SPAWN_SETPGROUP and
	// POSIX_SPAWN_SETSID after image activation (past the point of no return); if either fails
	// with EPERM (session leader calling setpgid, or process-group leader calling setsid), the
	// process is killed with SIGKILL (measured on macOS 27.2.1).
	if setPgroup && p.sessionOf() == p.pid {
		m.discard(next)
		p.endBySignal(sigKill)
		return 0
	}
	if setSID {
		if (setPgroup && ownGroup) || len(m.inGroup(p.pid)) != 0 {
			m.discard(next)
			p.endBySignal(sigKill)
			return 0
		}
		next.session, next.pgroup, next.controlt = 0, 0, false
	}
	// From here it is the new program's: the descriptors that are to be kept, the children,
	// the services. The old one's ports end, as a task's do, and its memory with its engine.
	next.lineage = lineage{uuid: next.uuid, unique: p.unique, parentUnique: p.parentUnique, version: m.moveOn(), parentVersion: p.parentVersion} // the same process, of a later version
	p.becoming = true
	p.abandonIO()
	p.cpuBecomes(next)
	p.shmEnds()
	p.semEnds()
	if !customFDs {
		next.inherits(p)
		for _, n := range slices.Sorted(maps.Keys(p.fds)) {
			if p.cloexec[n] || fdConfined(p.fds[n]) {
				p.closeFD(n)
			}
		}
		next.fds, p.fds = p.fds, map[uint64]fd{}
		next.clofork = p.clofork // the marks go with the descriptors (not measured: what F_GETFD says of one after)
	} else {
		p.releaseForExec(next)
	}
	next.secureStdio()
	next.policy.role = p.policy.role // the kind of program it said it was goes with it, and not the tiers
	next.inheritRegistered(p)
	for _, q := range m.procs {
		if q.parent == p {
			q.parent = next
		}
	}
	m.returnJobPorts(p, false)
	m.everyService(func(s *service) {
		if s.provider == p {
			s.provider = next
		}
	})
	p.note("is now %s", abs)
	m.execWatched(p.pid)
	p.finishVfork()
	p.endAppInstances()
	if m.frozenBy == p { // the process that froze the volumes is the same one after exec
		m.frozenBy = next
	}
	p.exited = true
	p.reap()
	if next.group() == p.group() {
		next.groupOrder = p.groupOrder
	}
	m.procs[at] = next
	if m.running == p {
		m.running = next
	}
	// Its memory is given back once no vCPU runs a thread of it (see ended.go), and its engine,
	// then empty, is closed with the machine's others at the end.
	m.replaced = append(m.replaced, p)
	m.endedMemory(p)
	return 0
}

// releaseForExec tears down p's descriptor table after POSIX_SPAWN_SETEXEC with custom file
// actions or CLOEXEC_DEFAULT has committed to next: host files still held by next keep p's fcntl
// locks, non-host descriptors moved to next drop only the temporary refcount bump without firing
// close/unlock side effects, and descriptors not kept by next close normally.
func (p *Process) releaseForExec(next *Process) {
	marked := p.openEvtFiles()
	defer p.m.keepOpenEvtOf(marked, next)
	keptPtrs := make(map[fd]bool, len(next.fds))
	keptHost := map[hostFile]bool{}
	for _, f := range next.fds {
		keptPtrs[f] = true
		if hf, ok := f.(*hostFileFD); ok {
			var st syscall.Stat_t
			if syscall.Fstat(hf.host, &st) == nil {
				keptHost[hostFileOf(&st)] = true
			}
		}
	}
	for _, n := range slices.Sorted(maps.Keys(p.fds)) {
		f := p.fds[n]
		if hf, ok := f.(*hostFileFD); ok {
			var st syscall.Stat_t
			hasStat := syscall.Fstat(hf.host, &st) == nil
			delete(p.fds, n)
			delete(p.cloexec, n)
			delete(p.clofork, n)
			p.vnodeClosed(n)
			p.fdClosedKevents(n)
			if hasStat && len(p.m.ranges) != 0 && !keptHost[hostFileOf(&st)] {
				p.m.unlockOwner(hostFileOf(&st), lockOwner{pid: p.pid})
			}
			p.hostClose(hf)
		} else if keptPtrs[f] {
			delete(p.fds, n)
			delete(p.cloexec, n)
			delete(p.clofork, n)
			p.vnodeClosed(n)
			p.fdClosedKevents(n)
			f.release()
		} else {
			p.closeFD(n)
		}
	}
	p.fds = map[uint64]fd{}
}

// handOn gives a process what every process that comes of p has of it, whether a copy (fork), a
// program p starts (posix_spawn) or the one p becomes (execve): who it is, where its output
// goes, the mask for the files it makes, its limits, its priority and its I/O policies (measured
// in tests/kernel/proc/inherit.c; Darwin background flags, quarantine state and sticky csflags
// from XNU source and macOS 27.2.1 measurements). The policies of single threads go with them
// only to a copy, which has the thread.
func (p *Process) handOn(to *Process, threads bool) {
	to.become(p.whoItIs())
	to.stdio, to.session, to.systemSession = p.stdio, p.sessionOf(), p.systemSession
	to.loginPrompt = p.loginPrompt // the domain is the bootstrap port's, which goes with the process
	to.userSession = p.userSession
	to.initialDomain, to.domain = p.initialDomain, p.domain
	to.networkUUID = p.networkUUID
	to.systemAudit, to.responsible, to.coalitions = p.systemAudit, p.responsible, p.coalitions
	to.auditAsid, to.auditMasks = p.auditAsid, p.auditMasks
	to.sugid = threads && p.sugid // a copy is as its parent; a program started says anew (see raise)
	to.extensions = p.extensions
	to.profile = p.profile
	// The session's terminal is the newcomer's to use if it is p's and the session has one
	// now (the source's fork; measured of a copy made before the terminal was taken, and of
	// one made after it was let go).
	to.controlt = p.ownTerminal() != nil
	to.cmask, to.cmaskSet, to.nice, to.darwinBG, to.darwinBGExt = p.cmask, p.cmaskSet, p.nice, p.darwinBG, p.darwinBGExt
	// The kind of process it was started as goes to a copy, to what it starts saying no kind
	// and to what it becomes; its role before the user goes only to what it becomes (see
	// execWith), as measured (tests/kernel/system/darwinrole.c).
	to.kind, to.kindUnknown = p.kind, p.kindUnknown
	to.qtnID, to.qtnFlags = bytes.Clone(p.qtnID), p.qtnFlags
	if threads {
		to.extraCSFlags = p.extraCSFlags
	} else {
		to.extraCSFlags = execInheritedCSFlags(p.extraCSFlags)
	}
	to.rlimits = maps.Clone(p.rlimits)
	to.iopolicies = maps.Clone(p.iopolicies)
	if !threads {
		maps.DeleteFunc(to.iopolicies, func(key [2]uint32, _ uint32) bool { return key[0]>>16 != 0 })
	}
}

// keepIgnored has a new program ignore the signals the one that starts or becomes it ignores,
// but for those it is told to take as they come.
func (p *Process) keepIgnored(to *Process, sigdefault uint32) {
	for sig := 1; sig < numSignals; sig++ {
		if p.sigactions[sig].handler == sigIgnore && sigdefault>>(sig-1)&1 == 0 {
			to.sigactions[sig].handler = sigIgnore
		}
	}
}

// group is the process group p is in: its own, as one launchd started is, unless it was started
// into another.
func (p *Process) group() uint32 {
	if p.pgroup != 0 {
		return p.pgroup
	}
	return p.pid
}

func sysGetpgrp(p *Process, a []uint64) int64 { return int64(p.group()) }

// sessionOf is the session p is in: its own, as one launchd started is (setsid tells it so),
// or that of the process it came of.
func (p *Process) sessionOf() uint32 {
	if p.session != 0 {
		return p.session
	}
	return p.pid
}

// sysSetsid is setsid(): the process leaves for a session of its own, and a group of its own in
// it, unless there is a group of its pid already: its own, as one launchd started is in, or one
// it was the first of and left with others in it.
func sysSetsid(p *Process, a []uint64) int64 {
	if len(p.m.inGroup(p.pid)) != 0 {
		return -ePERM
	}
	if name, ok := p.m.logins[p.sessionOf()]; ok { // the new session has the name of the one it came from
		p.m.logins[p.pid] = name
	} else {
		delete(p.m.logins, p.pid)
	}
	p.session, p.pgroup, p.controlt = 0, 0, false
	return int64(p.pid)
}

// sysSetpgid is setpgid(pid, group): the caller (0) or a copy of it that is still the program
// it was goes into a group of its own (0, or its pid) or into another of its session. A child
// that has become or was started as another program is EACCES, and any other process ESRCH. One
// that leads its session stays in its group (EPERM), and a group there is not in the session is
// EPERM too.
func sysSetpgid(p *Process, a []uint64) int64 {
	pid, group := uint32(a[0]), int32(a[1])
	of := p
	if pid != 0 && pid != p.pid {
		if of = p.m.process(pid); of == nil || of.parent != p {
			return -eSRCH
		}
		if of.execed {
			return -eACCES
		}
	}
	to := uint32(group)
	if to == 0 {
		to = of.pid
	}
	switch {
	case group < 0:
		return -eINVAL
	case of.sessionOf() == of.pid || of.sessionOf() != p.sessionOf():
		return -ePERM
	case to != of.pid && !of.groupThere(to):
		return -ePERM
	}
	if of.group() == to {
		return 0
	}
	p.m.groupSeq++
	of.groupOrder = p.m.groupSeq
	if of.pgroup = to; to == of.pid {
		of.pgroup = 0
	}
	return 0
}

// groupThere is whether a group is one a process may go into: one a process of its session is in.
func (p *Process) groupThere(group uint32) bool {
	return slices.ContainsFunc(p.m.live(), func(q *Process) bool { return q.group() == group && q.sessionOf() == p.sessionOf() })
}

// sysGetsid is the session of a process, by its pid, or with 0 of the caller. launchd's is its
// own.
func sysGetsid(p *Process, a []uint64) int64 {
	pid := uint32(a[0])
	if pid == 0 {
		return int64(p.sessionOf())
	}
	if pid == launchdPID {
		return launchdPID
	}
	if q := p.m.process(pid); q != nil {
		return int64(q.sessionOf())
	}
	return -eSRCH
}

// sysGetpgid is the group of a process, by its pid, or with 0 of the caller.
func sysGetpgid(p *Process, a []uint64) int64 {
	if a[0] == 0 {
		return int64(p.group())
	}
	if uint32(a[0]) == launchdPID { // its own, as its record says
		return launchdPID
	}
	if q := p.m.process(uint32(a[0])); q != nil {
		return int64(q.group())
	}
	return -eSRCH
}

const (
	noteExit       = 0x80000000 // of a process filter: it ended, and
	noteFork       = 0x40000000 // it forked a child
	noteExec       = 0x20000000 // it became another program
	noteExitStatus = 0x04000000 // how it ended, as wait4 says it
)

// changeProc takes a change to a kqueue's interest in a process. A process that has ended, or that
// there never was, cannot be watched: the change is refused with ESRCH, as a Mac's kernel refuses
// it even of a child that has not been waited for.
func (p *Process) changeProc(q *kqueue, c kevent) {
	key := watchKey{c.ident, c.udata}
	if settledIn(q, q.procs, key, c, false) {
		return
	}
	w, ok := q.procs[key]
	switch {
	case !ok && p.m.process(uint32(c.ident)) == nil:
		q.refuse(c, eSRCH)
	case c.flags&evAdd != 0 && c.fflags&^(noteExit|noteExitStatus|noteExec|noteFork) != 0:
		p.unimplemented(fmt.Sprintf("a kqueue watching a process for unmeasured notes (%#x)", c.fflags), nil)
	case !ok:
		q.procs[key] = c
	default:
		// What it is told of, and whether it is disabled; what happened while it was disabled
		// is told once it is enabled (xnu's filt_procevent keeps it on the note).
		if c.flags&evAdd != 0 {
			w.fflags = c.fflags
		}
		switch {
		case c.flags&evEnable != 0:
			w.flags &^= evDisable
		case c.flags&evDisable != 0:
			w.flags |= evDisable
			for _, e := range q.takeReady(filterProc, c.ident, c.udata, false) {
				w.pending |= e.fflags
				if e.fflags&noteExit != 0 {
					w.data = e.data
				}
			}
		}
		q.procs[key] = w
		if w.flags&evDisable == 0 && w.pending != 0 {
			pending := w.pending
			w.pending = 0
			q.tellProc(key, w, pending, w.data)
		}
	}
}

// tellProc tells a kqueue's watch of a process what happened to it, with its exit status: now,
// or, while the watch is disabled, once it is enabled (xnu's filt_procevent keeps the notes, and
// the status, on the knote).
func (q *kqueue) tellProc(key watchKey, w kevent, fflags uint32, data int64) {
	if w.flags&evDisable != 0 {
		w.pending |= fflags
		if fflags&noteExit != 0 {
			w.data = data // the watch's own data is nothing to a process's watch
		}
		q.procs[key] = w
		return
	}
	event := w
	event.flags = w.flags&^evEnable | evClear
	event.fflags, event.data, event.pending = fflags, data, 0
	q.ready = append(q.ready, event)
	if handedOut(&w) {
		q.procs[key] = w
	} else {
		delete(q.procs, key)
	}
}

// watched calls tell for every watch a kqueue of a process that is running has on another, in an
// order that is the same every time.
func (m *Machine) watched(pid uint32, tell func(q *kqueue, key watchKey, w kevent)) {
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(p.kqueues)) {
			q := p.kqueues[id]
			for _, key := range slices.SortedFunc(maps.Keys(q.procs), func(a, b watchKey) int { return cmp.Compare(a.udata, b.udata) }) {
				// One whose process ended is told nothing more, of another given its pid.
				if key.ident == uint64(pid) && q.procs[key].flags&evEOF == 0 {
					tell(q, key, q.procs[key])
					p.stir()
				}
			}
		}
	}
}

// notifyUserProc records a proc note bit (noteFork or noteExec) on any user kqueue knote watching
// pid for that note, and wakes waiting kevent/poll threads.
func (m *Machine) notifyUserProc(pid uint32, bit uint32) {
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		changed := false
		for _, f := range p.fds {
			uq, ok := f.(*userKqueue)
			if !ok {
				continue
			}
			for _, n := range uq.notes {
				if n.event.filter == filterProc && uint32(n.event.ident) == pid && n.flags&bit != 0 {
					n.procEvents |= bit
					uq.changes++
					changed = true
				}
			}
		}
		if changed {
			p.serveKevents()
		}
	}
}

// exitWatched tells every kqueue that watches a process for NOTE_EXIT that it has ended. Its
// watches stay until they are taken away, or have told it, as a Mac's kernel keeps them.
func (m *Machine) exitWatched(ended *Process) {
	m.watched(ended.pid, func(q *kqueue, key watchKey, w kevent) {
		// The watch is kept, to be taken away, and happens once more at most (xnu's
		// filt_procevent marks it EV_EOF and EV_ONESHOT).
		w.flags |= evEOF | evOneshot
		q.procs[key] = w
		if w.fflags&noteExit == 0 {
			return
		}
		fflags, data := uint32(noteExit), int64(0)
		if w.fflags&noteExitStatus != 0 {
			fflags |= noteExitStatus
			data = int64(ended.status())
		}
		q.tellProc(key, w, fflags, data)
	})
	for _, p := range m.procs {
		if !p.exited {
			p.serveKevents()
		}
	}
}

// forkWatched tells every kqueue watching pid for NOTE_FORK that it forked a child.
func (m *Machine) forkWatched(pid uint32) {
	m.watched(pid, func(q *kqueue, key watchKey, w kevent) {
		if w.fflags&noteFork != 0 {
			q.tellProc(key, w, noteFork, 0)
		}
	})
	m.notifyUserProc(pid, noteFork)
}

// execWatched tells every kqueue that watches a process for the program it becomes that it has
// become another, and goes on watching it.
func (m *Machine) execWatched(pid uint32) {
	m.watched(pid, func(q *kqueue, key watchKey, w kevent) {
		if w.fflags&noteExec != 0 {
			q.tellProc(key, w, noteExec, 0)
		}
	})
	m.notifyUserProc(pid, noteExec)
}

// sysVfork is vfork() (syscall 66), called by libsystem_kernel on macOS 11-12 and iOS 14-15
// (newer libsystem_kernel routes vfork() to fork() and disables CONFIG_VFORK). It forks the
// process with the same x0/x1 convention as fork and suspends the calling parent thread until
// the child exits or calls execve (matching XNU vfork scheduling without sharing memory, since
// modern macOS vfork does not share memory with the parent).
func sysVfork(p *Process, a []uint64) int64 {
	t := p.current
	p.m.deferred = append(p.m.deferred, func() {
		p.bindCurrent(t)
		if p.processLimitReached() {
			t.answer = &result{x0: eAGAIN, carry: true}
			t.wake()
			return
		}
		child := p.fork()
		p.setX(1, 0)
		t.answer = &result{x0: uint64(child.pid)}
		child.vforkDone = func() {
			if t.state == waiting && t.kind == waitSpawn {
				t.wake()
			}
		}
	})
	p.wait(waitSpawn, 0, time.Time{}, result{})
	return 0
}

// sysFork is fork(): a copy of the process, which goes on from the same place as the thread that
// called, with memory of its own that starts as the parent's, the parent's descriptors and what
// it has said of signals, and no other of its threads, ports, timers or locks. The parent is
// answered with the copy's pid, and the copy is told that it is the copy.
// limit(diverge): fork eagerly copies all touched pages instead of copy-on-write. An exited process keeps its memory until the run ends on Unicorn engines, as the run's own program does on every engine.
func sysFork(p *Process, a []uint64) int64 {
	t := p.current
	p.m.deferred = append(p.m.deferred, func() {
		p.bindCurrent(t)
		takeOff := p.wear() // whom the thread has taken the place of, the copy is, and is counted as
		if p.processLimitReached() {
			takeOff()
			t.answer = &result{x0: eAGAIN, carry: true}
			t.wake()
			return
		}
		child := p.fork()
		takeOff()
		p.setX(1, 0)
		t.answer = &result{x0: uint64(child.pid)}
		t.wake()
	})
	p.wait(waitSpawn, 0, time.Time{}, result{})
	return 0
}

// Keep the child's own nested pages, but copy the parent's guard boundaries
// and offsets. A split in either task must not change the other's map.
func (child *Process) inheritVMReservations(parent *Process) {
	child.regions = slices.DeleteFunc(child.regions, func(r *region) bool { return r.kind == reservedRegion })
	for _, r := range parent.regions {
		if r.kind == reservedRegion {
			guard := *r
			guard.userWires = 0
			child.addRegion(&guard)
		}
	}
}

// fork makes the copy. It is made between two stretches of emulation, with the thread that
// called still on the parent's engine, where its registers are read from.
func (p *Process) fork() *Process {
	p.quiesce(true)
	m := p.m
	child, err := m.newProcess(p.exePath, p.exe, p.path)
	if err != nil {
		stopf("fork: %v", err)
	}
	child.parent, child.ppid, child.pgroup = p, p.pid, p.group()
	child.lineage = m.descend(p.lineage, p.uuid)
	child.cwd, child.brk = p.workingDirectory(), p.brk
	p.startSpecial(child)
	child.restartable = p.restartable // from the source: a copy has the stretches the task had the kernel keep
	if p.ring != nil {                // its ring is the copy of the parent's, where the parent's is, as measured
		ring := *p.ring
		child.ring = &ring
	}
	child.current.amxUsed = p.current.amxUsed
	if p.current.amx != nil {
		amxCopy := *p.current.amx
		child.current.amx = &amxCopy
	}
	child.identity, child.entitlements, child.entitlementsDER, child.signature = p.identity, p.entitlements, p.entitlementsDER, p.signature
	child.signed, child.platform, child.platformID, child.sdk, child.signedFlags, child.textOff, child.team, child.cdhash = p.signed, p.platform, p.platformID, p.sdk, p.signedFlags, p.textOff, p.team, p.cdhash
	child.started, child.argc = p.started, p.argc // a copy has its parent's stack
	p.handOn(child, true)
	child.control.DelayIdleSleep = p.control.DelayIdleSleep
	child.sigactions = p.sigactions
	child.threadStart, child.wqThread, child.pthreadSize, child.tsdOffset, child.portOffset = p.threadStart, p.wqThread, p.pthreadSize, p.tsdOffset, p.portOffset
	child.inodes = maps.Clone(p.inodes)
	p.shmCopied(child)
	p.cpuCopied(child)
	child.slide, child.slideSet, child.imageInfo = p.slide, p.slideSet, p.imageInfo
	child.current.dit = p.current.dit

	// Its memory: what a new process has that is the kernel's (the commpage, the tables that
	// say where memory is) stays, and the rest is the parent's, a copy of what the parent has
	// touched and, of what it has not, the same to be read on first touch.
	kernels := func(r *region) bool { return r.kind == reservedRegion || r.name == "pagetables" }
	child.inheritVMReservations(p)
	for _, r := range slices.Clone(child.regions) {
		if !kernels(r) {
			child.unmap(r.start, r.end)
		}
	}
	for _, r := range p.regions {
		if !kernels(r) {
			if r.inheritance() == inheritShare {
				r.copied = true // as measured of System V shared memory
			} else if r.inheritance() != inheritNone {
				r.forked = true
			}
			if copied := r.inherited(); copied != nil { // what the process said a copy is to have of it (see inherit.go)
				child.addRegion(copied)
				if copied.ioKit {
					child.footprint.addIOKit(copied.end - copied.start)
				}
			}
		}
	}
	// A run of pages that follow one another in one region is copied at once: the engine takes
	// long over each mapping it is given, and a process has touched thousands of pages.
	pages := slices.Sorted(maps.Keys(p.mapped))
	for i := 0; i < len(pages); {
		start := pages[i] * pageSize
		r := p.findRegion(start)
		if r == nil {
			stopf("fork: the page at %#x is in no region", start)
		}
		j := i + 1
		prot := p.pageProt(pages[i], r.prot())
		for j < len(pages) && pages[j] == pages[j-1]+1 && pages[j]*pageSize < r.end && p.pageProt(pages[j], r.prot()) == prot {
			j++
		}
		run, size := pages[i:j], uint64(j-i)*pageSize
		i = j
		if kernels(r) || r.kind == sharedRegion || r.inheritance() == inheritNone {
			continue // a shared one is the same memory in both, mapped when the copy first touches it; and one it has not
		}
		for _, page := range run {
			child.enterPage(page, p.mapped[page])
		}
		data, err := p.uc.memRead(start, int(size))
		if err != nil {
			stopf("fork: reading the pages at %#x: %v", start, err)
		}
		child.uc.memMap(start, size, prot)
		child.uc.memWrite(start, data)
	}

	// Its one thread: the registers of the one that called, the vector ones too, and what the
	// kernel keeps of a thread.
	from, to := p.current, child.current
	for i := uint32(0); i < 31; i++ {
		child.setXR(i, p.xr(i))
	}
	for _, id := range []int{regSP, regNZCV, regFPCR, regFPSR, regTPIDRRO} {
		child.uc.setReg(id, p.uc.reg(id))
	}
	vector := make([]byte, 16)
	for i := 0; i < 32; i++ {
		p.uc.regBytes(regV0+i, vector)
		child.uc.setRegBytes(regV0+i, vector)
	}
	to.pc, to.tsd, to.pthread = from.pc, from.tsd, from.pthread // its port is its own: its parent's name for the thread is nothing to it
	to.sigmask, to.altstack, to.onstack, to.cwd = from.sigmask, from.altstack, from.onstack, from.cwd
	child.uc.setReg(regPC, to.pc)
	child.setX(0, uint64(p.pid))
	child.setX(1, 1) // it is the copy
	child.carry(false)

	// Its descriptors: the parent's, each still marked as it is. A kqueue is not a copy's.
	child.fds = map[uint64]fd{}
	for n, f := range p.fds {
		if p.clofork[n] {
			continue
		}
		dup, keep, err := inheritFD(f, false)
		if err != nil {
			stopf("fork: %v", err)
		}
		if !keep {
			continue
		}
		child.fds[n] = dup
		if p.cloexec[n] {
			child.cloexec[n] = true
		}
	}
	child.inherits(p)
	child.inheritRegistered(p)
	p.m.forkWatched(p.pid)
	p.note("  forked, as pid %d", child.pid)
	return child
}

// raisedBy says whom a program's file makes the process that runs it: its owner if its mode has
// the set-user-ID bit, its group if it has the set-group-ID one, and nil if it has neither.
func (p *Process) raisedBy(path string) *Owner {
	_, info, errno := p.describePath("stat", path, true)
	if errno != 0 || info.mode&0o6000 == 0 {
		return nil
	}
	by := Owner{UID: p.m.user.uid, GID: p.m.user.gid}
	if info.owner != nil {
		by = *info.owner
	}
	if info.mode&0o4000 == 0 {
		by.UID = noID
	}
	if info.mode&0o2000 == 0 {
		by.GID = noID
	}
	return &by
}

const noID = ^uint32(0)

// XNU kern_exec.c runs file actions under the inherited credentials,
// resets IDs and groups, then applies the executable's set-ID bits.
// kauth_cred_model_setuidgid also drops supplementary groups when the
// effective IDs already equal the real ones (spawnids.c, spawnreset.c).
func (p *Process) execIDs(flags uint16, raising *Owner) {
	if flags&spawnResetIDs != 0 {
		o := p.ids()
		p.become(identity{uid: o.ruid, gid: o.rgid})
	}
	p.raise(raising)
	o := p.ids()
	o.svuid, o.svgid = p.uid, p.gid
	p.setIDs(p.uid, p.gid, o)
}

// XNU exec_handle_sugid fills holes after descriptor actions and
// close-on-exec processing. An existing descriptor is never replaced.
// limit(unmeasured): set-ID exec opens /dev/null for closed standard descriptors according to XNU.
func (p *Process) secureStdio() {
	if !p.sugid {
		return
	}
	for n := uint64(0); n < 3; n++ {
		if p.fds[n] != nil {
			continue
		}
		flags := uint64(0) // stdin is read-only, stdout and stderr are write-only
		if n != 0 {
			flags = 1
		}
		if p.doOpen("/dev/null", flags, 0) < 0 {
			break
		}
	}
}

// raise makes a process that has just become a program, or been started as one, whom the
// program's file says: it acts as the file's owner if the file has the set-user-ID bit and as
// its group if it has the set-group-ID one, saves both to go back to, stays who it really is,
// and is told it was so raised (issetugid) until it becomes another program. As measured in a
// virtual machine (macOS 27.2) of a user's and of root's programs, with files of root's, of
// another user's and of the user's own, and of another group's: a file of the user's own, or of
// a group the process is in, raises nothing, and the group it acts as takes the place of the
// first in its list. From the source (exec_handle_sugid) and not measured: where one bit does
// raise, the other is taken too, though by itself it would change nothing.
func (p *Process) raise(by *Owner) {
	if by == nil || !(by.UID != noID && by.UID != p.uid || by.GID != noID && !p.inGroup(by.GID)) {
		return
	}
	o, uid, gid := p.ids(), p.uid, p.gid
	if by.UID != noID {
		uid = by.UID
	}
	if by.GID != noID {
		gid = by.GID
	}
	o.svuid, o.svgid = uid, gid
	p.setIDs(uid, gid, o)
	p.sugid = true
}
