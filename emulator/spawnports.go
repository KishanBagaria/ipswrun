package emulator

import "fmt"

// The special ports a new task starts with, and what a start's port actions do to them. XNU's
// ipc_task_init gives a task made by fork, posix_spawn or exec (which makes a new task too) the
// bootstrap port of the task it is made from, and not the debugger's port; then posix_spawn's
// port actions (posix_spawnattr_setspecialport_np, as launchd names for each job it starts) set
// what they name. As measured (tests/kernel/proc/spawnports.c), but where it says the source.

const (
	// portActionSize is one _ps_port_action_t: its kind, an exception mask, the port's name, a
	// behavior, a flavor, and which special port.
	portActionSize = 24
	// The kinds of port action (pspa_t).
	portActionSpecial    = 0 // PSPA_SPECIAL: sets a special port of the new task
	portActionException  = 1 // PSPA_EXCEPTION
	portActionAuSession  = 2 // PSPA_AU_SESSION
	portActionWatchports = 3 // PSPA_IMP_WATCHPORTS: a port whose messages make it more important
	portActionRegistered = 4 // PSPA_REGISTERED_PORTS
	portActionPtrauth    = 5 // PSPA_PTRAUTH_TASK_PORT
	// maxWatchports is TASK_MAX_WATCHPORT_COUNT.
	maxWatchports = 128
)

// portAction is one of a start's port actions, as read from its block.
type portAction struct {
	kind, name uint32
	which      int32
}

// readPortActions reads a start's port actions, `size` bytes at `at`, checked as XNU's
// posix_spawn and exec_handle_port_actions check them before they are done: a block that is
// smaller than one action, larger than a page or not the size its count says, a kind there is
// none of, and more ports watched than a task may have are EINVAL (from the source). The kinds
// that are not done here stop.
func (p *Process) readPortActions(size, at uint64, a []uint64) ([]portAction, int64) {
	if size == 0 {
		return nil, 0
	}
	if size < 8+portActionSize || size > pageSize {
		return nil, -eINVAL
	}
	block := p.read(at, size)
	count := uint64(le.Uint32(block[4:]))
	if size != 8+count*portActionSize {
		return nil, -eINVAL
	}
	actions := make([]portAction, 0, count)
	watched := 0
	for i := range count {
		b := block[8+i*portActionSize:]
		act := portAction{kind: le.Uint32(b), name: le.Uint32(b[8:]), which: int32(le.Uint32(b[20:]))}
		switch act.kind {
		case portActionSpecial:
			if act.which != 4 && act.which != 10 {
				p.unimplemented(fmt.Sprintf("posix_spawn setting special port %d", act.which), a)
				return nil, -eINVAL
			}
		case portActionWatchports:
			if watched++; watched > maxWatchports {
				return nil, -eINVAL
			}
		case portActionAuSession:
			if p.cache != nil && p.cache.Platform.Embedded() {
				p.unimplemented("posix_spawn joining an audit session, on a kernel built without audit", a)
				return nil, -eINVAL
			}
		case portActionException, portActionRegistered, portActionPtrauth:
			p.unimplemented(fmt.Sprintf("posix_spawn with a port action of kind %d", act.kind), a)
			return nil, -eINVAL
		default:
			return nil, -eINVAL
		}
		actions = append(actions, act)
	}
	// limit(diverge): Ports watched for a task's importance are checked and not kept: threads have no priorities here, and so a POSIX_SPAWN_SETEXEC with watched ports by a task that still has a boost from its own is not EINVAL, as the source has it.
	return actions, 0
}

// startSpecial gives a task made from p (a copy, a program it starts, or the one it becomes) the
// special ports ipc_task_init hands on: where p finds launchd.
func (p *Process) startSpecial(next *Process) {
	next.special = nil
	if bootstrap, ok := p.special[4]; ok {
		next.special = map[int32]specialPort{4: bootstrap}
	}
}

// doPortActions does to next what the port actions of p's start of it say, in their order, each
// name being one of p's: a special port is set to a right to send, to none, or back to launchd's;
// a name that is no right to send is EINVAL (measured), and so is one for a watched port (from the
// source, which takes none and MACH_PORT_DEAD there as nothing to watch). An audit session's port
// has next join the session (posix_spawnattr_setauditsessionport_np, as launchctl asuser starts
// a program in a user's session); any other right, or none, is EINVAL (measured of one's own
// session, a task's port and none: tests/kernel/system/usercontext.c).
func (p *Process) doPortActions(next *Process, actions []portAction) int64 {
	for _, act := range actions {
		if act.kind == portActionAuSession {
			session, ok := p.sessionNamed(act.name)
			if !ok {
				return -eINVAL
			}
			next.joinSession(session)
			continue
		}
		var to *port
		switch name := act.name; {
		case name == 0, name == bootstrapPort:
		case name == portDead:
			if act.kind == portActionWatchports {
				continue
			}
			p.unimplemented("posix_spawn setting a special port to MACH_PORT_DEAD", nil)
			return -eINVAL
		default:
			r := p.names[name]
			if r == nil && p.isSemaphore(name) {
				p.unimplemented("posix_spawn naming a semaphore in a port action", nil)
				return -eINVAL
			}
			if r == nil || r.sends == 0 {
				return -eINVAL
			}
			if _, kernels := r.port.object.(kernelPort); kernels || r.port.dead {
				p.unimplemented("posix_spawn naming a port of the kernel's or a dead one in a port action", nil)
				return -eINVAL
			}
			to = r.port
		}
		if act.kind == portActionSpecial {
			next.keepSpecial(act.which, to, act.name == bootstrapPort)
		}
	}
	return 0
}

// keepSpecial keeps `to` as special port `which`; launchd's bootstrap port, which a task has when
// nothing was set, is kept as nothing set.
func (p *Process) keepSpecial(which int32, to *port, launchd bool) {
	if p.special == nil {
		p.special = map[int32]specialPort{}
	}
	if p.special[which] = (specialPort{to}); which == 4 && launchd {
		delete(p.special, which)
	}
}
