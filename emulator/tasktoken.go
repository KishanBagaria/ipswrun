package emulator

// taskToken is a token of a task's identity (task_create_identity_token): a port that stands
// for a process and may be handed on, and by which one of the task's ports is asked for
// later (task_identity_token_get_task_port). As the source has it (osfmk/kern/task_ident.c)
// and as measured of a process's own (tests/kernel/mach/tasktoken.c): each asking makes
// another token; by it the task's port to control it is the task's own, and its ports to read
// it, to look at it and to name it are each a port of their own, the same one each time,
// which says whose it is (pid_for_task); a kind of port there is not is KERN_INVALID_ARGUMENT,
// as is a token asked of what is no task and a port asked for by what is no token.
//
// By the token of another process, one that is not root is refused the three ports that say
// something of the task (KERN_DENIED) and given the one that names it; of a process that has
// ended there is none to be had (KERN_NOT_FOUND), for root too: as measured. What root is
// given of a process that lives was measured only where System Integrity Protection is off
// (all four), which it is not on the Mac this is held against: it is given those.
type taskToken struct{ of *Process }

func (taskToken) released() {}

func migTaskCreateIdentityToken(p *Process, _ []byte) migReply {
	return p.migObject(taskToken{p})
}

func (t taskToken) request(p *Process, id uint32, body []byte) (migReply, bool) {
	const getTaskPort, create, kernNotFound = 3458, 3457, 56
	switch {
	case id == create:
		return migCode(kernInvalidArg), true
	case id != getTaskPort || len(body) < 36:
		return migReply{}, false
	}
	flavor := le.Uint32(body[32:])
	p.note("  a task's port of kind %d asked for by a token of pid %d", flavor, t.of.pid)
	switch {
	case flavor > 3:
		return migCode(kernInvalidArg), true
	case t.of.exited:
		return migCode(kernNotFound), true
	case t.of != p && p.uid == 0:
		// Root is given each of the four, as measured where System Integrity Protection is off.
		switch flavor {
		case 0:
			return migPort(p.kernelRightTo(&t.of.task, kernelPort{kind: kindTask, of: t.of})), true
		case 1:
			return migPort(p.kernelRightTo(&t.of.taskRead, kernelPort{kind: kindTask, of: t.of})), true
		case 2:
			return migPort(p.kernelRightTo(&t.of.taskInspect, kernelPort{kind: kindTaskInspect, of: t.of})), true
		}
		return migPort(p.kernelRightTo(&t.of.taskName, kernelPort{kind: kindTaskName, of: t.of})), true
	case t.of != p && flavor != 3:
		return migCode(kernDenied), true
	case t.of != p:
		return migPort(p.kernelRightTo(&t.of.taskName, kernelPort{kind: kindTaskName, of: t.of})), true
	}
	switch flavor {
	case 0:
		return migPort(p.kernelSelf(&p.task, kindTask)), true
	case 1:
		return migPort(p.kernelSelf(&p.taskRead, kindTask)), true
	case 2:
		return migPort(p.kernelRightTo(&p.taskInspect, kernelPort{kind: kindTaskInspect, of: p})), true
	}
	return migPort(p.kernelRightTo(&p.taskName, kernelPort{kind: kindTaskName, of: p})), true
}
