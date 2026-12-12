package emulator

// A thread says how it is to be scheduled with thread_policy_set and is asked with
// thread_policy_get. As the source has them (osfmk/kern/thread_policy.c) and as measured
// (tests/kernel/mach/threadpolicy.c), of two of the kinds of saying there are: how much the
// thread matters beside the task's other threads (THREAD_PRECEDENCE_POLICY), which is added
// to the priority it is set to, 31, and held between 0 and 63; and whether it shares time
// (THREAD_EXTENDED_POLICY) or is scheduled at a fixed priority, which thread_info then says
// as policy 2. Both are kept and said back, and neither changes how threads take turns here
// (limits.md). THREAD_QOS_POLICY reports the class and relative priority requested
// through bsdthread_ctl. Direct changes go through XNU's public-policy checks.
const (
	threadExtendedPolicy   = 1
	threadPrecedencePolicy = 3
	threadQoSPolicy        = 9

	policyTimeshare   = 1
	policyRR          = 2
	policyFIFO        = 4
	kernInvalidPolicy = 28
)

// migThreadPolicy is thread_policy(thread, policy, base, count, set_limit) (Mach routine 3616,
// obsolete predecessor of thread_policy_set still called by iOS and macOS daemons). As measured
// on macOS 27.2.1: POLICY_TIMESHARE (1, count 1), POLICY_RR (2, count 2) and POLICY_FIFO (4,
// count 1) accept base_priority in 0..127 (setting importance = base_priority - 31, and fixed
// priority for RR and FIFO so THREAD_BASIC_INFO reports policy 2); any other policy is
// KERN_INVALID_POLICY (28), and a wrong count or out-of-range priority is KERN_INVALID_ARGUMENT.
func migThreadPolicy(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migReply{none: true}
	}
	t := p.target
	if t == nil {
		return migReply{none: true}
	}
	policy, count := le.Uint32(body[32:]), le.Uint32(body[36:])
	p.note("  thread_policy policy=%d count=%d", policy, count)
	var need uint32
	switch policy {
	case policyTimeshare, policyFIFO:
		need = 1
	case policyRR:
		need = 2
	default:
		return migCode(kernInvalidPolicy)
	}
	if count != need || len(body) < 44+4*int(count) {
		return migCode(kernInvalidArg)
	}
	basePriority := int32(le.Uint32(body[40:]))
	if basePriority < 0 || basePriority > 127 {
		return migCode(kernInvalidArg)
	}
	t.importance = min(basePriority, 63) - 31
	t.fixed = policy != policyTimeshare
	return migCode(0)
}

// migThreadSetPolicy is thread_set_policy(thread, pset, policy, base, limit) (Mach routine 3624,
// obsolete predecessor of thread_policy_set). In XNU (osfmk/kern/ipc_host.c:326-336),
// convert_port_to_pset returns NULL for every port that is not a privileged processor_set_t control
// port (IKOT_PROCESSOR_SET), causing thread_set_policy to return KERN_INVALID_ARGUMENT (measured
// on macOS 27.2.1 for MACH_PORT_NULL, processor_set_name_t, host, task, and MACH_PORT_DEAD). Since
// ipswrun never issues processor-set control ports, any well-formed call returns KERN_INVALID_ARGUMENT.
func migThreadSetPolicy(p *Process, body []byte) migReply {
	if len(body) < 60 || le.Uint32(body)&bitsComplex == 0 || le.Uint32(body[24:]) != 1 || body[28+11] != 0 {
		return migReply{none: true}
	}
	return migCode(kernInvalidArg)
}

// priority is the priority a thread is set to: 31 and how much it said it matters.
func (t *thread) priority() uint32 { return uint32(min(max(31+int64(t.importance), 0), 63)) }

// policy is how a thread is scheduled, as thread_info says it: sharing time (1) or not (2).
func (t *thread) policy() uint32 {
	if t.fixed {
		return 2
	}
	return 1
}

// migThreadPolicySet is thread_policy_set(thread, kind, words, how many). No word at all
// says nothing of how much a thread matters (KERN_INVALID_ARGUMENT) and, of sharing time,
// that it does; more words than the kind has are taken. A kind there is not is
// KERN_INVALID_ARGUMENT.
func migThreadPolicySet(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migReply{none: true}
	}
	t, kind, count := p.target, le.Uint32(body[32:]), le.Uint32(body[36:])
	var words []uint32
	for i := uint32(0); i < count && 44+4*int(i) <= len(body); i++ {
		words = append(words, le.Uint32(body[40+4*i:]))
	}
	p.note("  thread_policy_set of kind %d: %v", kind, words)
	switch {
	case t != nil && t.pthread != 0:
		// libsyscall's thread_policy_set translates KERN_POLICY_STATIC
		// to success without opting workqueue threads out of QoS.
		return migCode(51)
	case kind == 99, kind == threadQoSPolicy: // QoS changes go through bsdthread_ctl
		return migCode(kernInvalidArg)
	case t == nil || kind != threadExtendedPolicy && kind != threadPrecedencePolicy:
		return migReply{none: true}
	case kind == threadPrecedencePolicy && len(words) == 0:
		return migCode(kernInvalidArg)
	case kind == threadPrecedencePolicy:
		t.importance = int32(words[0])
	default:
		t.fixed = len(words) > 0 && words[0] != 1
	}
	// A successful public policy change opts the thread out of QoS.
	t.control.Class, t.control.Relative = 0, 0
	return migCode(0)
}

// migThreadPolicyGet is thread_policy_get(thread, kind, &words, &how many, &the usual): what
// the thread said, or what is usual if that is asked for (it matters as much as any, and
// shares time). Room for no word is KERN_INVALID_ARGUMENT.
func migThreadPolicyGet(p *Process, body []byte) migReply {
	if len(body) < 44 {
		return migReply{none: true}
	}
	t, kind, count, usual := p.target, le.Uint32(body[32:]), le.Uint32(body[36:]), le.Uint32(body[40:])
	switch {
	case t != nil && kind == threadQoSPolicy:
		if count < 2 {
			return migCode(kernInvalidArg)
		}
		if usual != 0 {
			return migData(le32(2, 0, 0, usual))
		}
		return migData(le32(2, uint32(t.control.Class), uint32(t.control.Relative), 0))
	case kind == 99:
		return migCode(kernInvalidArg)
	case t == nil || kind != threadExtendedPolicy && kind != threadPrecedencePolicy:
		return migReply{none: true}
	case count == 0 && kind == threadPrecedencePolicy:
		return migCode(kernInvalidArg)
	case count == 0: // not measured of sharing time
		return migReply{none: true}
	}
	word := uint32(t.importance)
	if kind == threadExtendedPolicy {
		word = 2 - t.policy()
	}
	if usual != 0 {
		word = 0
		if kind == threadExtendedPolicy {
			word = 1
		}
	}
	return migData(le32(1, word, usual))
}
