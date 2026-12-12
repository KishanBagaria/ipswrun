package emulator

import "cmp"

// What a task asks of how it is run, and is told back (task_policy_set and task_policy_get), as
// the kernel's source has them (xnu's task_policy.c) and as macOS 27.2.1 was measured to answer
// a user's process (tests/kernel/mach/taskpolicy.c): the kind of program it says it is, and the tiers it
// asks for its timers and its work. Nothing here runs a task sooner or later for it, so what is
// asked is kept and said back, and no more. A copy of a process has none of it, and the program
// a process becomes has the kind of program it said it was and not the tiers, as measured.
type taskPolicy struct {
	role        uint32
	base        [2]uint32 // the tiers it asks for: how soon its timers, and its work
	override    [2]uint32 // and those to be over what it asks for itself
	suppression [9]uint32 // public fields of task_suppression_policy
}

const (
	policyCategory, policyBaseQoS, policyOverrideQoS = 1, 8, 9
	latencyTiers, throughputTiers                    = 0xFF0000, 0xFE0000 // a tier is one of these and a number from 1 to 6
)

// tier is whether a word is no tier, or one of a kind.
func tier(word, kind uint32) bool { return word == 0 || word > kind && word <= kind+6 }

// kept is where a task keeps the tiers of a flavour.
func (t *taskPolicy) kept(flavor uint32) *[2]uint32 {
	if flavor == policyOverrideQoS {
		return &t.override
	}
	return &t.base
}

// migTaskPolicySet is task_policy_set(task, flavour, words, how many). A task may say it is a
// program in front (1), behind (2) or one for the user (7); the kinds that are for the system's
// own are refused a user and taken of root (as measured in a virtual machine, macOS 27.2: one
// that controls others, 3, and the one that draws the screen, 4, which WindowServer says),
// and anything else is refused both (KERN_INVALID_ARGUMENT). Tiers are each none or
// one of its own kind. A flavour the kernel has none of to set is KERN_INVALID_ARGUMENT. What
// was not measured stops for oversized requests and changes via a read port.
// limit(unmeasured): XNU rejects self-assigned roles and suppression on iOS. Only macOS was measured.
func migTaskPolicySet(p *Process, body []byte) migReply {
	const most = 16 // the words a message of this kind holds
	if len(body) < 40 {
		return migReply{none: true}
	}
	flavor, count := le.Uint32(body[32:]), le.Uint32(body[36:])
	if r := p.names[p.asked.remote]; count > most || uint64(len(body)) < 40+4*uint64(count) || r != nil && r.port == p.taskRead {
		return migReply{none: true}
	}
	word := func(i int) uint32 { return le.Uint32(body[40+4*i:]) }
	switch flavor {
	case policyCategory:
		switch role := word; {
		case count < 1:
			return migCode(kernInvalidArg)
		case p.cache.Platform.Embedded():
			return migCode(kernInvalidArg)
		case role(0) == 1 || role(0) == 2 || role(0) == 7:
			p.policy.role = role(0)
		case p.uid == 0 && (role(0) == 3 || role(0) == 4): // one that controls others, and the one that draws the screen: root's to say of itself
			p.policy.role = role(0)
		default:
			return migCode(kernInvalidArg)
		}
	case policyBaseQoS, policyOverrideQoS, 10, 11:
		if count < 2 || !tier(word(0), latencyTiers) || !tier(word(1), throughputTiers) {
			return migCode(kernInvalidArg)
		}
		switch flavor {
		case 10: // TASK_BASE_LATENCY_QOS_POLICY
			p.policy.base[0] = word(0)
		case 11: // TASK_BASE_THROUGHPUT_QOS_POLICY
			p.policy.base[1] = word(1)
		default:
			*p.policy.kept(flavor) = [2]uint32{word(0), word(1)}
		}
	case 3: // TASK_SUPPRESSION_POLICY
		if p.cache.Platform.Embedded() || count < 16 || !tier(word(2), latencyTiers) || !tier(word(6), throughputTiers) {
			return migCode(kernInvalidArg)
		}
		for _, i := range []int{0, 1, 3, 7, 8} {
			p.policy.suppression[i] = uint32(truth(word(i) != 0))
		}
		p.policy.suppression[2], p.policy.suppression[6] = word(2), word(6)
	default:
		return migCode(kernInvalidArg)
	}
	return migCode(0)
}

// task_policy_get returns the caller's word count up to the MIG array size.
// Unused words and default policies are zero (tasktiers.c).
func migTaskPolicyGet(p *Process, body []byte) migReply {
	return p.taskPolicyGet(p, body)
}

func (p *Process) taskPolicyGet(caller *Process, body []byte) migReply {
	if len(body) < 44 {
		return migReply{none: true}
	}
	flavor, room, usual := le.Uint32(body[32:]), le.Uint32(body[36:]), le.Uint32(body[40:]) != 0
	p.note("  task_policy_get flavor %d room %d default %t", flavor, room, usual)
	var words []uint32
	switch flavor {
	case policyCategory:
		words = []uint32{p.policy.role}
	case policyBaseQoS, policyOverrideQoS:
		words = p.policy.kept(flavor)[:]
	case 4: // TASK_POLICY_STATE, task_policy.c checks the caller after the count.
		if room < 16 {
			return migCode(kernInvalidArg)
		}
		if caller.uid != 0 {
			const kernProtectionFailure = 2
			return migCode(kernProtectionFailure)
		}
		words = make([]uint32, 16)
		if !usual {
			if p.plist != nil || p.iopolicies[[2]uint32{0, 0}] != 0 {
				return migReply{none: true}
			}
			words = p.policyState()
		}
	case 3:
		words = make([]uint32, 16)
		copy(words, p.policy.suppression[:])
	default:
		return migCode(kernInvalidArg)
	}
	if room < uint32(len(words)) {
		return migCode(kernInvalidArg)
	}
	out := make([]byte, min(room, 16)*4)
	if !usual {
		copy(out, le32(words...))
	}
	reply := counted(out)
	reply.body = append(reply.body, le32(uint32(truth(usual)))...)
	return reply
}

// TASK_POLICY_STATE reports each policy twice: task_policy.c's exported
// bitfield and the packed task_policy_private.h structure. Ordinary tasks
// have a background I/O tier of 2 and a user-initiated QoS ceiling.
// limit(unmeasured): Privileged policy state follows XNU for ordinary guest tasks. No inherited importance donations or assertion transitions are modeled.
func (p *Process) policyState() []uint32 {
	t := p.policy
	s := t.suppression
	baseL, baseT := uint64(t.base[0]&255), uint64(t.base[1]&255)
	overL, overT := uint64(t.override[0]&255), uint64(t.override[1]&255)
	role := uint64(t.role)
	internal, external := uint64(truth(p.darwinBG)), uint64(truth(p.darwinBGExt))
	coalition := p.m != nil && p.m.coalitionsHeld[p.coalitions[1]]
	bg := p.darwinBG || p.darwinBGExt || coalition
	bgBits := internal | external<<1 | 2<<8
	req := bgBits | baseL<<20 | role<<24 | overL<<40 | baseT<<44 | overT<<48
	rawReq := bgBits | baseL<<11 | baseT<<14 | role<<21 | overL<<26 | overT<<29
	timer, through := uint64(s[2]&255), uint64(s[6]&255)
	req |= uint64(s[0])<<32 | uint64(s[1])<<33 | uint64(s[7])<<34 | timer<<52 | through<<56
	if s[3] != 0 {
		req |= 0x3000000000
	} // POLICY_REQ_SUP_DISK_THROTTLE
	if s[8] != 0 {
		req |= 0x0800008000000000
	} // POLICY_REQ_SUP_BG_SOCKETS
	rawReq |= uint64(s[0])<<36 | uint64(s[1])<<37 | timer<<38 | uint64(s[3])<<41 | through<<42 | uint64(s[7])<<45 | uint64(s[8])<<46

	// Overrides take precedence over suppression, then base tiers.
	latency, throughput := cmp.Or(overL, timer, baseL), cmp.Or(overT, through, baseT)
	if role == 4 {
		latency = 1
	} // graphics server
	io := uint64(s[3])
	if bg {
		io = 2
	}
	low := bg || s[1] != 0
	sockets := bg || s[8] != 0
	eff := io | 2<<8 | latency<<16 | uint64(s[0])<<19 | role<<20 | throughput<<24 | 5<<28
	rawEff := io<<2 | 2<<7 | latency<<11 | throughput<<14 | uint64(s[0])<<19 | role<<20 | 5<<30
	if bg {
		eff |= 1<<4 | 1<<15
		rawEff |= 1 | 1<<18
	}
	if low {
		eff |= 1 << 5
		rawEff |= 1 << 1
	}
	if sockets {
		eff |= 3 << 6
		rawEff |= 3 << 5
	}
	if coalition {
		rawEff |= 1 << 34
	}
	if s[7] != 0 {
		eff |= 1 << 23
		rawEff |= 1 << 24
	}
	var out [16]uint32
	for i, v := range [...]uint64{req, eff, 0, 0, 0, 0, rawReq, rawEff} {
		out[2*i], out[2*i+1] = uint32(v), uint32(v>>32)
	}
	return out[:]
}
