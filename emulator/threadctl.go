package emulator

import (
	"maps"
	"math/bits"
)

// threadControl holds per-thread bsdthread_ctl state. XNU counts
// explicit overrides independently by resource and keeps their peak
// class until the last matching end. Dispatch uses a separate maximum.
// limit(unmeasured): Explicit override resource counts and dispatch owner checks follow XNU. Thread priorities remained unchanged in threadctl.c.
type threadControl struct {
	AllowKill            bool
	Class                uint8
	Relative             int8
	Cooperative, Manager bool
	ClusterShared        bool
	Dispatch             uint8
	Explicit             map[uint64]qosOverride
}

type qosOverride struct {
	Count uint64
	Class uint8
}

func (c threadControl) clone() threadControl {
	c.Explicit = maps.Clone(c.Explicit)
	return c
}

func (c *threadControl) endOverride(resource uint64) {
	for id, override := range c.Explicit {
		if id == resource || resource == ^uint64(0) {
			if override.Count <= 1 {
				delete(c.Explicit, id)
			} else {
				override.Count--
				c.Explicit[id] = override
			}
		}
	}
}

// XNU starts workqueue threads blocking all but workq_threadmask.
// Unlike threadmask this includes SIGSTOP and SIGPROF and excludes SIGABRT.
// The high bit is present in sigset_t too (threadctl.c).
const workqBlocked uint32 = ^uint32(1<<(sigIll-1) | 1<<(sigTrap-1) |
	1<<(sigEmt-1) | 1<<(sigFpe-1) | 1<<(sigKill-1) | 1<<(sigBus-1) | 1<<(sigSegv-1) |
	1<<(sigSys-1) | 1<<(sigPipe-1) | 1<<(sigStop-1) | 1<<(sigProf-1))

// BSDTHREAD_CTL_QOS_MAX_PARALLELISM reports the topology available to
// each class. All guest CPUs belong to one performance level and one
// cluster, as advertised by the commpage and sysctls (maxparallel.c).
func sysBsdthreadCtl(p *Process, a []uint64) int64 {
	const setQoS, getQoS, overrideStart, overrideEnd, setSelf, overrideReset, overrideDispatch, overrideAdd, overrideResetAsync = 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x401, 0x402
	const maxParallelism, allowKill, applyAttr, allowSigmask = 0x800, 0x1000, 0x2000, 0x4000
	switch uint32(a[0]) {
	case maxParallelism:
		const logical, realtime, cluster = 1, 2, 4
		class, how := uint8(a[1]), a[2] // thread_qos_t, unsigned long
		if a[3] != 0 || how&^(logical|realtime|cluster) != 0 || class > 6 || (class == 0) != (how&realtime != 0) {
			return -eINVAL
		}
		if how&cluster != 0 {
			// Unlike the open-source kernel, macOS returns a count here.
			return 1
		}
		return int64(p.cpuCount())
	case setQoS, overrideAdd, overrideResetAsync:
		return -eNOTSUP // retired commands in bsdthread_ctl
	case getQoS:
		return -eINVAL // not dispatched by XNU, even for the calling thread
	case allowKill:
		if a[2] != 0 || a[3] != 0 {
			return -eINVAL
		}
		// workq_thread_allow_kill deliberately accepts non-workers on
		// libpthread's abort path without changing their signal policy.
		if p.current.pthread != 0 {
			p.current.control.AllowKill = a[1] != 0
		}
		return 0
	case allowSigmask:
		mask := uint32(a[1])
		if mask&^workqBlocked != 0 {
			return -eINVAL
		}
		p.wqAllowSigmask |= mask
		return 0
	case overrideEnd:
		if a[3] != 0 {
			return -eINVAL
		}
		t := p.controlThread(uint32(a[1]))
		if t == nil {
			return -eSRCH
		}
		t.control.endOverride(a[2])
		return 0
	case overrideStart, overrideDispatch:
		class := pthreadClass(a[2])
		if class == 0 {
			return -eINVAL
		}
		t := p.controlThread(uint32(a[1]))
		if t == nil {
			return -eSRCH
		}
		if uint32(a[0]) == overrideDispatch {
			if t.pthread == 0 {
				return -ePERM
			}
			// A readable owner word that has changed cancels the boost.
			if addr := a[3]; addr != 0 && addr&3 == 0 && p.readableAll(addr, 4) && p.u32(addr)|3 != uint32(a[1]) {
				return 0
			}
			t.control.Dispatch = max(t.control.Dispatch, class)
		} else {
			if t.control.Explicit == nil {
				t.control.Explicit = make(map[uint64]qosOverride)
			}
			o := t.control.Explicit[a[3]]
			o.Count++
			o.Class = max(o.Class, class)
			t.control.Explicit[a[3]] = o
		}
		return 0
	case overrideReset:
		if p.current.pthread == 0 {
			return -ePERM
		}
		p.current.control.Dispatch = 0
		return 0
	case applyAttr:
		// thread_shared_rsrc_policy_set/clear reject repeated changes.
		// The measured scheduler ignores the apply worker index.
		set := a[1] == 1
		if !set && a[1] != 2 || p.current.control.ClusterShared == set {
			return -eINVAL
		}
		p.current.control.ClusterShared = set
		return 0
	case setSelf:
		return p.setThreadSelf(a[1], uint32(a[2]), uint32(a[3]))
	}
	return -eINVAL
}

// _pthread_priority_thread_qos uses the least significant class bit.
func pthreadClass(pp uint64) uint8 {
	const schedPriority = 0x20000000
	classes := pp & 0x3f00
	if classes == 0 || pp&(schedPriority|priorityEventManager) != 0 {
		return 0
	}
	return uint8(bits.TrailingZeros64(classes) - 7)
}

func pthreadPolicy(pp uint64) (class uint8, relative int8, valid bool) {
	class = pthreadClass(pp)
	relative = int8(pp) + 1
	return class, relative, class != 0 && relative >= -15 && relative <= 0
}

// bsdthread_set_self attempts each independent change even after a
// failure. The voucher and QoS errors together produce EBADMSG.
func (p *Process) setThreadSelf(pp uint64, voucher, flags uint32) int64 {
	const qos, bindVoucher, fixed, timeshare, unbind, override = 1, 2, 4, 8, 16, 64
	t := p.current
	worker := t.pthread != 0
	var unbindErr, qosErr, voucherErr, policyErr int64
	if flags&unbind != 0 {
		switch {
		case !worker || t.control.Manager:
			unbindErr = -eINVAL
		case t.serving == nil:
			unbindErr = -eALREADY
		case t.serving.id != 0:
			unbindErr = -eINVAL
		default:
			t.serving.released(t)
			t.serving = nil
		}
	}
	if flags&(qos|override) != 0 {
		class, relative, valid := pthreadPolicy(pp)
		coop := pp&priorityCooperative != 0
		hasOverride := pp&0x800000 != 0 && pp&0x3fc000 != 0
		switch {
		case !valid, hasOverride != (flags&override != 0), hasOverride && !coop:
			qosErr = -eINVAL
		case !worker && t.control.Class == 0:
			qosErr = -ePERM
		case worker && (t.control.Manager || t.control.Cooperative != coop):
			qosErr = -eINVAL
		default:
			t.control.Class, t.control.Relative = class, relative
			if worker && hasOverride {
				t.control.Dispatch = max(t.control.Dispatch, uint8(bits.TrailingZeros64(pp&0x3fc000)-13))
			}
		}
	}
	if flags&bindVoucher != 0 {
		if v := p.voucherPort(voucher); v != nil || voucher == 0 {
			t.voucher = v
		} else {
			voucherErr = -eNOENT
		}
	}
	if qosErr == 0 && flags&(fixed|timeshare) != 0 {
		if worker {
			policyErr = -eNOTSUP
		} else {
			t.setFixed(flags&fixed != 0)
		}
	}
	if qosErr != 0 && voucherErr != 0 {
		return -94 // EBADMSG
	}
	for _, err := range []int64{unbindErr, qosErr, voucherErr, policyErr} {
		if err != 0 {
			return err
		}
	}
	return 0
}
