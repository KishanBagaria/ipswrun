package emulator

import (
	"math"
	"strings"
)

// XNU vm_object_ledger_tag_ledgers selects the owner's ledger by
// VM_LEDGER_TAG_*, independently of each mapping's VM_MEMORY_* tag.
const (
	ledgerNone = iota
	ledgerDefault
	ledgerNetwork
	ledgerMedia
	ledgerGraphics
	ledgerNeural
)

type tagBalances struct {
	Charged, Excluded [ledgerNeural + 1]uint64
	NeuralTotal       pageLedger
}

// limit(diverge): Named purgeable memory accounts wired pages at the object's volatility. XNU keeps wired pages in the nonvolatile ledger.
// An entry port can outlive every mapping. Bill each resident object
// page once, including when the first fault occurs in another task.
type memoryOwner struct {
	task                       *Process
	tag                        uint32
	excluded, purgeable, debug bool
	state                      uint32
	pages                      map[uint64]bool
}

func (o *memoryOwner) charge(n uint64, add bool) {
	if n == 0 || o.task == nil {
		return
	}
	m := &o.task.footprint
	volatile := o.state != 0
	charge := !volatile && !o.excluded && o.tag != ledgerNetwork
	balance := &m.Tags.Charged[o.tag]
	if !charge {
		balance = &m.Tags.Excluded[o.tag]
	}
	if o.tag == ledgerNetwork && !volatile {
		balance = &m.Tags.Charged[o.tag]
	}
	if o.tag == ledgerNone {
		balance = &m.Nonvolatile
		if volatile {
			balance = &m.Volatile
		}
	}
	if add {
		*balance += n
		if charge {
			m.credit(n)
		}
	} else {
		*balance -= n
		if charge {
			m.Total.Debit += n
		}
	}
	if o.tag == ledgerNeural && o.excluded && !volatile {
		l := &m.Tags.NeuralTotal
		if add {
			l.Credit += n
			l.Peak = max(l.Peak, l.balance())
		} else {
			l.Debit += n
		}
	}
}

// The dirty count follows the initial fault, even for a store of zero
// or a later store through an already readable page (entrycontrol.c).
func (o *memoryOwner) fault(p *Process, off uint64, writing bool) {
	if _, present := o.pages[off]; present {
		return
	}
	if o.pages == nil {
		o.pages = make(map[uint64]bool)
	}
	o.pages[off] = writing
	p.footprint.Grabs++
	o.charge(pageSize, true)
}

func (o *memoryOwner) setState(state uint32, debug bool, pinned map[uint64]bool) {
	n := uint64(len(o.pages)) * pageSize
	if (state == 0) != (o.state == 0) {
		o.charge(n, false)
		o.state = state
		o.charge(n, true)
	}
	o.state, o.debug = state, debug
	if state == 2 {
		for off := range o.pages {
			if !pinned[off] {
				delete(o.pages, off)
				o.charge(pageSize, false)
			}
		}
	}
}

// mach_memory_entry_ownership_from_user (MIG 4902). The transfer
// privilege check precedes validation of the entry and ledger tag.
// limit(unmeasured): Cross-task ownership and the privileged no-footprint flags follow XNU. Self and null owners were measured without the transfer entitlement.
func (p *Process) memoryOwnership(entry *span, body []byte) migReply {
	if len(body) != 56 || le.Uint32(body[24:]) != 1 || body[39] != 0 {
		return migCode(migBadArguments)
	}
	name, tag, flags := le.Uint32(body[28:]), le.Uint32(body[48:]), le.Uint32(body[52:])
	if flags&^3 != 0 {
		return migCode(kernInvalidArg)
	}
	var owner *Process
	if name != 0 && name != math.MaxUint32 {
		r := p.names[name]
		if r == nil || r.sends == 0 {
			return migReply{refused: sendInvalidRight}
		}
		switch k := r.port.object.(type) {
		case kernelPort:
			if k.kind == kindTask {
				owner = k.of
			}
		case taskToken:
			owner = k.of
		}
		if owner != nil && owner.exited {
			owner = nil
		}
	}
	if !p.mayGiveMemory(owner, tag, flags) {
		return migCode(kernNoAccess)
	}
	o := entry.of.owner
	if o == nil || o.task == nil || entry.off != 0 || entry.size != uint64(len(entry.of.data)) || tag == ledgerNone && !o.purgeable {
		return migCode(kernInvalidArg)
	}
	if tag == math.MaxUint32 {
		tag = o.tag
	}
	if tag > ledgerNeural {
		return migCode(kernInvalidArg)
	}
	if owner == nil {
		owner = o.task
	}
	if owner != o.task || tag != o.tag || o.excluded != (flags != 0) {
		n := uint64(len(o.pages)) * pageSize
		o.charge(n, false)
		o.task, o.tag, o.excluded = owner, tag, flags != 0
		o.charge(n, true)
	}
	if body[38] == moveSend && name != 0 {
		p.releaseSend(name)
	}
	return migCode(0)
}

// mayGiveMemory is whether a process may have memory counted as owner's (nil for whose it is),
// with a tag and flags: its own, with no flag and any tag but the network's, or by entitlement.
func (p *Process) mayGiveMemory(owner *Process, tag, flags uint32) bool {
	if (owner == nil || owner == p) && flags == 0 && tag != ledgerNetwork || p.hasBoolEntitlement("com.apple.private.memory.ownership_transfer") {
		return true
	}
	send, _ := p.targetEntitlements().get("com.apple.developer.memory.transfer-send")
	var accept any
	if owner != nil {
		accept, _ = owner.targetEntitlements().get("com.apple.developer.memory.transfer-accept")
	}
	id, ok := send.(string)
	return ok && accept == id
}

var ledgerNames = [ledgerNeural + 1][2]string{
	ledgerDefault:  {"tagged_footprint", "tagged_nofootprint"},
	ledgerNetwork:  {"network_nonvolatile", "network_volatile"},
	ledgerMedia:    {"media_footprint", "media_nofootprint"},
	ledgerGraphics: {"graphics_footprint", "graphics_nofootprint"},
	ledgerNeural:   {"neural_footprint", "neural_nofootprint"},
}

func (t *tagBalances) lookup(name string) (uint64, bool) {
	base, compressed := strings.CutSuffix(name, "_compressed")
	for tag := ledgerDefault; tag <= ledgerNeural; tag++ {
		names := ledgerNames[tag]
		if base != names[0] && base != names[1] {
			continue
		}
		if compressed {
			return 0, true
		} // the guest has no compressor
		if base == names[0] {
			return t.Charged[tag], true
		}
		return t.Excluded[tag], true
	}
	return 0, false
}

// TASK_VM_INFO rev3 pairs each balance with its compressed counterpart.
// The default ownership tag only appears in the ledger.
func (m *physicalMemory) putTags(out []byte) {
	le.PutUint64(out[176:], m.Nonvolatile)
	le.PutUint64(out[192:], m.Volatile)
	for tag := ledgerNetwork; tag <= ledgerNeural; tag++ {
		at := 208 + 32*(tag-ledgerNetwork)
		le.PutUint64(out[at:], m.Tags.Charged[tag])
		le.PutUint64(out[at+16:], m.Tags.Excluded[tag])
	}
	le.PutUint64(out[356:], m.Tags.NeuralTotal.balance())
	le.PutUint64(out[364:], m.Tags.NeuralTotal.Peak)
}

// mach_memory_entry_purgable_control addresses the object by port, so
// it can change the state even with no current mappings.
func (p *Process) entryPurgeable(entry *span, body []byte) migReply {
	if len(body) != 40 {
		return migCode(migBadArguments)
	}
	op, state := le.Uint32(body[32:]), le.Uint32(body[36:])
	o := entry.of.owner
	if o == nil || !o.purgeable || entry.off != 0 || entry.size != uint64(len(entry.of.data)) || op > 1 {
		return migCode(kernInvalidArg)
	}
	old := o.state
	if op == 0 {
		if state&^0x13773 != 0 || state&3 == 3 {
			return migCode(kernInvalidArg)
		}
		if state&0x2000 != 0 {
			p.unimplemented("mach_memory_entry_purgable_control VM_PURGABLE_DEBUG_FAULT", nil)
			return migCode(kernInvalidArg)
		}
		p.setPurgeable(&region{shared: entry.of, volatile: o.state, debugEmpty: o.debug}, state)
	}
	return migData(le32(old))
}

func (p *Process) entryCounts(entry *span, body []byte) migReply {
	if len(body) != 24 {
		return migCode(migBadArguments)
	}
	o := entry.of.owner
	if o == nil {
		p.unimplemented("mach_memory_entry_get_page_counts of a non-named object", nil)
		return migCode(kernInvalidArg)
	}
	var resident, dirty uint64
	for off, modified := range o.pages {
		if off >= entry.off && off-entry.off < entry.size {
			resident++
			if modified {
				dirty++
			}
		}
	}
	return migData(le64(resident, dirty, 0))
}
