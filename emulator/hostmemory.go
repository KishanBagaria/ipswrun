package emulator

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blacktop/go-macho"
)

const (
	zoneNameBytes   = 80
	zoneInfoBytes   = 64
	memoryInfoBytes = 176
	zoneSpecBytes   = zoneNameBytes + 8 // cached name and element size
)

// Read XNU's ZONE_DEFINE records from the kernel's own startup set.
// startup.h places a callback and argument after the subsystem and rank.
// For zone_create_startup the argument begins with a zone variable, name
// and size (zalloc.h). Use the outer fileset for chained pointer rebasing.
// Do not assume a subsystem number, which has changed across releases.
func kernelZoneSpecs(kc []byte) ([]byte, error) {
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return nil, err
	}
	k := f
	if f.FileHeader.Type == machFileset {
		k, err = f.GetFileSetFileByName("com.apple.kernel")
		if err != nil {
			return nil, err
		}
	}
	entries := k.Section("__BOOTDATA", "__init_entry_set")
	boot := k.Segment("__BOOTDATA")
	strings := k.Section("__TEXT", "__cstring")
	if entries == nil || boot == nil || strings == nil || entries.Size%24 != 0 {
		return nil, errors.New("missing kernel zone startup set")
	}
	raw, err := entries.Data()
	if err != nil {
		return nil, err
	}
	// Identify the initializer by the independently named IPC zones. Other
	// initializers at STARTUP_RANK_FOURTH have different argument types.
	specs := map[uint64]map[string]uint64{}
	for i := 0; i < len(raw); i += 24 {
		if le.Uint32(raw[i+4:]) != 3 {
			continue
		}
		arg, err := f.GetSlidPointerAtAddress(entries.Addr + uint64(i) + 16)
		if err != nil || arg < boot.Addr || arg-boot.Addr+24 > boot.Filesz {
			continue
		}
		name, err := f.GetSlidPointerAtAddress(arg + 8)
		if err != nil || name < strings.Addr || name-strings.Addr >= strings.Size {
			continue
		}
		key, err := f.GetCString(name)
		if err != nil || key == "" || len(key) >= zoneNameBytes {
			continue
		}
		fn, err := f.GetSlidPointerAtAddress(entries.Addr + uint64(i) + 8)
		if err != nil || fn == 0 {
			continue
		}
		var size [8]byte
		if _, err := f.ReadAtAddr(size[:], arg+16); err != nil {
			return nil, err
		}
		if specs[fn] == nil {
			specs[fn] = make(map[string]uint64)
		}
		specs[fn][key] = le.Uint64(size[:])
	}
	var out []byte
	for _, zones := range specs {
		if zones["ipc ports"] == 0 || zones["ipc port sets"] == 0 {
			continue
		}
		if len(out) != 0 {
			return nil, errors.New("ambiguous zone startup initializer")
		}
		for _, key := range countedZones {
			size := zones[key]
			if size == 0 {
				continue
			}
			if size%8 != 0 || size > pageSize {
				return nil, fmt.Errorf("unknown element layout for zone %s", key)
			}
			var name [zoneNameBytes]byte
			copy(name[:], key)
			out = append(out, name[:]...)
			out = le.AppendUint64(out, size)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no recognizable IPC zone startup records")
	}
	// Older vm_page_diagnose implementations return numeric tags only.
	text, err := strings.Data()
	if err != nil {
		return nil, err
	}
	var named byte
	if bytes.Contains(text, []byte("VM_KERN_COUNT_MANAGED\x00")) && bytes.Contains(text, []byte("VM_KERN_COUNT_WIRED\x00")) && bytes.Contains(text, []byte("VM_KERN_MEMORY_PTE\x00")) {
		named = 1
	}
	return append([]byte{named}, out...), nil
}

// Only zones with a corresponding set of objects in this machine.
// limit(diverge): Redacted Mach zone statistics omit dynamic zones, unmodeled kernel objects, and ports held solely by kernel subsystems. The order is independent of kernel startup order.
var countedZones = []string{
	"threads_ro", "proc_ro", "ipc ports", "ipc port sets", "ipc kmsgs", "ipc vouchers", "ipc spaces", "task_id_token",
	"semaphores", "pgrp", "session", "fileproc", "fileglob", "socket", "kqueue file zone", "kqueue workq zone", "kqueue workloop zone", "knote zone",
}

func (m *Machine) memoryCounts() (map[string]int, uint64, uint64) {
	z := make(map[string]int)
	groups, sessions := map[uint32]bool{}, map[uint32]bool{}
	files := map[fd]bool{}
	ports := map[*port]bool{}
	var pending []*port
	add := func(q *port) {
		if q != nil && !q.dead && !ports[q] {
			ports[q] = true
			pending = append(pending, q)
		}
	}
	var tables uint64
	wired := uint64(pagesWired * pageSize)
	for _, p := range m.live() {
		private, _ := p.taskKernelMemory()
		tables += private
		wired += p.wiredBytes()
		z["proc_ro"]++
		z["ipc spaces"]++
		groups[p.group()] = true
		sessions[p.sessionOf()] = true
		for _, t := range p.threads {
			if t.state != dead {
				z["threads_ro"]++
			}
		}
		for _, n := range p.semaphores {
			if n != semaphoreGone {
				z["semaphores"]++
			}
		}
		for _, r := range p.names {
			add(r.port)
		}
		for _, f := range p.fds {
			z["fileproc"]++
			if files[f] {
				continue
			}
			files[f] = true
			switch q := f.(type) {
			case *socketFD:
				z["socket"]++
			case *userKqueue:
				z["kqueue file zone"]++
				z["knote zone"] += len(q.notes)
			}
		}
		for id, q := range p.kqueues {
			if id == 0 {
				z["kqueue workq zone"]++
			} else {
				z["kqueue workloop zone"]++
			}
			z["knote zone"] += len(q.timers) + len(q.users) + len(q.signals) + len(q.ports) + len(q.pipes) + len(q.kqs) + len(q.vnodes) + len(q.procs)
			if q.fs != nil {
				z["knote zone"] += len(q.fs.notes)
			}
			if q.request != nil {
				z["knote zone"]++
			}
		}
	}
	for _, domain := range []map[string]*service{m.services, m.userServices} {
		for _, s := range domain {
			add(s.port)
		}
	}
	// A port can have many names or be in transit with no name. Count the
	// object once, traversing queued rights without recursing on cycles.
	for len(pending) > 0 {
		q := pending[0]
		pending = pending[1:]
		if q.set {
			z["ipc port sets"]++
			continue
		}
		z["ipc ports"]++
		switch obj := q.object.(type) {
		case kernelPort:
			if obj.kind == kindVoucher {
				z["ipc vouchers"]++
			}
		case taskToken:
			z["task_id_token"]++
		}
		z["ipc kmsgs"] += len(q.queue)
		for _, msg := range q.queue {
			add(msg.reply.port)
			for _, r := range msg.rights {
				add(r.port)
			}
		}
	}
	z["fileglob"] = len(files)
	z["pgrp"] = len(groups)
	z["session"] = len(sessions)
	return z, tables, wired
}

// vm_resident.c, vm_page_diagnose. As measured on macOS 27.2.1, the
// PTE site carries bytes in size only, counters in both size and mapped.
// limit(diverge): mach_memory_info reports the task ledger's page tables and the machine's managed and wired totals. Other allocation sites and boot counters are absent.
func memorySites(tables, wired uint64, named bool) []byte {
	var out []byte
	add := func(name string, flags, site, size, mapped uint64, tag uint16) {
		var b [memoryInfoBytes]byte
		if named {
			flags |= 0x400 // VM_KERN_SITE_NAMED
			copy(b[96:], name)
		}
		copy(b[:], le64(flags, site, size, 0, 0, 0, mapped))
		le.PutUint16(b[64:], tag)

		out = append(out, b[:]...)
	}
	add("VM_KERN_MEMORY_PTE", 0x100, 11, tables, 0, 11)
	add("VM_KERN_COUNT_MANAGED", 0x3, 0, guestMemory, guestMemory, 256)
	add("VM_KERN_COUNT_WIRED", 0x3, 2, wired, wired, 258)
	return out
}

func (p *Process) hostMemoryInfo(withSites bool) (migReply, bool) {
	m := p.m
	if m.cfg.KernelReading == nil {
		return migReply{}, false
	}
	specs, err := away(m.clock, func() ([]byte, error) { return m.cfg.KernelReading("host zones, 2", kernelZoneSpecs) })
	if err != nil || len(specs) <= 1 || (len(specs)-1)%zoneSpecBytes != 0 {
		return migReply{}, false
	}
	named := specs[0] != 0
	specs = specs[1:]
	z, tables, wired := m.memoryCounts()
	var names, info []byte
	for len(specs) > 0 {
		name := specs[:zoneNameBytes]
		key := string(bytes.TrimRight(name, "\x00"))
		size := le.Uint64(specs[zoneNameBytes:])
		names = append(names, name...)
		// zone_info_redact clears all sizes except elem_size. These
		// zones are not exhaustible on the measured kernel.
		info = append(info, le64(uint64(z[key]), 0, 0, size, 0, 0, 0, 0)...)
		specs = specs[zoneSpecBytes:]
	}
	n := uint32(len(names) / zoneNameBytes)
	arrays := [][]byte{names, info}
	counts := le32(n, n)
	if withSites {
		sites := memorySites(tables, wired, named)
		arrays = append(arrays, sites)
		counts = le.AppendUint32(counts, uint32(len(sites)/memoryInfoBytes))
	}
	reply := migReply{complex: true, body: le32(uint32(len(arrays)))}
	for _, a := range arrays {
		reply.memory = append(reply.memory, outOfLine{at: 24 + len(reply.body), data: a})
		reply.body = append(reply.body, memoryDescriptor(len(a))...)
	}
	reply.body = append(reply.body, ndr...)
	reply.body = append(reply.body, counts...)
	return reply, true
}
