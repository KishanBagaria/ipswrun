package emulator

import "math/bits"

// Both mach_port_names and mach_port_space_basic_info count a name once,
// even when it holds several rights.
func (p *Process) portNameTypes() map[uint32]uint32 {
	held := map[uint32]uint32{}
	for name, r := range p.names {
		held[name] = r.kind()
	}
	for name := range p.semaphores {
		if p.isSemaphore(name) {
			held[name] = portSend
		}
	}
	if _, has := held[bootstrapPort]; !has {
		held[bootstrapPort] = portSend
	}
	return held
}

// ipc_entry_table_next_size in XNU ipc_entry.c and kalloc_next_good_size
// in kalloc.c. Each entry occupies 24 bytes. Starting with 32 entries,
// grow by half a power of two up to 32 KiB, then in page multiples.
// Entry zero heads the free list. The table never shrinks.
// limit(diverge): Guest port indices increase monotonically instead of being reused. Port-space capacity follows the highest allocated guest index, so a task that churns through names can have a larger table than on hardware.
func portTableSize(index uint32) uint32 {
	const entry = 24
	size := uint32(32 * entry)
	for index >= size/entry {
		want := size + entry - 1
		scale := bits.Len32(want) - 1
		step := uint32(1) << (scale - 1)
		if want >= 32*1024 {
			step = uint32(align(1<<(scale-4), pageSize)) // IPC_ENTRY_TABLE_PERIOD = 16
		}
		size = (want + step) & -step
	}
	return size / entry
}

// mach_port_space_basic_info, osfmk/ipc/mach_debug.c. The mask, unused
// fields and sizes through 4778 entries were measured on macOS 27.2.1.
// The configured maximum table size is not published with XNU.
func migPortSpaceBasicInfo(p *Process, body []byte) migReply {
	if p.exited {
		return migCode(kernInvalidTask)
	}
	index := p.nextPort >> 8
	if index >= 4778 {
		p.unimplemented("mach_port_space_basic_info beyond measured table sizes", []uint64{uint64(index)})
		return migCode(kernFailure)
	}
	return migData(le32(0xff, portTableSize(index), 0, uint32(len(p.portNameTypes())), 0, 0))
}
