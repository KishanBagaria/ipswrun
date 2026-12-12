package emulator

// sysChannelOpen follows __channel_open in bsd/skywalk/channel/channel_syscalls.c
// through ch_open's lookup by instance UUID. The request checks and missing
// instance errors were measured on macOS 27.2.1 (tests/kernel/sockets/channels.c).
func sysChannelOpen(p *Process, a []uint64) int64 {
	const initSize = 72 // struct ch_init
	if a[0] == 0 || uint32(a[1]) < initSize {
		return -eINVAL
	}
	init := p.read(a[0], initSize)
	if le.Uint32(init) != 1 { // CHANNEL_INIT_CURRENT_VERSION
		return -eNOTSUP
	}
	mode, port := le.Uint32(init[4:]), le.Uint16(init[12:])
	id := [16]byte(init[14:30])
	key, size := le.Uint64(init[32:]), le.Uint32(init[40:])
	switch {
	case id == [16]byte{}, (key == 0) != (size == 0):
		return -eINVAL
	case mode&0x40 != 0 && mode&8 == 0: // CHMODE_EVENT_RING requires CHMODE_USER_PACKET_POOL
		return -eINVAL
	case p.full(): // falloc_guarded precedes copying the key
		return -eMFILE
	case size > 1024: // NEXUS_MAX_KEY_LEN
		return -eINVAL
	}
	if size != 0 {
		p.read(key, uint64(size))
	}
	// nx_find is global. The controller need not be held by the opener.
	for _, proc := range p.m.procs {
		for _, f := range proc.fds {
			if c, ok := f.(*nexusController); ok && c.instances[id] != nil {
				// limit(unmeasured): ch_open checks the user pipe's two-port range before creating a channel, from XNU channel.c.
				if port >= 2 {
					return -eDOM
				}
				p.unimplemented("__channel_open on a Skywalk user pipe", a)
				return -eNOSYS
			}
		}
	}
	return -eNOENT
}

// sysChannelFD is fp_get_ftype(..., DTYPE_CHANNEL, ENODEV), the first
// operation of get_info, sync, get_opt and set_opt, even with bad arguments.
// No descriptor can have this type until sysChannelOpen creates a channel.
func sysChannelFD(p *Process, a []uint64) int64 {
	if p.fds[uint64(uint32(a[0]))] == nil {
		return -eBADF
	}
	return -eNODEV
}
