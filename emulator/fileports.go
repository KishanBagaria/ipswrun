package emulator

import (
	"cmp"
	"slices"
)

// A descriptor as a Mach send right, which XPC sends descriptors by (fileport_makeport), and a
// descriptor again from one (fileport_makefd). As the kernel's source has it (bsd/kern/kern_descrip.c,
// osfmk/kern/ipc_misc.c) and as measured on macOS 27.2.1 (tests/kernel/io/fileport.c): the right
// is a send right of a port of its own, one more for the same open file, which it holds until its
// last send right is gone; a descriptor made of it shares the open file and its place, is the
// lowest free and is closed on exec. A file, a directory, a pipe, a socket and shared memory are
// made rights of; a kqueue is not (EINVAL), nor anything that the kernel does not send (a
// watcher of the files' changes, a semaphore, by the source). proc_pidinfo lists the rights a
// process holds (PROC_PIDLISTFILEPORTS).

// fileport is the open file a fileport stands for.
type fileport struct {
	p    *Process // who made it: whose dropFD lets the file go
	file fd
}

// A fileport answers no routine: the kernel has none for it.
func (*fileport) request(*Process, uint32, []byte) (migReply, bool) { return migReply{}, false }

func (o *fileport) released() {
	if o.file != nil {
		o.p.dropFD(o.file)
		o.file = nil
	}
}

const guardFileport = 0x8 // GUARD_FILEPORT: the descriptor is not to be made a right of

// sysFileportMakeport is fileport_makeport(fd, portnamep).
func sysFileportMakeport(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	switch f.(type) {
	case nil:
		return -eBADF
	case *semFD, *userKqueue, *fseDeviceFD:
		return -eINVAL // fg_sendable: none of a kqueue, fsevents or a semaphore
	}
	if fdConfined(f) {
		return -eINVAL
	}
	// A descriptor of the network's policy is one a right is made of, a client's
	// (tests/kernel/io/fileportnecp.c) and a session's (as measured as root in a virtual Mac
	// with SIP off, of a program signed with the entitlement to open one): the descriptor
	// from the right is the same session, and outlives the first.
	if p.guards[a[0]]&guardFileport != 0 {
		p.unimplemented("fileport_makeport of a descriptor guarded against it (GUARD_FILEPORT), which raises a guard exception", a)
		return -eNOSYS
	}
	dup, err := duplicateFD(f)
	if err != nil {
		return hostErrno(err)
	}
	q := &port{m: p.m, object: &fileport{p: p, file: dup}}
	name := p.sendRight(q)
	if !p.writes(a[1], le32(name)) {
		p.releaseSend(name) // the name goes, and with it the right and the file's reference
		return -eFAULT
	}
	return 0
}

// sysFileportMakefd is fileport_makefd(port): the caller's send right stays.
func sysFileportMakefd(p *Process, a []uint64) int64 {
	r := p.names[uint32(a[0])]
	if r == nil || r.sends == 0 {
		return -eINVAL
	}
	o, ok := r.port.object.(*fileport)
	if !ok || o.file == nil {
		return -eINVAL
	}
	if p.full() {
		return -eMFILE
	}
	dup, err := duplicateFD(o.file)
	if err != nil {
		return hostErrno(err)
	}
	n := p.newFD(dup)
	p.cloexec[n] = true
	return int64(n)
}

// writes writes to the process's memory, and says whether it could.
func (p *Process) writes(addr uint64, b []byte) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(fault); !is {
				panic(r)
			}
			ok = false
		}
	}()
	p.write(addr, b)
	return true
}

// fileports are the names of the fileports a process holds a send right to, in the order of the
// kernel's table of names, which is how it lists them.
func (p *Process) fileports() (names []uint32, files []fd) {
	for name, r := range p.names {
		if o, ok := r.port.object.(*fileport); ok && r.sends > 0 && o.file != nil {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, func(a, b uint32) int { return cmp.Compare(a>>8, b>>8) })
	for _, name := range names {
		files = append(files, p.names[name].port.object.(*fileport).file)
	}
	return names, files
}
