package emulator

// The kernel's device nodes. A driver makes the nodes of its devices in the kernel's own devfs
// (devfs_make_node, which the kernel's own code runs here): a name, the device's number, block
// or character, and an owner, a group and permissions, as IOMediaBSDClient makes a disk's
// /dev/diskN and /dev/rdiskN. What it was asked to make is kept here as it is made, and the
// node is gone once it is removed (devfs_remove).

// devfsNode is a node a driver made in the kernel's devfs.
type devfsNode struct {
	Name   string
	Dev    uint32
	Block  bool // DEVFS_BLOCK, and DEVFS_CHAR otherwise
	UID    uint32
	GID    uint32
	Perms  uint16
	Made   int64  // when, in nanoseconds of the time of day
	Read   int64  // when it was last read, or 0 (devfs_consider_time_update, DEVFS_UPDATE_ACCESS)
	Handle uint64 // what devfs_make_node gave back, which devfs_remove is given
}

// devfsMaking is a devfs_make_node that has not yet returned: the node it was asked for and
// where it returns to.
type devfsMaking struct {
	node devfsNode
	lr   uint64
}

func (k *kextHost) hookDevfs() {
	if k.symByName["_devfs_make_node"] == 0 {
		return
	}
	k.patchSymbol("_devfs_make_node", kpiDevfsMakeNode)
	k.patchSymbol("_devfs_remove", kpiDevfsRemove)
	k.devfsMade = k.allocStub("_devfs_make_node_returned", kpiDevfsMadeNode)
}

// kpiDevfsMakeNode is devfs_make_node(dev, chrblk, uid, gid, perms, fmt, ...): the kernel's own
// makes the node, and the host keeps what it was, by its name as the kernel prints it, once the
// kernel gives back the node it made (see kpiDevfsMadeNode).
func kpiDevfsMakeNode(k *kextHost) {
	chrblk := k.x(1) & 0xFFFFFFFF
	if chrblk > 1 { // neither DEVFS_CHAR nor DEVFS_BLOCK: the kernel makes none
		k.passThrough = true
		return
	}
	sp := k.uc.reg(regSP)
	node := devfsNode{
		Name:  k.formatVarargs(k.x(5), sp),
		Dev:   uint32(k.x(0)),
		Block: chrblk == 1,
		UID:   uint32(k.x(2)),
		GID:   uint32(k.x(3)),
		Perms: uint16(k.x(4) & 0o7777),
		Made:  k.m.clock.now().UnixNano(),
	}
	if k.devfsMakings == nil {
		k.devfsMakings = map[uint64]devfsMaking{}
	}
	k.devfsMakings[sp] = devfsMaking{node: node, lr: k.uc.reg(regLR)}
	k.uc.setReg(regLR, k.devfsMade)
	k.passThrough = true
}

// kpiDevfsMadeNode is where devfs_make_node returns to: the node it made, or none.
func kpiDevfsMadeNode(k *kextHost) {
	sp := k.uc.reg(regSP)
	c, ok := k.devfsMakings[sp]
	if !ok {
		stopf("kext host: devfs_make_node returned to a stack it was not called on (%#x)\n%s", sp, k.backtrace())
	}
	delete(k.devfsMakings, sp)
	if handle := k.x(0); handle != 0 {
		c.node.Handle = handle
		k.devfsNodes = append(k.devfsNodes, &c.node)
	}
	k.uc.setReg(regLR, c.lr)
	k.resumeAt = c.lr
}

// kpiDevfsRemove is devfs_remove(handle): the kernel's own removes the node.
func kpiDevfsRemove(k *kextHost) {
	handle := k.x(0)
	for i, n := range k.devfsNodes {
		if n.Handle == handle {
			k.devfsNodes = append(k.devfsNodes[:i:i], k.devfsNodes[i+1:]...)
			break
		}
	}
	k.passThrough = true
}

// diskNode is the node /dev/<name> of a disk, or nil: one whose device's switch entry says it
// is a disk (D_DISK), as IOMediaBSDClient's are.
//
// limit(divergence): of the kernel's device nodes the guest's /dev has those of disks alone; the others the kernel makes (console, klog, oslog and the drivers' own) are not there, and /dev/null, zero, random, urandom, tty and the terminals are answered by the host
func (k *kextHost) diskNode(name string) *devfsNode {
	for _, n := range k.devfsNodes {
		if n.Name == name && k.isDisk(n) {
			return n
		}
	}
	return nil
}

// diskNodeNames are the names of the disks' nodes, as they were made.
func (k *kextHost) diskNodeNames() []string {
	var names []string
	for _, n := range k.devfsNodes {
		if k.isDisk(n) {
			names = append(names, n.Name)
		}
	}
	return names
}

// isDisk is whether a node's device switch entry has the type of a disk (d_type, D_DISK).
func (k *kextHost) isDisk(n *devfsNode) bool {
	const dDisk = 2
	return k.deviceType(n.Dev, n.Block) == dDisk
}

// formatVarargs is what the kernel's own vsnprintf makes of a format and the arguments that
// follow it, which a variadic call has on the stack at sp (an arm64 Darwin va_list is the address
// of the first of them), in room for a node's name (DEVMAXNAMESIZE, 32 in the source).
func (k *kextHost) formatVarargs(format, sp uint64) string {
	const size = 64
	vsnprintf := k.symByName["_vsnprintf"]
	if vsnprintf == 0 {
		stopKind(StopUnimplemented, "kext host: the kernel's vsnprintf, which names a device's node, is not among its symbols")
	}
	buf := k.mallocZero(size)
	defer k.free(buf)
	k.call(vsnprintf, buf, size, format, sp)
	return k.cstr(buf)
}

// cloneDevfsNodes is a copy of the nodes of their own, for a snapshot and a machine made of one,
// whose nodes each change as they are read.
func cloneDevfsNodes(nodes []*devfsNode) []*devfsNode {
	out := make([]*devfsNode, len(nodes))
	for i, n := range nodes {
		c := *n
		out[i] = &c
	}
	return out
}
