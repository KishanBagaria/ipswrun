package emulator

import "slices"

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
	if k.patchSymbol("_cdevsw_add_with_bdev", kpiCdevswAddWithBdev) {
		k.cdevAdded = k.allocStub("_cdevsw_add_with_bdev_returned", kpiCdevswAddedWithBdev)
	}
}

// cdevAdding is a cdevsw_add_with_bdev that has not yet returned: the block device it was given
// and where it returns to.
type cdevAdding struct {
	bdev int32
	lr   uint64
}

// kpiCdevswAddWithBdev is cdevsw_add_with_bdev(index, csw, bdev), with which a disk's driver
// adds its character device and says which block device it is (chrtoblk_set): the kernel's own
// adds it, and the host keeps the pair once the kernel gives back the major it added it at (see
// kpiCdevswAddedWithBdev).
func kpiCdevswAddWithBdev(k *kextHost) {
	sp := k.uc.reg(regSP)
	if k.cdevAddings == nil {
		k.cdevAddings = map[uint64]cdevAdding{}
	}
	k.cdevAddings[sp] = cdevAdding{bdev: int32(k.x(2)), lr: k.uc.reg(regLR)}
	k.uc.setReg(regLR, k.cdevAdded)
	k.passThrough = true
}

// kpiCdevswAddedWithBdev is where cdevsw_add_with_bdev returns to: the major it added the
// character device at, whose block device is then the one it was given (NODEV, -1, being none),
// or a failure, which sets nothing that is kept.
//
// limit(unmeasured): a major's block device is kept once its character device is removed, as bsd/kern/bsd_stubs.c has it: cdevsw_remove leaves chrtoblktab as it was, and cdevsw_add sets none, so a device a driver later adds at that major by cdevsw_add is a disk's if the one removed was; from the source, not measured
func kpiCdevswAddedWithBdev(k *kextHost) {
	sp := k.uc.reg(regSP)
	c, ok := k.cdevAddings[sp]
	if !ok {
		stopf("kext host: cdevsw_add_with_bdev returned to a stack it was not called on (%#x)\n%s", sp, k.backtrace())
	}
	delete(k.cdevAddings, sp)
	if major := int32(k.x(0)); major >= 0 {
		if k.charToBlock == nil {
			k.charToBlock = map[uint32]uint32{}
		}
		if c.bdev < 0 {
			delete(k.charToBlock, uint32(major))
		} else {
			k.charToBlock[uint32(major)] = uint32(c.bdev)
		}
	}
	k.uc.setReg(regLR, c.lr)
	k.resumeAt = c.lr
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
	k.devfsNodes = slices.DeleteFunc(k.devfsNodes, func(n *devfsNode) bool { return n.Handle == handle })
	k.passThrough = true
}

// diskNode is the node /dev/<name> of a disk, or nil: one isDisk says is a disk's, as
// IOMediaBSDClient's are.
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

// isDisk is whether a node is a disk's, as the kernel's isdisk says: a block device whose entry
// in the block device switch has the type of a disk (d_type, D_DISK), or a character device
// that is such a block device (chrtoblk). The kernel's own isdisk is not asked: of a character
// device it indexes the block switch by the whole device number chrtoblk gives back rather than
// its major, as the source has it and as the kernel of macOS 27.2.1 does (an access far past the
// table), and the kernel's mem device (/dev/null and /dev/zero) is D_DISK in its character switch
// and no block device.
func (k *kextHost) isDisk(n *devfsNode) bool {
	const dDisk = 2
	if n.Block {
		return k.deviceType(n.Dev, true) == dDisk
	}
	block, ok := k.charToBlock[n.Dev>>24]
	return ok && k.deviceType(block<<24, true) == dDisk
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
