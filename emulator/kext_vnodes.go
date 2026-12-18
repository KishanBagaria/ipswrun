package emulator

import (
	"slices"
	"strings"
)

// The kernel's files, as a kext sees them through the BSD KPI: here the kernel has no root
// filesystem and no process of its own, so its own vnode layer cannot be run (a path walk needs
// the root, a vnode's making and a device's opening need the kernel's process). What a kext
// reaches a file by are the kernel's exported calls, a vnode being opaque to it, and those are
// answered here for the one kind of file there is beneath them: a disk's device node, which is
// the device switch entry Apple's storage driver registered (bdevsw_add, cdevsw_add: the
// kernel's own tables), opened, asked and closed as the kernel's spec layer does.
//
// A vnode is an address nothing is mapped at, so that a call that is not answered here faults
// on it and is named, where it would read something made up.

const kextVnodeBase uint64 = 0x0000_0050_0000_0000

const (
	vnodeBlock = 3 // VBLK
	vnodeChar  = 4 // VCHR
	modeChar   = 0o020000
	modeBlock  = 0o060000
)

type kextVnode struct {
	node      *devfsNode // the node it is of: one removed and made again is another
	name      string
	dev       uint32
	kind      int // vnodeBlock or vnodeChar
	iocount   int
	usecount  int
	opens     int  // si_opencount
	mountedOn bool // SI_MOUNTEDON
}

// deviceNode is the vnode of the device node /dev/<name>, which there is one of for a node: a
// disk's, as its medium's BSD client made it in the kernel's devfs (IOMediaBSDClient:
// devfs_make_node for the block and the raw device).
//
// limit(divergence): the kernel's files a kext can open by path are the disks' device nodes alone; any other path stops the run
func (k *kextHost) deviceNode(path string) (uint64, *kextVnode) {
	name, isDev := strings.CutPrefix(path, "/dev/")
	if !isDev || name == "" || strings.Contains(name, "/") {
		return 0, nil
	}
	n := k.diskNode(name)
	if n == nil {
		return 0, nil
	}
	kind := vnodeChar
	if n.Block {
		kind = vnodeBlock
	}
	for at, v := range k.vnodes {
		if v.node == n {
			return at, v
		}
	}
	if k.vnodes == nil {
		k.vnodes = map[uint64]*kextVnode{}
	}
	at := kextVnodeBase + uint64(len(k.vnodes)+1)<<12
	k.vnodes[at] = &kextVnode{node: n, name: name, kind: kind, dev: n.Dev}
	return at, k.vnodes[at]
}

// vnodeAt is the vnode a kext hands a call, which stops the run at one that is none of these.
func (k *kextHost) vnodeAt(at uint64, call string) *kextVnode {
	v := k.vnodes[at]
	if v == nil {
		stopKind(StopUnimplemented, "kext %s of %#x, which is not a vnode the host made\n%s", call, at, k.backtrace())
	}
	return v
}

// deviceEntry is where a device's entry is in the kernel's device switch: bdevsw or cdevsw,
// which are the kernel's own tables (sys/conf.h, what bdevsw_add and cdevsw_add fill), of
// entries of struct bdevsw or cdevsw.
func (k *kextHost) deviceEntry(dev uint32, block bool) uint64 {
	table, size := "_cdevsw", uint64(112)
	if block {
		table, size = "_bdevsw", 56
	}
	at := k.symByName[table]
	if at == 0 {
		stopKind(StopUnimplemented, "kext host: the kernel's device switch (%s) is not among its symbols\n%s", table[1:], k.backtrace())
	}
	return at + uint64(dev>>24)*size
}

// deviceSwitch is the function at a field of the entry of a vnode's device in the kernel's
// device switch.
func (k *kextHost) deviceSwitch(v *kextVnode, blockField, charField uint64) uint64 {
	field := blockField
	if v.kind == vnodeChar {
		field = charField
	}
	fn := k.u64(k.deviceEntry(v.dev, v.kind != vnodeChar)+field) & 0x0000_FFFF_FFFF_FFFF
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: /dev/%s (device %d, %d) has no entry in the kernel's device switch\n%s", v.name, v.dev>>24, v.dev&0xFFFFFF, k.backtrace())
	}
	return fn
}

func (v *kextVnode) mode() uint64 {
	if v.kind == vnodeChar {
		return modeChar
	}
	return modeBlock
}

// anyAlias is whether any vnode of v's device, v among them, is as is says: one node's removed
// and made again are two vnodes of one device (specfs's v_hashchain), whose state of the device
// is had of them all.
//
// limit(source-only): a node removed and made again while its first vnode is open or mounted on is as xnu's specfs has it (vfs_mountedon, vcount), and cannot be measured: a Mac refuses to detach or eject a disk while a node of it is open (Resource busy), so it never makes the node again beside an open one
func (k *kextHost) anyAlias(v *kextVnode, is func(*kextVnode) bool) bool {
	for _, u := range k.vnodes {
		if u.dev == v.dev && u.kind == v.kind && is(u) {
			return true
		}
	}
	return false
}

// openDevice is spec_open: the device's own open, counted, which a block device that a
// filesystem is mounted on, by any of its vnodes, refuses (vfs_mountedon).
//
// limit(divergence): opening a device node does not ask the device what the kernel's spec layer asks at an open (its size in 512-byte blocks, its throttling unit), which nothing here reads back
func (k *kextHost) openDevice(v *kextVnode, mode, proc uint64) uint64 {
	if v.kind == vnodeBlock && k.anyAlias(v, func(u *kextVnode) bool { return u.mountedOn }) {
		return 16 // EBUSY
	}
	if err := k.call(k.deviceSwitch(v, 0, 0), uint64(v.dev), mode, v.mode(), proc) & 0xFFFFFFFF; err != 0 {
		return err
	}
	v.opens++
	return 0
}

// kpiVnodeOpen is vnode_open(path, fmode, cmode, flags, &vnode, context): an in-kernel open,
// which hands the vnode over opened, with a use and an I/O reference (vn_open_auth).
func kpiVnodeOpen(k *kextHost) {
	path, mode, vpp, ctx := k.cstr(k.x(0)), k.x(1)&0xFFFFFFFF, k.x(4), k.x(5)
	at, v := k.deviceNode(path)
	if v == nil {
		stopKind(StopUnimplemented, "kext vnode_open(%q, mode %#x): the kernel has no files of its own here but the disks' device nodes\n%s", path, mode, k.backtrace())
	}
	// FREAD and FWRITE, and O_SHLOCK and O_EXLOCK, which vn_open_auth hands the device's own
	// open as they are (it is open1, for a descriptor, that takes the lock they ask for).
	const fread, fwrite = 0x1, 0x2
	if mode&^(fread|fwrite|oSharedLock|oExclusiveLock) != 0 {
		stopKind(StopUnimplemented, "kext vnode_open(%q, mode %#x): only an open to read or write, with a lock or not, is known\n%s", path, mode, k.backtrace())
	}
	if err := k.openDevice(v, mode, k.contextProc(ctx)); err != 0 {
		k.setX(0, err)
		return
	}
	v.usecount++
	v.iocount++
	k.write(vpp, le64(at))
	k.setX(0, 0)
}

// kpiVnodeLookup is vnode_lookup(path, flags, &vnode, context): the vnode a path names, with an
// I/O reference.
func kpiVnodeLookup(k *kextHost) {
	path, flags := k.cstr(k.x(0)), k.x(1)&0xFFFFFFFF
	at, v := k.deviceNode(path)
	if v == nil || flags != 0 {
		stopKind(StopUnimplemented, "kext vnode_lookup(%q, flags %#x): the kernel has no files of its own here but the disks' device nodes\n%s", path, flags, k.backtrace())
	}
	v.iocount++
	k.write(k.x(2), le64(at))
	k.setX(0, 0)
}

func kpiVnodeVtype(k *kextHost) { k.setX(0, uint64(k.vnodeAt(k.x(0), "vnode_vtype").kind)) }

func kpiVnodeSpecRdev(k *kextHost) { k.setX(0, uint64(k.vnodeAt(k.x(0), "vnode_specrdev").dev)) }

// kpiVnodePut is vnode_put: an I/O reference given back.
func kpiVnodePut(k *kextHost) {
	v := k.vnodeAt(k.x(0), "vnode_put")
	if v.iocount == 0 {
		stopf("kext vnode_put of /dev/%s, which has no I/O reference\n%s", v.name, k.backtrace())
	}
	v.iocount--
	k.setX(0, 0)
}

// kpiVnodeGetWithRef is vnode_getwithref: an I/O reference taken by one that holds a use
// reference, which a device node's vnode, never reclaimed here, always gives.
func kpiVnodeGetWithRef(k *kextHost) {
	v := k.vnodeAt(k.x(0), "vnode_getwithref")
	if v.usecount == 0 {
		stopf("kext vnode_getwithref of /dev/%s, which has no use reference\n%s", v.name, k.backtrace())
	}
	v.iocount++
	k.setX(0, 0)
}

// kpiVnodeRef and kpiVnodeRele are vnode_ref and vnode_rele: a use reference taken (by one
// holding an I/O reference) and given back.
func kpiVnodeRef(k *kextHost) {
	k.vnodeAt(k.x(0), "vnode_ref").usecount++
	k.setX(0, 0)
}

func kpiVnodeRele(k *kextHost) {
	v := k.vnodeAt(k.x(0), "vnode_rele")
	if v.usecount == 0 {
		stopf("kext vnode_rele of /dev/%s, which has no use reference\n%s", v.name, k.backtrace())
	}
	v.usecount--
}

// kpiVnodeClose is vnode_close(vnode, flags, context): vn_close, which gives the open's use
// reference back and closes the device at its last close (spec_close), and then the I/O
// reference.
func kpiVnodeClose(k *kextHost) {
	v, flags, ctx := k.vnodeAt(k.x(0), "vnode_close"), k.x(1)&0xFFFFFFFF, k.x(2)
	if v.opens == 0 || v.usecount == 0 || v.iocount == 0 {
		stopf("kext vnode_close of /dev/%s, which is not open (%d opens, %d uses, %d I/O references)\n%s", v.name, v.opens, v.usecount, v.iocount, k.backtrace())
	}
	err := k.closeDevice(v, flags, k.contextProc(ctx))
	v.iocount--
	k.setX(0, err)
}

// closeDevice is vn_close of an open of a device: the open's use reference given back, and the
// device closed at its last close, of any of its vnodes (spec_close, vcount).
func (k *kextHost) closeDevice(v *kextVnode, flags, proc uint64) uint64 {
	v.usecount--
	v.opens--
	if k.anyAlias(v, func(u *kextVnode) bool { return u.opens != 0 }) {
		return 0
	}
	return k.call(k.deviceSwitch(v, 8, 8), uint64(v.dev), flags, v.mode(), proc) & 0xFFFFFFFF
}

// deviceType is d_type of a device's entry in the kernel's block or character device switch.
func (k *kextHost) deviceType(dev uint32, block bool) uint32 {
	field := uint64(104)
	if block {
		field = 48
	}
	return k.u32(k.deviceEntry(dev, block) + field)
}

// kpiVnodeSetMountedOn is vnode_setmountedon: a filesystem says a device is mounted on, which
// has a later open of it refused.
func kpiVnodeSetMountedOn(k *kextHost) { k.vnodeAt(k.x(0), "vnode_setmountedon").mountedOn = true }

func kpiVnodeClearMountedOn(k *kextHost) {
	k.vnodeAt(k.x(0), "vnode_clearmountedon").mountedOn = false
}

// kpiTaskUpdateLogicalWrites is task_update_logical_writes(task, size, flags, vnode): what a
// filesystem writes for a task, counted in its logical_writes ledger (vnode_isonexternalstorage
// is false of a device node here: the disks are the machine's own), written, or, invalidated,
// taken back.
//
// limit(divergence): the kernel's own count of every task's logical writes, and the I/O telemetry it raises past a limit, are not kept; a kext's writes for the kernel's task are not counted
func kpiTaskUpdateLogicalWrites(k *kextHost) {
	task, size, flags, vp := k.x(0), k.x(1)&0xFFFFFFFF, k.x(2)&0xFFFFFFFF, k.x(3)
	if task == 0 || size == 0 || vp == 0 {
		return
	}
	k.vnodeAt(vp, "task_update_logical_writes")
	p := k.procForTask(task)
	if p == nil {
		return
	}
	switch flags {
	case 0x1, 0x2, 0x8: // TASK_WRITE_IMMEDIATE, TASK_WRITE_DEFERRED, TASK_WRITE_METADATA
		p.usage.writes.Logical += size
	case 0x4: // TASK_WRITE_INVALIDATED
		p.usage.writes.Invalidated += size
	}
}

// kpiVnopIoctl is VNOP_IOCTL(vnode, command, data, fflag, context), which for a device is the
// device's own ioctl (spec_ioctl).
//
// limit(divergence): a block device's DKIOCSETBLOCKSIZE is put to the device and not kept for the vnode (v_specsize, which the kernel's buffer cache reads)
func kpiVnopIoctl(k *kextHost) {
	v := k.vnodeAt(k.x(0), "VNOP_IOCTL")
	k.setX(0, k.call(k.deviceSwitch(v, 24, 32), uint64(v.dev), k.x(1), k.x(2), k.x(3)&0xFFFFFFFF, k.contextProc(k.x(4)))&0xFFFFFFFF)
}

// A context (vfs_context_t) is who a call on a file is made for: a thread and the credential it
// acts as. It is opaque to a kext, which gets the current one, the kernel's, or a copy of one,
// and asks it for its process and whether it is the superuser's. Here one is a process, or the
// kernel, and like a vnode an address nothing is mapped at.

const kextContextBase uint64 = 0x0000_0051_0000_0000

type kextContext struct {
	p      *Process // nil: the kernel's
	made   bool     // by vfs_context_create, which vfs_context_rele gives back
	kernel bool     // vfs_context_kernel's own, and not the current one of a kernel thread
}

func (k *kextHost) newContext(c kextContext) uint64 {
	if k.contexts == nil {
		k.contexts = map[uint64]*kextContext{}
	}
	k.contextNext++
	at := kextContextBase + k.contextNext<<4
	k.contexts[at] = &c
	return at
}

// currentContext is vfs_context_current: the calling process's, one for each.
func (k *kextHost) currentContext() uint64 {
	for at, c := range k.contexts {
		if !c.made && !c.kernel && c.p == k.currentProcess() {
			return at
		}
	}
	return k.newContext(kextContext{p: k.currentProcess()})
}

// kernelContext is vfs_context_kernel: the kernel's own, which is the kernel's (its code names
// it without a call, and makes copies of it for itself, which are the kernel's too).
func (k *kextHost) kernelContext() uint64 {
	if k.kernelCtx == 0 {
		fn := k.symByName["_vfs_context_kernel"]
		if fn == 0 {
			stopKind(StopUnimplemented, "kext host: the kernel's vfs_context_kernel is not among its symbols\n%s", k.backtrace())
		}
		k.kernelCtx = k.call(fn)
	}
	return k.kernelCtx
}

// contextAt is the context a kext hands a call: one the host made, the kernel's own, or nil for
// one the kernel's own code made for itself, which the kernel's own code is left to answer.
func (k *kextHost) contextAt(at uint64) *kextContext {
	if c := k.contexts[at]; c != nil {
		return c
	}
	if at != 0 && at == k.kernelContext() {
		return &kextContext{kernel: true}
	}
	if at&^0xFFFF_FFFF == kextContextBase {
		stopf("kext host: a context the host made is used after it was given back (%#x)\n%s", at, k.backtrace())
	}
	return nil
}

// vfs_context_proc falls back to current_proc without a context thread
// (bsd/vfs/kpi_vfs.c).
func (k *kextHost) contextProc(at uint64) uint64 {
	if at == 0 {
		return k.bsdProcFor(k.currentProcess()) // a call that takes no context takes the current one
	}
	c := k.contextAt(at)
	if c == nil {
		stopKind(StopUnimplemented, "kext host: a device is opened or asked for a context of the kernel's own making (%#x)\n%s", at, k.backtrace())
	}
	if c.kernel {
		return k.bsdProcFor(k.currentProcess())
	}
	return k.bsdProcFor(c.p)
}

func kpiVfsContextCurrent(k *kextHost) { k.setX(0, k.currentContext()) }

// kpiVfsContextCreate is vfs_context_create(context): a copy of one, or of the current one.
func kpiVfsContextCreate(k *kextHost) {
	of := &kextContext{p: k.currentProcess()}
	if at := k.x(0); at != 0 {
		if of = k.contextAt(at); of == nil || of.kernel {
			k.passThrough = true // the kernel's own, copied by the kernel's own code
			return
		}
	}
	k.setX(0, k.newContext(kextContext{p: of.p, made: true}))
}

func kpiVfsContextRele(k *kextHost) {
	at := k.x(0)
	c := k.contextAt(at)
	if c == nil || c.kernel {
		k.passThrough = true
		return
	}
	if !c.made {
		stopf("kext vfs_context_rele of a context that vfs_context_create did not make\n%s", k.backtrace())
	}
	delete(k.contexts, at)
	k.setX(0, 0)
}

func kpiVfsContextProc(k *kextHost) {
	if k.contextAt(k.x(0)) == nil {
		k.passThrough = true
		return
	}
	k.setX(0, k.contextProc(k.x(0)))
}

func kpiVfsContextPid(k *kextHost) {
	c := k.contextAt(k.x(0))
	if c == nil {
		k.passThrough = true
		return
	}
	p := c.p
	if c.kernel {
		p = k.currentProcess()
	}
	if p != nil {
		k.setX(0, uint64(p.pid))
		return
	}
	k.setX(0, 0)
}

// kpiVfsContextSuser is vfs_context_suser: 0 for the superuser, as the kernel is, and EPERM.
func kpiVfsContextSuser(k *kextHost) {
	c := k.contextAt(k.x(0))
	switch {
	case c == nil:
		k.passThrough = true
	case c.p == nil || c.p.uid == 0:
		k.setX(0, 0)
	default:
		k.setX(0, 1)
	}
}

func kpiVfsContextIsSuser(k *kextHost) {
	c := k.contextAt(k.x(0))
	switch {
	case c == nil:
		k.passThrough = true
	case c.p == nil || c.p.uid == 0:
		k.setX(0, 1)
	default:
		k.setX(0, 0)
	}
}

// kpiVfsContextUcred is vfs_context_ucred: the credential a context acts as, which is lent and
// not given (the process keeps it).
func kpiVfsContextUcred(k *kextHost) {
	c := k.contextAt(k.x(0))
	if c == nil {
		k.passThrough = true
		return
	}
	at := k.credFor(c.p)
	k.unrefCred(at)
	k.setX(0, at)
}

// mediaProperty copies a registry property of an expected type. The caller
// releases the reference after reading it.
func (k *kextHost) mediaProperty(obj uint64, key string, classes ...string) uint64 {
	copyProp := k.symByName["__ZNK15IORegistryEntry12copyPropertyEPKc"]
	if copyProp == 0 {
		stopKind(StopUnimplemented, "kext host: cannot read disk property %s", key)
	}
	c := k.allocCString(key)
	defer k.free(c)
	v := k.call(copyProp, obj, c)
	if v != 0 && !slices.Contains(classes, k.objectClassName(v)) {
		k.releaseOSObject(v)
		return 0
	}
	return v
}

func (k *kextHost) mediaString(obj uint64, key string) string {
	str := k.symByName["__ZNK8OSString16getCStringNoCopyEv"]
	if str == 0 {
		stopKind(StopUnimplemented, "kext host: cannot read disk string %s", key)
	}
	v := k.mediaProperty(obj, key, "OSString", "OSSymbol")
	if v == 0 {
		return ""
	}
	defer k.releaseOSObject(v)
	return k.cstr(k.call(str, v))
}

// bindRestoreRoot finds the exact volume that supplies the guest files, and the media of the
// volumes added beside it, each by its UUID. The container also publishes a UUID and can share
// the volume's size.
func (m *Machine) bindRestoreRoot() {
	root := m.restoreRoot
	if root.device != "" {
		return
	} // Retrying a failed executable load.
	names := map[*volume]string{}
	for _, v := range []*volume{root, m.restorePreboot, m.restoreData} {
		if v != nil {
			names[v] = m.restoreMedium(v)
		}
	}
	m.kext.secureBSDRoot(names[root])
	for v, name := range names {
		v.device = "/dev/" + name
	}
}

// restoreMedium is the BSD name of the one IOMedia of the restore disk's volume v.
func (m *Machine) restoreMedium(v *volume) string {
	var device string
	want := uuidText([]byte(v.uuid))
	for _, service := range m.matchKextService(nil, "IOMedia") {
		s := service.(kextService)
		if !strings.EqualFold(s.k.mediaString(s.obj, "UUID"), want) {
			continue
		}
		name := s.k.mediaString(s.obj, "BSD Name")
		if name == "" || strings.Contains(name, "/") || device != "" {
			stopKind(StopUnimplemented, "restore volume %s has no unique BSD device", want)
		}
		device = name
	}
	if device == "" {
		stopKind(StopUnimplemented, "no IOMedia for restore volume %s", want)
	}
	return device
}
