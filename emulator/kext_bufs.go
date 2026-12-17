package emulator

// The kernel's buffers (buf_t), as a kext sees them through the BSD KPI: a filesystem reads and
// writes its device's blocks through the buffer cache (buf_getblk, VNOP_STRATEGY, buf_biowait,
// buf_bwrite, buf_brelse), and the device's driver takes each buffer at its strategy entry and
// says when it is done (buf_biodone). A buffer is opaque to both, so one here is the host's,
// for a device node's vnode (kext_vnodes.go), with its data in the kernel's memory; the kernel's
// own cache cannot hold one, its vnodes being the kernel's own.
//
// limit(divergence): the buffer cache keeps nothing: a buffer given back is forgotten, and the block is read from the device again when next asked for
// limit(divergence): every buffer's I/O is of the first tier: no throttling policy is applied to a thread's I/O

const kextBufBase uint64 = 0x0000_0052_0000_0000

const (
	bufRead     = 0x00000001 // B_READ
	bufAsync    = 0x00000002 // B_ASYNC
	bufDelayed  = 0x00000008 // B_DELWRI
	bufLocked   = 0x00000010 // B_LOCKED
	bufMeta     = 0x00000100 // B_META
	bufDone     = 0x00020000 // B_DONE
	bufInvalid  = 0x00040000 // B_INVAL
	bufError    = 0x00080000 // B_ERROR
	bufFilter   = 0x00400000 // B_FILTER
	bufCall     = 0x00800000 // B_CALL
	bufReadable = 0x0000DFFB // BUF_X_RDFLAGS
	bufWritable = 0x00001EB7 // BUF_X_WRFLAGS

	bufAttrDelayIdleSleep = 0x00000004 // BA_DELAYIDLESLEEP
)

type kextBuf struct {
	vnode       uint64
	dev         uint32
	flags       uint32
	blkno       int64
	lblkno      int64
	data        uint64
	size        uint32 // b_bufsize
	count       uint32 // b_bcount
	resid       uint32
	err         uint32
	iodone      uint64 // b_iodone, a callback or a filter
	transaction uint64
	fsPrivate   uint64
	drvData     uint64
	attrFlags   uint64
	cpx         uint64
	cpOff       uint64
	issued      bool // handed to the device's strategy, and not yet done
}

func (k *kextHost) bufAt(at uint64, call string) *kextBuf {
	b := k.bufs[at]
	if b == nil {
		stopKind(StopUnimplemented, "kext %s of %#x, which is not a buffer the host made\n%s", call, at, k.backtrace())
	}
	return b
}

// bufOfAttr is the buffer whose attributes (buf_attr) a kext hands a call.
func (k *kextHost) bufOfAttr(at uint64, call string) *kextBuf { return k.bufAt(at-8, call) }

// kpiBufGetblk is buf_getblk(vnode, blkno, size, slpflag, slptimeo, operation): a buffer of a
// device's block, busy, with no valid data until it is read. A device node has no file's pages
// (no UBC), so the kernel makes a buffer to read or write of it a metadata buffer (BLK_META),
// whose data is the kernel's own memory, and that alone is known.
func kpiBufGetblk(k *kextHost) {
	const blkRead, blkWrite, blkMeta = 0x1, 0x2, 0x10
	vp, blkno, size, operation := k.x(0), int64(k.x(1)), k.x(2)&0xFFFFFFFF, k.x(5)&0xFFFFFFFF
	v := k.vnodeAt(vp, "buf_getblk")
	if operation != blkRead && operation != blkWrite && operation != blkMeta || size == 0 || size > 1<<24 || v.kind != vnodeBlock {
		stopKind(StopUnimplemented, "kext buf_getblk(/dev/%s, block %d, %d bytes, operation %#x): only a block device's buffer to read, write or of metadata is known\n%s", v.name, blkno, size, operation, k.backtrace())
	}
	for _, b := range k.bufs {
		if b.vnode == vp && b.lblkno == blkno {
			stopKind(StopUnimplemented, "kext buf_getblk(/dev/%s, block %d) while a buffer of the block is busy: the wait for it is not modelled\n%s", v.name, blkno, k.backtrace())
		}
	}
	if k.bufs == nil {
		k.bufs = map[uint64]*kextBuf{}
	}
	k.bufNext++
	at := kextBufBase + k.bufNext<<8
	k.bufs[at] = &kextBuf{vnode: vp, flags: bufMeta, blkno: blkno, lblkno: blkno, data: k.mallocZero(size), size: uint32(size), count: uint32(size)}
	k.setX(0, at)
}

// kpiBufBrelse is buf_brelse: a busy buffer given back.
func kpiBufBrelse(k *kextHost) {
	at := k.x(0)
	b := k.bufAt(at, "buf_brelse")
	if b.flags&(bufDelayed|bufLocked) != 0 || b.iodone != 0 {
		stopKind(StopUnimplemented, "kext buf_brelse of a buffer to be written later, locked, or with a callback still to run (flags %#x)\n%s", b.flags, k.backtrace())
	}
	k.releaseBuf(at)
}

func (k *kextHost) releaseBuf(at uint64) {
	k.free(k.bufs[at].data)
	delete(k.bufs, at)
}

// strategy is VNOP_STRATEGY of a device's buffer (spec_strategy): the buffer is the device's,
// and the device's own strategy entry takes it.
func (k *kextHost) strategy(at uint64, call string) {
	b := k.bufAt(at, call)
	v := k.vnodeAt(b.vnode, call)
	if v.kind != vnodeBlock {
		stopKind(StopUnimplemented, "kext %s of a buffer of /dev/%s, which is not a block device\n%s", call, v.name, k.backtrace())
	}
	b.dev = v.dev
	b.issued = true
	k.call(k.deviceSwitch(v, 16, 0), at)
}

func kpiVnopStrategy(k *kextHost) {
	k.strategy(k.x(0), "VNOP_STRATEGY")
	k.setX(0, 0)
}

// biowait is buf_biowait: the wait for a buffer's I/O to be done, and its error.
func (k *kextHost) biowait(at uint64) uint64 {
	for {
		b := k.bufAt(at, "buf_biowait")
		if b.flags&bufDone != 0 {
			if b.flags&bufError != 0 {
				if b.err == 0 {
					return 5 // EIO
				}
				return uint64(b.err)
			}
			return 0
		}
		k.waitInPlace(at, "buf_biowait")
	}
}

func kpiBufBiowait(k *kextHost) { k.setX(0, k.biowait(k.x(0))) }

// kpiBufBiodone is buf_biodone: the driver says a buffer's I/O is done. A filter is called and
// the buffer goes on; a callback is called and has the buffer; one written with nobody waiting
// is given back; and one waited for wakes who waits.
func kpiBufBiodone(k *kextHost) {
	at := k.x(0)
	b := k.bufAt(at, "buf_biodone")
	if b.flags&bufDone != 0 {
		stopf("kext buf_biodone of a buffer already done\n%s", k.backtrace())
	}
	b.attrFlags &^= bufAttrDelayIdleSleep
	b.issued = false
	if b.flags&bufRead == 0 {
		k.wakeKernelThreads(b.vnode, false, 0) // vnode_writedone: who waits for the vnode's writes
	}
	if b.flags&(bufCall|bufFilter) != 0 {
		fn, arg, callout := b.iodone, b.transaction, b.flags&bufCall != 0
		if fn == 0 {
			stopf("kext buf_biodone of a buffer with a callback set and none to call\n%s", k.backtrace())
		}
		b.flags &^= bufCall | bufFilter
		b.iodone, b.transaction = 0, 0
		if callout {
			b.flags |= bufDone
		}
		k.call(fn, at, arg)
		if callout {
			return
		}
		if b = k.bufs[at]; b == nil {
			stopf("kext buf_biodone: a filter gave its buffer back\n%s", k.backtrace())
		}
	}
	b.flags |= bufDone
	if b.flags&bufAsync != 0 {
		k.releaseBuf(at)
		return
	}
	k.wakeKernelThreads(at, false, 0)
}

// bwrite is buf_bwrite: a buffer written to its device, waited for and given back unless it
// is written with nobody waiting.
func (k *kextHost) bwrite(at uint64, call string) uint64 {
	b := k.bufAt(at, call)
	sync := b.flags&bufAsync == 0
	b.flags &^= bufRead | bufDone | bufError | bufDelayed
	k.strategy(at, call)
	if !sync {
		return 0
	}
	err := k.biowait(at)
	k.releaseBuf(at)
	return err
}

// kpiBufFlushDirtyBlks is buf_flushdirtyblks(vnode, wait, flags, message): the vnode's delayed
// writes written, of which there are none, a buffer to be written later being kept by nothing
// here (buf_brelse stops at one), and, to wait, the wait for its writes under way to be done
// (vnode_waitforwrites).
func kpiBufFlushDirtyBlks(k *kextHost) {
	vp, wait := k.x(0), k.x(1)&0xFFFFFFFF
	k.vnodeAt(vp, "buf_flushdirtyblks")
	for wait != 0 && k.writing(vp) {
		k.waitInPlace(vp, "buf_flushdirtyblks")
	}
}

// writing is whether a write of the vnode's is under way (v_numoutput).
func (k *kextHost) writing(vp uint64) bool {
	for _, b := range k.bufs {
		if b.vnode == vp && b.issued && b.flags&bufRead == 0 {
			return true
		}
	}
	return false
}

func kpiBufBwrite(k *kextHost) { k.setX(0, k.bwrite(k.x(0), "buf_bwrite")) }

func kpiBufBawrite(k *kextHost) {
	k.bufAt(k.x(0), "buf_bawrite").flags |= bufAsync
	k.setX(0, k.bwrite(k.x(0), "buf_bawrite"))
}

func kpiBufValid(k *kextHost) {
	if k.bufAt(k.x(0), "buf_valid").flags&(bufDone|bufDelayed) != 0 {
		k.setX(0, 1)
		return
	}
	k.setX(0, 0)
}

func kpiBufFlags(k *kextHost) { k.setX(0, uint64(k.bufAt(k.x(0), "buf_flags").flags&bufReadable)) }

func kpiBufSetFlags(k *kextHost) {
	k.bufAt(k.x(0), "buf_setflags").flags |= uint32(k.x(1)) & bufWritable
}

func kpiBufClearFlags(k *kextHost) {
	k.bufAt(k.x(0), "buf_clearflags").flags &^= uint32(k.x(1)) & bufWritable
}

func kpiBufMarkInvalid(k *kextHost) { k.bufAt(k.x(0), "buf_markinvalid").flags |= bufInvalid }

func kpiBufError(k *kextHost) { k.setX(0, uint64(k.bufAt(k.x(0), "buf_error").err)) }

func kpiBufSetError(k *kextHost) {
	b := k.bufAt(k.x(0), "buf_seterror")
	if b.err = uint32(k.x(1)); b.err != 0 {
		b.flags |= bufError
	} else {
		b.flags &^= bufError
	}
}

func kpiBufDataptr(k *kextHost) { k.setX(0, k.bufAt(k.x(0), "buf_dataptr").data) }
func kpiBufCount(k *kextHost)   { k.setX(0, uint64(k.bufAt(k.x(0), "buf_count").count)) }
func kpiBufSize(k *kextHost)    { k.setX(0, uint64(k.bufAt(k.x(0), "buf_size").size)) }
func kpiBufResid(k *kextHost)   { k.setX(0, uint64(k.bufAt(k.x(0), "buf_resid").resid)) }
func kpiBufBlkno(k *kextHost)   { k.setX(0, uint64(k.bufAt(k.x(0), "buf_blkno").blkno)) }
func kpiBufLblkno(k *kextHost)  { k.setX(0, uint64(k.bufAt(k.x(0), "buf_lblkno").lblkno)) }
func kpiBufDevice(k *kextHost)  { k.setX(0, uint64(k.bufAt(k.x(0), "buf_device").dev)) }
func kpiBufVnode(k *kextHost)   { k.setX(0, k.bufAt(k.x(0), "buf_vnode").vnode) }
func kpiBufDrvData(k *kextHost) { k.setX(0, k.bufAt(k.x(0), "buf_drvdata").drvData) }
func kpiBufFsPrivate(k *kextHost) {
	k.setX(0, k.bufAt(k.x(0), "buf_fsprivate").fsPrivate)
}
func kpiBufSetResid(k *kextHost)   { k.bufAt(k.x(0), "buf_setresid").resid = uint32(k.x(1)) }
func kpiBufSetBlkno(k *kextHost)   { k.bufAt(k.x(0), "buf_setblkno").blkno = int64(k.x(1)) }
func kpiBufSetLblkno(k *kextHost)  { k.bufAt(k.x(0), "buf_setlblkno").lblkno = int64(k.x(1)) }
func kpiBufSetDrvData(k *kextHost) { k.bufAt(k.x(0), "buf_setdrvdata").drvData = k.x(1) }
func kpiBufSetFsPrivate(k *kextHost) {
	k.bufAt(k.x(0), "buf_setfsprivate").fsPrivate = k.x(1)
}

// A metadata buffer's data is the kernel's memory and not pages of a file (no UPL).
func kpiBufUpl(k *kextHost) {
	k.bufAt(k.x(0), "buf_upl")
	k.setX(0, 0)
}

func kpiBufUplOffset(k *kextHost) {
	k.bufAt(k.x(0), "buf_uploffset")
	k.setX(0, 0)
}

// kpiBufSetCallback is buf_setcallback(buffer, callback, transaction): the callback has the
// buffer when its I/O is done, which nobody then waits for.
func kpiBufSetCallback(k *kextHost) {
	b := k.bufAt(k.x(0), "buf_setcallback")
	if b.flags&bufFilter != 0 {
		stopf("kext buf_setcallback of a buffer that has a filter\n%s", k.backtrace())
	}
	if k.x(1) != 0 {
		b.flags |= bufCall | bufAsync
	} else {
		b.flags &^= bufCall
	}
	b.iodone, b.transaction = k.x(1), k.x(2)
	k.setX(0, 0)
}

// kpiBufSetFilter is buf_setfilter(buffer, filter, transaction, &old callback, &old
// transaction): the filter is called when the I/O is done, and the buffer goes on after it.
func kpiBufSetFilter(k *kextHost) {
	b := k.bufAt(k.x(0), "buf_setfilter")
	if at := k.x(3); at != 0 {
		k.write(at, le64(b.iodone))
	}
	if at := k.x(4); at != 0 {
		k.write(at, le64(b.transaction))
	}
	b.iodone, b.transaction = k.x(1), k.x(2)
	if k.x(1) != 0 {
		b.flags |= bufFilter
	} else {
		b.flags &^= bufFilter
	}
}

func kpiBufAttr(k *kextHost) {
	k.bufAt(k.x(0), "buf_attr")
	k.setX(0, k.x(0)+8)
}

func kpiBufattrThrottled(k *kextHost) {
	k.bufOfAttr(k.x(0), "bufattr_throttled")
	k.setX(0, 0)
}

func kpiBufattrDelayIdleSleep(k *kextHost) {
	if k.bufOfAttr(k.x(0), "bufattr_delayidlesleep").attrFlags&bufAttrDelayIdleSleep != 0 {
		k.setX(0, 1)
		return
	}
	k.setX(0, 0)
}

// The marks of a buffer's attributes that only the kernel's own I/O accounting reads.
func kpiBufattrMark(k *kextHost) { k.bufOfAttr(k.x(0), "bufattr_mark") }

func kpiBufattrSetCpx(k *kextHost)   { k.bufOfAttr(k.x(0), "bufattr_setcpx").cpx = k.x(1) }
func kpiBufattrSetCpOff(k *kextHost) { k.bufOfAttr(k.x(0), "bufattr_setcpoff").cpOff = k.x(1) }
func kpiBufattrCpx(k *kextHost)      { k.setX(0, k.bufOfAttr(k.x(0), "bufattr_cpx").cpx) }
func kpiBufattrCpOff(k *kextHost)    { k.setX(0, k.bufOfAttr(k.x(0), "bufattr_cpoff").cpOff) }
