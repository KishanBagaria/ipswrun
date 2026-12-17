package emulator

import "testing"

// A device node's vnode is opened and closed through the device switch's own entries, and a
// buffer of it is read and written through the switch's strategy entry: waited for, handed to a
// callback, or failed with the driver's error (kext_vnodes.go, kext_bufs.go).
func TestKextDeviceNodeBuffers(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const page = kextImageBase + 0x20000
	const table, openFn, closeFn, strategyFn, callbackFn = page, page + 0x800, page + 0x810, page + 0x820, page + 0x830
	const major, node = 3, kextVnodeBase + 0x1000
	k.mapZero(page, pageSize, protAll)
	k.symByName["_bdevsw"] = table
	k.write(table+major*56, le64(openFn, closeFn, strategyFn))
	k.vnodes = map[uint64]*kextVnode{node: {name: "disk9", kind: vnodeBlock, dev: major<<24 | 7}}

	var opens, closes, called int
	var fail uint32
	var device [16]byte
	k.patchAddr(openFn, "_test_d_open", func(k *kextHost) {
		if k.x(0) != major<<24|7 || k.x(2) != modeBlock {
			t.Errorf("d_open(%#x, %#x, %#o)", k.x(0), k.x(1), k.x(2))
		}
		opens++
		k.setX(0, 0)
	})
	k.patchAddr(closeFn, "_test_d_close", func(k *kextHost) {
		closes++
		k.setX(0, 0)
	})
	// The driver: a read fills the buffer from the device and a write the device from the
	// buffer, and it says the buffer is done, with its error if it has one.
	k.patchAddr(strategyFn, "_test_d_strategy", func(k *kextHost) {
		at := k.x(0)
		b := k.bufs[at]
		if b == nil || b.dev != major<<24|7 {
			t.Fatalf("d_strategy of %#x", at)
		}
		switch {
		case fail != 0:
			b.err, b.flags = fail, b.flags|bufError
		case b.flags&bufRead != 0:
			k.write(b.data, device[:])
		default:
			copy(device[:], k.read(b.data, 16))
		}
		k.setX(0, at)
		kpiBufBiodone(k)
	})
	k.patchAddr(callbackFn, "_test_callback", func(k *kextHost) {
		if k.x(1) != 0x1234 || k.bufs[k.x(0)].flags&bufDone == 0 {
			t.Errorf("callback(%#x, %#x)", k.x(0), k.x(1))
		}
		called++
		kpiBufBrelse(k)
	})
	call := func(fn kextKPIHandler, args ...uint64) uint64 {
		for i, a := range args {
			k.setX(i, a)
		}
		fn(k)
		return k.x(0)
	}
	getblk := func() uint64 { return call(kpiBufGetblk, node, 2, 16, 0, 0, 0x10) }

	onMain(func() {
		v := k.vnodes[node]
		if err := k.openDevice(v, 1, 0); err != 0 || opens != 1 || v.opens != 1 {
			t.Fatalf("open = %d, %d opens of the device, %d of the vnode", err, opens, v.opens)
		}
		v.usecount, v.iocount = 1, 1

		// A read, which the driver finishes before it is waited for.
		copy(device[:], "the device's own")
		b := getblk()
		if call(kpiBufValid, b) != 0 {
			t.Errorf("a new buffer is valid")
		}
		call(kpiBufSetFlags, b, bufRead)
		call(kpiVnopStrategy, b)
		if err := call(kpiBufBiowait, b); err != 0 || call(kpiBufValid, b) != 1 {
			t.Errorf("biowait = %d", err)
		}
		if got := string(k.read(call(kpiBufDataptr, b), 16)); got != "the device's own" {
			t.Errorf("read %q", got)
		}
		call(kpiBufBrelse, b)

		// A write that a callback is told of, and nobody waits for.
		b = getblk()
		k.write(call(kpiBufDataptr, b), []byte("written through."))
		call(kpiBufSetCallback, b, callbackFn, 0x1234)
		if err := call(kpiBufBawrite, b); err != 0 || called != 1 || string(device[:]) != "written through." {
			t.Errorf("bawrite = %d, callback called %d times, device %q", err, called, device[:])
		}

		// A write that fails is failed with the driver's error, and the buffer given back.
		fail = 6
		if err := call(kpiBufBwrite, getblk()); err != 6 {
			t.Errorf("a failed bwrite = %d, want 6", err)
		}
		if len(k.bufs) != 0 {
			t.Errorf("%d buffers still held", len(k.bufs))
		}

		// The last close closes the device; one a filesystem is mounted on is not opened.
		if err := call(kpiVnodeClose, node, 1, 0); err != 0 || closes != 1 || v.opens != 0 || v.iocount != 0 {
			t.Errorf("close = %d, %d closes, %d opens, %d I/O references", err, closes, v.opens, v.iocount)
		}
		call(kpiVnodeSetMountedOn, node)
		if err := k.openDevice(v, 1, 0); err != 16 || opens != 1 {
			t.Errorf("an open of a device mounted on = %d, want EBUSY", err)
		}
	})
}

// A disk's node removed and made again, with the same name and device, is another vnode: what
// the old one was (a filesystem mounted on it) is not the new one's, but the device's state is
// had of both: it is mounted on, and closing one does not close the device while the other is
// open (kext_vnodes.go).
func TestKextDeviceNodeRemadeIsAnotherVnode(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	const table, major = kextImageBase + 0x20000, 3
	k.mapZero(table, pageSize, protAll)
	k.symByName["_bdevsw"] = table
	k.write(table+major*56+48, le32(2)) // d_type: D_DISK
	k.devfsNodes = []*devfsNode{{Name: "disk9", Dev: major<<24 | 7, Block: true, Handle: 1}}

	at, v := k.deviceNode("/dev/disk9")
	if v == nil {
		t.Fatal("no vnode of /dev/disk9")
	}
	v.mountedOn = true
	if again, _ := k.deviceNode("/dev/disk9"); again != at {
		t.Fatalf("the node's vnode is %#x, then %#x", at, again)
	}
	k.devfsNodes = []*devfsNode{{Name: "disk9", Dev: major<<24 | 7, Block: true, Handle: 1}}
	remade, w := k.deviceNode("/dev/disk9")
	if remade == at || w.mountedOn {
		t.Fatalf("the node made again has vnode %#x (mounted on: %v), the removed one's is %#x", remade, w.mountedOn, at)
	}
	if err := k.openDevice(w, 1, 0); err != 16 {
		t.Errorf("opening the device mounted on by its other vnode: %d, want EBUSY", err)
	}
	// The device switch has no close: the device being closed would stop the run.
	v.opens, w.opens, w.usecount = 1, 1, 1
	if err := k.closeDevice(w, 1, 0); err != 0 || w.opens != 0 {
		t.Errorf("closing one vnode while the other is open: %d, %d opens", err, w.opens)
	}
}
