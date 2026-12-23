package emulator

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"
)

// A snapshot of a virtual platform (avp*.go): the state of the devices the kexts were given, and
// what the device's own storage holds. Restoring gives a new kext host the same devices, made as
// attachDevices makes them, and then puts back what each held.

type avpSnap struct {
	StoreSize   uint64
	StoreChunks []snapStoreChunk // the storage's blocks that are not all zeros
	StoreFile   bool             // the storage was a file, which can punch holes
	UtilStorage [3]uint32        // its SimpleVirtio page: version, status, done
	GIC         *gicSnap
	AES         *aesSnap
	PCI         []pciFunctionSnap
	RTCMask     uint64    // the virtual platform's clock's interrupt mask
	PL031       [2]uint32 // the PL031's control and interrupt mask
}

type snapStoreChunk struct {
	Off  uint64
	Data []byte
}

type gicLineSnap struct {
	Group, Enabled, Edge, Level, Latched, Active bool
	Priority                                     uint8
}

type gicSnap struct {
	Ctlr                     uint32
	Lines                    []gicLineSnap
	MSIFrame                 uint64
	PMR, BPR0, BPR1, ICCCtlr uint32
	Grpen0, Grpen1           bool
	Running                  []uint8
	RunningIDs               []int
}

type aesSlotSnap struct {
	Key      []byte
	Encrypt  bool
	Mode, Fn uint32
}

type aesSnap struct {
	Status, IntStatus, IntEnable, Watermarks, Flag, Disable uint32
	FIFO                                                    []uint32
	Rd, Wr, Level                                           uint32
	UID, GID0, GID1, DSB                                    [32]byte
	Slots                                                   [2]aesSlotSnap
	IVs                                                     [4][16]byte
	IRQ                                                     bool
	Line                                                    int
}

type virtqueueSnap struct {
	Enabled              bool
	Size, Vector         uint16
	Desc, Driver, Device uint64
	LastAvail, UsedIdx   uint16
}

type virtioSnap struct {
	DeviceFeatures, DriverFeatures uint64
	DeviceFeatureSel, DriverSel    uint32
	ConfigVector                   uint16
	Status, ISR                    uint8
	QueueSel                       uint16
	Queues                         []virtqueueSnap
	Config                         []byte
	Punch                          bool
	Role                           uint32
	HIDAttached                    bool     // the keyboard and trackpad's: its services were attached
	HIDPending                     [][]byte // and its events that wait for the driver's buffers
	SoundStreams                   []soundStreamSnap
}

// soundStreamSnap is a stream of the sound device's: its state, the bytes of its period and of a second.
type soundStreamSnap struct {
	State  int
	Period uint32
	Second uint64
}

type pciFunctionSnap struct {
	Key       uint64
	Cfg       []byte
	Mapped    [6]uint64
	MSIXTable []byte
	Virtio    *virtioSnap
}

// snapStoreChunkSize is the granularity at which the storage's zeros are left out.
const snapStoreChunkSize = 64 << 10

// avpSnapshot is the state of the devices attachDevices gave the kexts.
func (k *kextHost) avpSnapshot() (*avpSnap, error) {
	s := &avpSnap{}
	var store *utilStore
	for _, r := range k.devices {
		switch d := r.dev.(type) {
		case *avpUtilStorage:
			store = d.store
			s.UtilStorage = [3]uint32{d.version, d.status, d.done}
		case *avpRTC:
			s.RTCMask = d.mask
		case *pl031:
			s.PL031 = [2]uint32{d.control, d.interrupt}
		case *avpAES:
			s.AES = &aesSnap{
				Status: d.status, IntStatus: d.intStatus, IntEnable: d.intEnable, Watermarks: d.watermarks,
				Flag: d.flag, Disable: d.disable, FIFO: slices.Clone(d.fifo[:]), Rd: d.rd, Wr: d.wr, Level: d.level,
				UID: d.uid, GID0: d.gid0, GID1: d.gid1, DSB: d.dsb, IVs: d.ivs, IRQ: d.irq, Line: d.line,
			}
			for i, slot := range d.slots {
				s.AES.Slots[i] = aesSlotSnap{Key: slices.Clone(slot.key), Encrypt: slot.encrypt, Mode: slot.mode, Fn: slot.fn}
			}
		}
	}
	if store == nil {
		return nil, fmt.Errorf("cannot snapshot a virtual platform's devices without its storage")
	}
	if k.pcie != nil && k.pcie.disk != nil {
		// limit(snapshot): a machine that was given a disk (--disk) is not snapshotted: the image is the user's own file, which a snapshot neither holds nor can put back as it was
		return nil, fmt.Errorf("cannot snapshot a machine that was given a disk")
	}
	if k.pcie != nil && k.pcie.sound != nil {
		for _, st := range k.pcie.sound.streams {
			if st.state == soundRunning || len(st.queue) != 0 {
				// limit(snapshot): a machine that plays or records sound is not snapshotted while it does
				return nil, fmt.Errorf("cannot snapshot a machine while its sound device has buffers or runs")
			}
		}
	}
	s.StoreSize, s.StoreFile = store.size, store.file != nil
	zero := make([]byte, snapStoreChunkSize)
	for off := uint64(0); off < store.size; off += snapStoreChunkSize {
		b := make([]byte, min(snapStoreChunkSize, store.size-off))
		if err := store.readAt(b, off); err != nil {
			return nil, fmt.Errorf("reading the device's storage at %#x: %w", off, err)
		}
		if !bytes.Equal(b, zero[:len(b)]) {
			s.StoreChunks = append(s.StoreChunks, snapStoreChunk{Off: off, Data: b})
		}
	}
	if g := k.gic; g != nil {
		s.GIC = &gicSnap{
			Ctlr: g.ctlr, MSIFrame: g.msiFrame, PMR: g.pmr, BPR0: g.bpr0, BPR1: g.bpr1, ICCCtlr: g.iccCtlr,
			Grpen0: g.grpen0, Grpen1: g.grpen1, Running: slices.Clone(g.running), RunningIDs: slices.Clone(g.runningIDs),
		}
		for _, l := range g.lines {
			s.GIC.Lines = append(s.GIC.Lines, gicLineSnap{l.group, l.enabled, l.edge, l.level, l.latched, l.active, l.priority})
		}
	}
	if h := k.pcie; h != nil {
		for _, key := range slices.Sorted(maps.Keys(h.funcs)) {
			f := h.funcs[key]
			fs := pciFunctionSnap{Key: key, Cfg: slices.Clone(f.cfg[:])}
			for i, b := range f.bars {
				fs.Mapped[i] = b.mapped
				if v, ok := b.dev.(*virtioPCI); ok {
					fs.Virtio = &virtioSnap{
						DeviceFeatures: v.deviceFeatures, DriverFeatures: v.driverFeatures,
						DeviceFeatureSel: v.deviceFeatureSel, DriverSel: v.driverSel, ConfigVector: v.configVector,
						Status: v.status, ISR: v.isr, QueueSel: v.queueSel, Config: slices.Clone(v.config),
					}
					for _, q := range v.queues {
						fs.Virtio.Queues = append(fs.Virtio.Queues, virtqueueSnap{q.enabled, q.size, q.vector, q.desc, q.driver, q.device, q.lastAvail, q.usedIdx})
					}
					if v.blk != nil {
						fs.Virtio.Punch, fs.Virtio.Role = v.blk.punch, v.blk.role
					}
					if v.hid != nil {
						fs.Virtio.HIDAttached, fs.Virtio.HIDPending = v.hid.attached, slices.Clone(v.hid.pending)
					}
					if v.sound != nil {
						for _, st := range v.sound.streams {
							fs.Virtio.SoundStreams = append(fs.Virtio.SoundStreams, soundStreamSnap{st.state, st.period, st.second})
						}
					}
				}
			}
			if f.msix != nil {
				fs.MSIXTable = slices.Clone(f.msix.table)
			}
			s.PCI = append(s.PCI, fs)
		}
	}
	return s, nil
}

// restoreAVP gives the kext host the devices of the snapshot: made as attachDevices makes them,
// over storage that holds what it held, and then holding what each did. The storage is the run's
// own copy, a file that is gone once the run is (a snapshot's run keeps nothing in it).
func (k *kextHost) restoreAVP(s *avpSnap) error {
	store := &utilStore{size: s.StoreSize, head: utilStoreHeader}
	if s.StoreFile {
		f, err := os.CreateTemp("", "ipswrun-snap-storage-*")
		if err != nil {
			return err
		}
		os.Remove(f.Name())
		if err := f.Truncate(int64(utilStoreHeader + s.StoreSize)); err != nil {
			f.Close()
			return err
		}
		store.file = f
	} else {
		store.mem = make([]byte, s.StoreSize)
	}
	for _, c := range s.StoreChunks {
		if err := store.writeAt(c.Data, c.Off); err != nil {
			return fmt.Errorf("restoring the device's storage at %#x: %w", c.Off, err)
		}
	}
	k.m.utilStore = store
	k.devices = nil
	k.attachDevices()
	if (s.GIC != nil) != (k.gic != nil) || (s.PCI != nil) != (k.pcie != nil) {
		return fmt.Errorf("the snapshot's virtual platform is not the one %s has", k.m.cfg.OS["model"])
	}
	for _, r := range k.devices {
		switch d := r.dev.(type) {
		case *avpUtilStorage:
			d.version, d.status, d.done = s.UtilStorage[0], s.UtilStorage[1], s.UtilStorage[2]
		case *avpRTC:
			d.mask = s.RTCMask
		case *pl031:
			d.control, d.interrupt = s.PL031[0], s.PL031[1]
		case *avpAES:
			a := s.AES
			if a == nil {
				return fmt.Errorf("the snapshot has no AES engine, which %s has", k.m.cfg.OS["model"])
			}
			d.status, d.intStatus, d.intEnable, d.watermarks = a.Status, a.IntStatus, a.IntEnable, a.Watermarks
			d.flag, d.disable, d.rd, d.wr, d.level = a.Flag, a.Disable, a.Rd, a.Wr, a.Level
			copy(d.fifo[:], a.FIFO)
			d.uid, d.gid0, d.gid1, d.dsb, d.ivs, d.irq, d.line = a.UID, a.GID0, a.GID1, a.DSB, a.IVs, a.IRQ, a.Line
			for i, slot := range a.Slots {
				d.slots[i] = avpAESSlot{key: slices.Clone(slot.Key), encrypt: slot.Encrypt, mode: slot.Mode, fn: slot.Fn}
			}
		}
	}
	if g, gs := k.gic, s.GIC; g != nil {
		if len(gs.Lines) != len(g.lines) {
			return fmt.Errorf("the snapshot's GIC has %d lines, not %d", len(gs.Lines), len(g.lines))
		}
		g.ctlr, g.msiFrame, g.pmr, g.bpr0, g.bpr1, g.iccCtlr = gs.Ctlr, gs.MSIFrame, gs.PMR, gs.BPR0, gs.BPR1, gs.ICCCtlr
		g.grpen0, g.grpen1, g.running, g.runningIDs = gs.Grpen0, gs.Grpen1, slices.Clone(gs.Running), slices.Clone(gs.RunningIDs)
		for i, l := range gs.Lines {
			g.lines[i] = gicLine{l.Group, l.Enabled, l.Edge, l.Level, l.Latched, l.Active, l.Priority}
		}
	}
	if h := k.pcie; h != nil {
		if h.net != nil && !slices.ContainsFunc(s.PCI, func(f pciFunctionSnap) bool { return f.Key == virtioNetDevice<<3 }) {
			// No machine with the card is snapshotted (snapshot.go), and one cannot be given it once started.
			// limit(snapshot): a snapshot of a virtual Mac whose kernel's drivers had started is not restored with --network, as it has no network card
			return fmt.Errorf("the snapshot is of a machine with no network card, which a %s run with --network has: run it without --network", k.m.cfg.OS["model"])
		}
		if len(s.PCI) != len(h.funcs) {
			return fmt.Errorf("the snapshot's PCIe has %d functions, not %d", len(s.PCI), len(h.funcs))
		}
		for _, fs := range s.PCI {
			f := h.funcs[fs.Key]
			if f == nil {
				return fmt.Errorf("the snapshot's PCIe has a function %#x the bus does not", fs.Key)
			}
			copy(f.cfg[:], fs.Cfg)
			for i := range f.bars {
				f.bars[i].mapped = fs.Mapped[i]
				v, ok := f.bars[i].dev.(*virtioPCI)
				if !ok {
					continue
				}
				vs := fs.Virtio
				if vs == nil || len(vs.Queues) != len(v.queues) {
					return fmt.Errorf("the snapshot's %s is not the bus's", f.name)
				}
				v.deviceFeatures, v.driverFeatures = vs.DeviceFeatures, vs.DriverFeatures
				v.deviceFeatureSel, v.driverSel, v.configVector = vs.DeviceFeatureSel, vs.DriverSel, vs.ConfigVector
				v.status, v.isr, v.queueSel, v.config = vs.Status, vs.ISR, vs.QueueSel, slices.Clone(vs.Config)
				for j, q := range vs.Queues {
					v.queues[j] = virtqueue{q.Enabled, q.Size, q.Vector, q.Desc, q.Driver, q.Device, q.LastAvail, q.UsedIdx}
				}
				if v.blk != nil {
					if vs.Punch && !v.blk.punch {
						return fmt.Errorf("the snapshot's %s punched holes in its storage, which this host's cannot", f.name)
					}
					v.blk.role = vs.Role
				}
				if v.hid != nil {
					v.hid.attached, v.hid.pending = vs.HIDAttached, slices.Clone(vs.HIDPending)
				}
				if v.sound != nil {
					if len(vs.SoundStreams) != soundStreams {
						return fmt.Errorf("the snapshot's %s is not the bus's", f.name)
					}
					for j, st := range vs.SoundStreams {
						v.sound.streams[j] = soundStream{state: st.State, period: st.Period, second: st.Second}
					}
				}
			}
			if f.msix != nil {
				copy(f.msix.table, fs.MSIXTable)
			}
		}
	}
	return nil
}
