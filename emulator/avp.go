package emulator

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// A virtual machine's own storage (Virtualization.framework's auxiliary storage): the NVRAM's
// banks, the panic log, and the rest of what its firmware keeps, which the virtual platform's
// driver (AppleVirtualPlatform's util storage) reads and writes as a block device split into
// regions, which /product/util's "regions" lists (each a 32-bit ID, offset and size). On the
// host it is a file kept with the data volume, the device's blocks after a header of 16 KiB
// (measured: the NVRAM's region, at 0xa00000 of the device, at 0xa04000 of the file).

// utilStoreFile is the storage's file in the data directory.
const utilStoreFile = "auxiliary-storage"

// utilStoreHeader is what the file holds before the device's first block.
const utilStoreHeader = 0x4000

// utilStore backs one device with a file, memory or a read-only restore image.
type utilStore struct {
	restore func([]byte, int64) (int, error) // range reads charged to the host clock
	writes  *diskWrites                      // what was written over restore
	file    *os.File
	mem     []byte
	size    uint64 // the device's
	head    uint64 // where the device's first byte is in the file
}

// utilRegion is a region of the storage.
type utilRegion struct{ id, offset, size uint32 }

// utilRegions is what the device's /product/util says of the storage's regions.
func utilRegions(device *ioEntry) []utilRegion {
	if device == nil {
		return nil
	}
	product := device.child("product")
	if product == nil {
		return nil
	}
	util := product.child("util")
	if util == nil {
		return nil
	}
	raw, ok := property(util.loaded, "regions")
	if !ok || len(raw)%12 != 0 {
		return nil
	}
	var out []utilRegion
	for i := 0; i < len(raw); i += 12 {
		out = append(out, utilRegion{le.Uint32(raw[i:]), le.Uint32(raw[i+4:]), le.Uint32(raw[i+8:])})
	}
	return out
}

// child is e's child of that name.
func (e *ioEntry) child(name string) *ioEntry {
	for _, c := range e.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

// utilStorage is the machine's storage, as the device's tree lays it out, opened, or made new:
// its blocks empty but for the NVRAM's first bank, as the boot loader formats it (see freshBank).
func (m *Machine) utilStorage(device *ioEntry) (*utilStore, error) {
	if m.utilStore != nil {
		return m.utilStore, nil
	}
	nv, ok := m.nvramBanks()
	regions := utilRegions(device)
	if !ok || len(regions) == 0 {
		return nil, fmt.Errorf("the device has no storage of its own that is known")
	}
	s := &utilStore{head: utilStoreHeader}
	nvramAt := int64(-1)
	for _, r := range regions {
		s.size = max(s.size, uint64(r.offset)+uint64(r.size))
		if r.id == nv.utilRegion {
			nvramAt = int64(r.offset)
		}
	}
	if nvramAt < 0 {
		return nil, fmt.Errorf("the storage has no region %d, the NVRAM's", nv.utilRegion)
	}
	fresh := func(write func([]byte, int64) error) error {
		return write(nv.freshBank(), nvramAt+int64(nv.current)*int64(nv.size))
	}
	// A data volume over a base (--data-base) starts from the base's storage, as from its files.
	var base *os.File
	if m.cfg.DataBase != "" {
		if f, err := os.Open(filepath.Join(m.cfg.DataBase, utilStoreFile)); err == nil {
			defer f.Close()
			base = f
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("the base's storage: %w", err)
		}
	}
	if dir := m.cfg.Data; dir != "" {
		path := filepath.Join(dir, utilStoreFile)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if os.IsNotExist(err) {
			if f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				err = f.Truncate(int64(utilStoreHeader + s.size))
				if err == nil && base != nil {
					_, err = io.Copy(f, base)
				} else if err == nil {
					err = fresh(func(b []byte, at int64) error { _, err := f.WriteAt(b, utilStoreHeader+at); return err })
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("the machine's storage, %s: %w", path, err)
		}
		s.file = f
	} else if s.mem = make([]byte, s.size); base != nil {
		if _, err := base.ReadAt(s.mem, utilStoreHeader); err != nil && err != io.EOF {
			return nil, fmt.Errorf("the base's storage: %w", err)
		}
	} else {
		fresh(func(b []byte, at int64) error { copy(s.mem[at:], b); return nil })
	}
	m.utilStore = s
	return s, nil
}

func (s *utilStore) readAt(b []byte, at uint64) error {
	if at+uint64(len(b)) > s.size || at+uint64(len(b)) < at {
		return fmt.Errorf("past the storage's end")
	}
	if s.restore != nil {
		n, err := s.restore(b, int64(at))
		if n == len(b) && err == io.EOF {
			err = nil
		}
		if n != len(b) && err == nil {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			err = s.writes.over(b, at)
		}
		return err
	}
	if s.file == nil {
		copy(b, s.mem[at:])
		return nil
	}
	_, err := s.file.ReadAt(b, int64(s.head+at))
	return err
}

func (s *utilStore) writeAt(b []byte, at uint64) error {
	if at+uint64(len(b)) > s.size || at+uint64(len(b)) < at {
		return fmt.Errorf("past the storage's end")
	}
	if s.restore != nil {
		return s.writes.write(b, at, s.readAt)
	}
	if s.file == nil {
		copy(s.mem[at:], b)
		return nil
	}
	_, err := s.file.WriteAt(b, int64(s.head+at))
	return err
}

// sync makes what was written to the storage's file, or its writes' file, last.
func (s *utilStore) sync() error {
	if s.file != nil {
		return hostFullSync(s.file)
	}
	if s.writes != nil && s.writes.file != nil {
		return hostFullSync(s.writes.file)
	}
	return nil
}

// avpUtilStorage is the storage's registers, as AppleVirtualPlatform's driver uses them (Apple's
// SimpleVirtio): a page that begins with the host's interface, the kind of device it is (1, a
// SimpleVirtio device) and at 0x10 a word that says, once nonzero, that the request last given
// is done, and the guest's interface at 0x400, what the guest writes there: the version it
// speaks, its status, and at 8 the physical address of a request to carry out.
// A request is virtio-blk's: descriptors (an address, a length, then a 16-bit field and the
// flags, 1 that another follows, 2 that the device writes the buffer), the first the header
// (the request's type, 0 to read and 1 to write, and the first 512-byte sector), the last the
// status the device gives back (0 done, 1 failed, 2 not a request it carries out).
type avpUtilStorage struct {
	k       *kextHost
	store   *utilStore
	version uint32
	status  uint32
	done    uint32
}

const (
	avpGuestInterface     = 0x400
	avpSimpleVirtioDevice = 1
)

func (d *avpUtilStorage) read(off uint64, size int) uint64 {
	switch off {
	case 0:
		return avpSimpleVirtioDevice
	case 0x10:
		return uint64(d.done)
	case avpGuestInterface:
		return uint64(d.version)
	case avpGuestInterface + 4:
		return uint64(d.status)
	}
	stopKind(StopUnimplemented, "kext the virtual platform's storage: a read of %d bytes of register %#x\n%s", size, off, d.k.backtrace())
	return 0
}

func (d *avpUtilStorage) write(off uint64, size int, v uint64) {
	switch {
	case off == avpGuestInterface && size == 4:
		d.version = uint32(v)
	case off == avpGuestInterface+4 && size == 4:
		d.status = uint32(v)
	case off == avpGuestInterface+8 && size == 8:
		d.done = 0
		d.request(v)
		d.done = 1
	default:
		stopKind(StopUnimplemented, "kext the virtual platform's storage: a write of %d bytes of %#x to register %#x\n%s", size, v, off, d.k.backtrace())
	}
}

// request carries out the request whose descriptors are at phys.
func (d *avpUtilStorage) request(phys uint64) {
	k := d.k
	type desc struct {
		addr  uint64
		len   uint32
		flags uint16
	}
	var descs []desc
	for i := uint64(0); ; i++ {
		raw, err := k.dmaRead(phys+16*i, 16)
		if err != nil || i == 16 {
			stopKind(StopUnimplemented, "kext the virtual platform's storage: a request at %#x that cannot be read\n%s", phys, k.backtrace())
		}
		dd := desc{binary.LittleEndian.Uint64(raw), binary.LittleEndian.Uint32(raw[8:]), binary.LittleEndian.Uint16(raw[14:])}
		descs = append(descs, dd)
		if dd.flags&1 == 0 {
			break
		}
	}
	if len(descs) < 2 || descs[0].len < 16 || descs[len(descs)-1].flags&2 == 0 || descs[len(descs)-1].len < 1 {
		stopKind(StopUnimplemented, "kext the virtual platform's storage: a request at %#x of descriptors %+v\n%s", phys, descs, k.backtrace())
	}
	hdr, _ := k.dmaRead(descs[0].addr, 16)
	kind, sector := binary.LittleEndian.Uint32(hdr), binary.LittleEndian.Uint64(hdr[8:])
	status := byte(0)
	at := sector * 512
	for _, b := range descs[1 : len(descs)-1] {
		buf := make([]byte, b.len)
		var err error
		switch {
		case kind == 0 && b.flags&2 != 0:
			if err = d.store.readAt(buf, at); err == nil {
				err = k.dmaWrite(b.addr, buf)
			}
		case kind == 1 && b.flags&2 == 0:
			if buf, err = k.dmaRead(b.addr, uint64(b.len)); err == nil {
				err = d.store.writeAt(buf, at)
			}
		default:
			status = 2
		}
		if err != nil {
			status = 1
		}
		if status != 0 {
			break
		}
		at += uint64(b.len)
	}
	if err := k.dmaWrite(descs[len(descs)-1].addr, []byte{status}); err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's storage: a request's status at %#x: %v\n%s", descs[len(descs)-1].addr, err, k.backtrace())
	}
}

// avpUtilStorageAt is where each device's storage registers are in physical memory: the
// virtual platform's, at the address its driver maps (AppleVirtualPlatformUtilStorage).
var avpUtilStorageAt = map[string]uint64{"VirtualMac2,1": 0x30010000}

// avpConfigRegisters is the virtual platform's configuration registers that are read by DMA
// (Virtualization's AvpConfigurationRegisters, which the platform expert reads with
// readDMAConfigRegister): one register, to which the guest writes the physical address of a
// request, which the host carries out before the write is done. A request is 24 bytes: a 16-bit
// version (1), the direction (1, the host writes the guest's buffer), a byte the host sets once
// it is done, the 32-bit number of the register, then the buffer's physical address and its
// length. The host answers in its place: version 1, direction 0 and done 1, then an error (an
// errno) or 0, then the length of what it wrote, or of what it would have, had the buffer held
// it (an error of ENOMEM). Measured in Virtualization's VM service (macOS 27.2): register 1 is
// the guest's strong identity, the host's key (what lskdd gives the service, an
// Apple-certified key of the host's own, which only Apple's entitled processes are given); with
// none, as when a VM's configuration does not enable it, the answer is ENOENT, which is the
// host's here.
type avpConfigRegisters struct{ k *kextHost }

const (
	avpConfigRegister       = 0x3ff8 // in its page
	avpConfigStrongIdentity = 1
)

func (d *avpConfigRegisters) read(off uint64, size int) uint64 {
	stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a read of %d bytes of register %#x\n%s", size, off, d.k.backtrace())
	return 0
}

func (d *avpConfigRegisters) write(off uint64, size int, v uint64) {
	k := d.k
	if off != avpConfigRegister || size != 8 {
		stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a write of %d bytes of %#x to register %#x\n%s", size, v, off, k.backtrace())
	}
	req, err := k.dmaRead(v, 24)
	if err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a request at %#x that cannot be read\n%s", v, k.backtrace())
	}
	version, direction, register := le.Uint16(req), req[2], le.Uint32(req[4:])
	const enoent, einval = 2, 22
	var errno uint64
	switch {
	case version != 1:
		stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a request of version %d\n%s", version, k.backtrace())
	case register == avpConfigStrongIdentity && direction != 1:
		errno = einval
	case register == avpConfigStrongIdentity:
		errno = enoent
	default:
		stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a read of register %d\n%s", register, k.backtrace())
	}
	answer := make([]byte, 24)
	copy(answer, []byte{1, 0, 0, 1})
	le.PutUint64(answer[8:], errno)
	if err := k.dmaWrite(v, answer); err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's configuration registers: a request at %#x that cannot be answered\n%s", v, k.backtrace())
	}
}

// avpConfigRegistersAt is where each device's configuration register's page is: the virtual
// platform's, its register at the address its driver writes (AppleVirtualPlatformARMPE).
var avpConfigRegistersAt = map[string]uint64{"VirtualMac2,1": 0x4fc000}

// attachDevices gives the kexts the machine's devices.
func (k *kextHost) attachDevices() {
	model := k.m.cfg.OS["model"]
	at, ok := avpUtilStorageAt[model]
	if !ok || !k.bootsIOKit() {
		return
	}
	store, err := k.m.utilStorage(k.m.device())
	if err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's storage: %v", err)
	}
	k.devices = append(k.devices, kextDeviceRange{name: "util storage", base: at, size: pageSize, dev: &avpUtilStorage{k: k, store: store}})
	if at, ok := avpGICAt[model]; ok {
		k.gic = newAVPGIC(k)
		k.gic.msiFrame = at[2]
		k.devices = append(k.devices,
			kextDeviceRange{name: "GIC distributor", base: at[0], size: gicDistSize, dev: gicDistributor{k.gic}},
			kextDeviceRange{name: "GIC redistributors", base: at[1], size: gicRedistStride * uint64(len(k.gic.affinities)), dev: gicRedistributors{k.gic}})
	}
	if at, ok := avpAESAt[model]; ok {
		aes := newAVPAES(k)
		k.devices = append(k.devices,
			kextDeviceRange{name: "AES engine", base: at[0], size: aesEngineSize, dev: aes},
			kextDeviceRange{name: "AES engine's security register", base: at[1], size: aesEngineSize, dev: avpAESSecurity{aes}})
	}
	k.attachPCIe(model, store)
	k.attachGfx(model)
	k.attachRTCs()
	if at, ok := avpConfigRegistersAt[model]; ok {
		k.devices = append(k.devices, kextDeviceRange{name: "configuration registers", base: at, size: pageSize, dev: &avpConfigRegisters{k: k}})
	}
}
