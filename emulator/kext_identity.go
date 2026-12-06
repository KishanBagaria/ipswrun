package emulator

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
)

// The kernel keeps, besides a Mac's serial numbers and UUIDs, each of five of them encoded by a
// function of its own, and gives them to who asks the root of the power plane (IORootParent,
// IOPower:/) by five names; nothing lists them. Apple's own code that checks a Mac is itself
// compares them with what they encode. Which names, in what order, and from what each is made is
// read from the kernel of macOS 27.2.1 (its IORootParent::copyProperty and the function that
// fills what it reads), and the values were measured on a Mac of that release:
//
//	Fyp98tpgj     IOPlatformUUID, the 16 bytes it is
//	Gq3489ugfi    IOPlatformSerialNumber, its letters
//	kbjfrfpoJU    /chosen's boot-uuid, the 16 bytes it is
//	oycqAZloTNDm  the last 6 bytes of the SHA-256 of /chosen's unique-chip-id
//	abKPld1EcMni  the device's mlb-serial-number, without the zeros it is padded with
//
// Each is 17 bytes. The function that encodes them is run as the release's kernel has it.
var identityKeys = []string{"Fyp98tpgj", "Gq3489ugfi", "kbjfrfpoJU", "oycqAZloTNDm", "abKPld1EcMni"}

const identityEncodedLen = 17

// identityEncoder is the kernel's function that encodes them, found by what it is to the one that
// fills them in: of the kernel's functions, the one that names IOPlatformUUID, unique-chip-id,
// boot-uuid and mlb-serial-number, and of what that one calls, the function that is told every
// time where to put what it makes (x2, in the caller's frame) and nothing else is. Both are among
// the code the kernel keeps for linking kexts at boot (__KLD), which is looked in as all its code
// is.
func (k *kextHost) identityEncoder() (uint64, error) {
	if k.kcFile == nil {
		return 0, fmt.Errorf("the kernelcache is not kept")
	}
	kern, err := k.kcFile.GetFileSetFileByName("com.apple.kernel")
	if err != nil {
		return 0, err
	}
	type span struct {
		addr uint64 // as the kernel has it, not where it is here
		data []byte
	}
	var strs, code []span
	for _, seg := range kern.Segments() {
		for _, sec := range kern.Sections {
			if sec.Seg != seg.Name || sec.Size == 0 || uint64(sec.Offset)+sec.Size > uint64(len(k.kc)) {
				continue
			}
			sp := span{sec.Addr, k.kc[sec.Offset : uint64(sec.Offset)+sec.Size]}
			switch {
			case strings.HasSuffix(sec.Name, "cstring"):
				strs = append(strs, sp)
			case seg.Prot&4 != 0 && sec.Flags&0x80000000 != 0: // S_ATTR_PURE_INSTRUCTIONS
				code = append(code, sp)
			}
		}
	}
	str := func(a uint64) string {
		for _, sp := range strs {
			if a >= sp.addr && a < sp.addr+uint64(len(sp.data)) {
				if s, _, ok := bytes.Cut(sp.data[a-sp.addr:], []byte{0}); ok {
					return string(s)
				}
			}
		}
		return ""
	}
	names := []string{"IOPlatformUUID", "unique-chip-id", "boot-uuid", "mlb-serial-number"}
	// Which of the names each function names, by the function's first instruction (PACIBSP).
	named := map[uint64]map[string]bool{}
	where := map[uint64]span{}
	for _, sp := range code {
		var regs [32]uint64
		entry := uint64(0)
		for off := 0; off+4 <= len(sp.data); off += 4 {
			w := le.Uint32(sp.data[off:])
			pc := sp.addr + uint64(off)
			rd := w & 0x1F
			switch {
			case w == 0xD503237F: // PACIBSP
				entry = pc
			case w&0x9F000000 == 0x90000000: // ADRP
				imm := int64((uint64(w>>5&0x7FFFF)<<2)|uint64(w>>29&3)) << 43 >> 43
				regs[rd] = pc&^0xFFF + uint64(imm<<12)
			case w&0xFFC00000 == 0x91000000: // ADD imm12
				regs[rd] = regs[w>>5&0x1F] + uint64(w>>10&0xFFF)
				if s := str(regs[rd]); entry != 0 && slices.Contains(names, s) {
					if named[entry] == nil {
						named[entry] = map[string]bool{}
						where[entry] = sp
					}
					named[entry][s] = true
				}
			}
		}
	}
	var fillers []uint64
	for fn, n := range named {
		if len(n) == len(names) {
			fillers = append(fillers, fn)
		}
	}
	if len(fillers) != 1 {
		return 0, fmt.Errorf("%d functions of the kernel name %s, where one was looked for", len(fillers), strings.Join(names, ", "))
	}
	// Each function the filler calls, and whether each call tells it x2 = x29 - n just before.
	fn, sp := fillers[0], where[fillers[0]]
	calls := map[uint64][]bool{}
	for pc := fn + 4; pc+4 <= sp.addr+uint64(len(sp.data)); pc += 4 {
		w := le.Uint32(sp.data[pc-sp.addr:])
		if w == 0xD503237F { // the next function's
			break
		}
		if w>>26 != 0x25 { // BL
			continue
		}
		told := false
		for back := uint64(1); back <= 4 && pc-back*4 >= fn; back++ {
			if le.Uint32(sp.data[pc-back*4-sp.addr:])&0xFFC003FF == 0xD10003A2 { // SUB X2, X29, #imm
				told = true
			}
		}
		dst := uint64(int64(pc) + int64(int32(w&0x03FFFFFF)<<6>>6)*4)
		calls[dst] = append(calls[dst], told)
	}
	var found []uint64
	for dst, told := range calls {
		if !slices.Contains(told, false) {
			found = append(found, dst)
		}
	}
	if len(found) != 1 {
		return 0, fmt.Errorf("%d functions are called by the kernel's at %#x with where to put what they make, where one was looked for", len(found), fn)
	}
	return k.toEL0(found[0]), nil
}

// identityEncoded are the five values, each encoded as the release's kernel does, in the order
// the kernel keeps them; one whose source the device does not have is 17 zeros, as the kernel
// leaves it. Nil when the device has no IOPlatformUUID, which the kernel waits for before it
// makes any.
func (m *Machine) identityEncoded(p *Process) ([]byte, error) {
	if m.identityBlob != nil {
		return m.identityBlob, nil
	}
	device := m.device()
	if device == nil {
		return nil, nil
	}
	platformUUID, ok := property(device.properties, "IOPlatformUUID")
	if !ok {
		return nil, nil
	}
	var chosen *ioEntry
	for _, c := range device.children {
		if c.name == "chosen" {
			chosen = c
		}
	}
	sources := make([][]byte, len(identityKeys))
	sources[0] = parseUUID(string(platformUUID))
	if serial, ok := property(device.properties, "IOPlatformSerialNumber"); ok && len(serial) > 0 {
		sources[1] = serial
	}
	if chosen != nil {
		if boot, ok := property(chosen.properties, "boot-uuid"); ok {
			sources[2] = parseUUID(string(boot))
		}
		if ecid, ok := property(chosen.properties, "unique-chip-id"); ok {
			sum := sha256.Sum256(ecid)
			sources[3] = sum[len(sum)-6:]
		}
	}
	if mlb, ok := property(device.properties, "mlb-serial-number"); ok {
		for len(mlb) > 0 && mlb[len(mlb)-1] == 0 {
			mlb = mlb[:len(mlb)-1]
		}
		if len(mlb) > 0 {
			sources[4] = mlb
		}
	}
	k := m.ensureKext(p)
	if k == nil {
		return nil, fmt.Errorf("the release has no kernelcache to encode them with")
	}
	encoder, err := k.identityEncoder()
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 0, len(identityKeys)*identityEncodedLen)
	for _, source := range sources {
		out := make([]byte, identityEncodedLen)
		if source != nil {
			in := k.mallocZero(uint64(len(source)))
			k.write(in, source)
			to := k.mallocZero(identityEncodedLen)
			k.call(encoder, in, uint64(len(source)), to)
			out = k.read(to, identityEncodedLen)
		}
		blob = append(blob, out...)
	}
	m.identityBlob = blob
	return blob, nil
}

// powerPlaneRoot is the root of the plane of power (IOPower:/, of class IORootParent), which a
// program asks by path for the five encoded values of the device's identity and for nothing else
// that was seen. Anything else asked of it stops the run.
type powerPlaneRoot struct{}

const powerPlaneRootPath = "IOPower:/"

// powerPlaneRootClasses are what it is, from the kernel's source: a service, so an entry of the
// registry and an object.
var powerPlaneRootClasses = []string{"IORootParent", "IOService", "IORegistryEntry", "OSObject"}

func (powerPlaneRoot) released() {}

// found is a reply that hands over a right to it, the same port each time.
func (powerPlaneRoot) found(p *Process) migReply {
	if p.m.ioPowerRoot == nil || p.m.ioPowerRoot.dead {
		p.m.ioPowerRoot = &port{m: p.m, object: powerPlaneRoot{}}
	}
	return migPort(p.sendRight(p.m.ioPowerRoot))
}

// identityValue is one of the five, or false when it is not one of them or the kernel has none.
func (p *Process) identityValue(name string) ([]byte, bool, bool) {
	i := slices.Index(identityKeys, name)
	if i < 0 {
		return nil, false, false
	}
	blob, err := p.m.identityEncoded(p)
	if err != nil {
		p.unimplemented("the device's encoded identity, which the release's kernel makes: "+err.Error(), nil)
		return nil, true, false
	}
	if blob == nil {
		return nil, true, false
	}
	return blob[i*identityEncodedLen : (i+1)*identityEncodedLen], true, true
}

func (powerPlaneRoot) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2800: // io_object_get_class
		return migName(powerPlaneRootClasses[0]), true
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return migData(le32(uint32(truth(slices.Contains(powerPlaneRootClasses, class))))), true
	case 2812: // io_registry_entry_get_property_bytes
		name := r.name()
		room := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		value, known, ok := p.identityValue(name)
		if !known {
			p.unimplemented("I/O Registry property "+name+" of the root of the power plane", nil)
			return migCode(ioReturnNoResources), true
		}
		if !ok {
			return migCode(ioReturnNoResources), true
		}
		return migPropertyBytes(value, room), true
	case 2889: // io_registry_entry_get_property_bin_buf
		_, name := r.name(), r.name()
		options := r.u32()
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if options&1 != 0 { // kIORegistryIterateRecursively
			p.unimplemented("I/O Registry property "+name+" of the root of the power plane, looked for in other entries too", nil)
			return migReply{}, false
		}
		value, known, ok := p.identityValue(name)
		if !known {
			p.unimplemented("I/O Registry property "+name+" of the root of the power plane", nil)
			return migCode(ioReturnNotFound), true
		}
		if !ok {
			return migCode(ioReturnNotFound), true
		}
		return p.migSerialized(append(le32(ioSerializeMagic), serializeIOVal(value, true)...), buf, room), true
	}
	return migReply{}, false
}
