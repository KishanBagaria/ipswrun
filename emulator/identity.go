package emulator

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Identity is what makes a device itself and no other, which no restore image has: its serial
// number, its main logic board's serial number, its chip's unique ID (ECID), the UUID of the
// group of volumes it was installed on and the hash of the manifest it starts by. A run is given one only when asked (Run.Identity), and
// then it is made up, as no real device's are known here, and kept with the data volume, so the
// machine is the same device from run to run.
type Identity struct {
	Serial      string // 10 letters and digits, as an Apple silicon Mac's is
	BoardSerial string // 17, as an Apple silicon Mac's main logic board's is
	ECID        uint64 // of 53 bits, as an Apple silicon Mac's is
	BootUUID    string // /chosen's boot-uuid: a Mac's APFS volume group's, in capitals (measured)
	// MACs are its network addresses, by the name of the property of /chosen the boot loader
	// puts each in (mac-address-wifi0), as many as a device of its kind has (macForm).
	MACs map[string][]byte
	// CardMAC is a virtual Mac's network card's address, which its VM's configuration gives it
	// (not one of /chosen's), kept once the machine is given the card (keepCardMAC).
	CardMAC []byte
	// PrebootUUID is its Preboot volume's, and Formatted when its volumes were made (Unix
	// nanoseconds), for the volumes added to the restore image's disk (the data volume's UUID
	// is BootUUID, which a Mac's group of volumes takes from it: measured on macOS 27.3).
	PrebootUUID string
	Formatted   int64
	// BootManifest is /chosen's boot-manifest-hash: the SHA-384 of the Image4 manifest the device
	// was started by, which Apple signs for that device alone.
	BootManifest []byte
}

// identityFile is where in the data volume's directory its identity is kept.
const identityFile = "identity"

// serialLetters are those an identity's serial numbers are made of: the digits and the capital
// letters but for I and O, which Apple's serial numbers leave out.
const serialLetters = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// DataIdentity is the identity kept in a data volume's directory, made and kept there first if
// there is none.
// The device is of the model named; an identity kept before network addresses were has them
// made and kept with it.
func DataIdentity(dir, model string) (Identity, error) {
	path := filepath.Join(dir, identityFile)
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		id, err := newIdentity()
		if err != nil {
			return Identity{}, err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Identity{}, err
		}
		text := fmt.Sprintf("serial-number %s\nmlb-serial-number %s\nunique-chip-id %#x\nboot-uuid %s\n", id.Serial, id.BoardSerial, id.ECID, id.BootUUID)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return Identity{}, err
		}
		if err := keepMACs(path, &id, model); err != nil {
			return Identity{}, err
		}
		return id, keepInstalled(path, &id)
	}
	if err != nil {
		return Identity{}, err
	}
	id := Identity{MACs: map[string][]byte{}}
	for line := range strings.Lines(string(text)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.HasPrefix(key, "mac-address-") {
			mac, err := hex.DecodeString(strings.ReplaceAll(value, ":", ""))
			if err != nil || len(mac) != 6 {
				return Identity{}, fmt.Errorf("%s: %s: not a network address", path, key)
			}
			id.MACs[key] = mac
			continue
		}
		switch key {
		case cardMACKey:
			if id.CardMAC, err = hex.DecodeString(strings.ReplaceAll(value, ":", "")); err != nil || len(id.CardMAC) != 6 {
				return Identity{}, fmt.Errorf("%s: %s: not a network address", path, key)
			}
		case "serial-number":
			id.Serial = value
		case "mlb-serial-number":
			id.BoardSerial = value
		case "boot-uuid":
			id.BootUUID = value
		case "preboot-uuid":
			if parseUUID(value) == nil {
				return Identity{}, fmt.Errorf("%s: preboot-uuid: not a UUID", path)
			}
			id.PrebootUUID = value
		case "boot-manifest-hash":
			if id.BootManifest, err = hex.DecodeString(value); err != nil || len(id.BootManifest) != sha512.Size384 {
				return Identity{}, fmt.Errorf("%s: boot-manifest-hash: not a SHA-384", path)
			}
		case "volumes-formatted":
			ns, err := strconv.ParseInt(value, 10, 64)
			if err != nil || ns <= 0 {
				return Identity{}, fmt.Errorf("%s: volumes-formatted: not a time in nanoseconds", path)
			}
			id.Formatted = ns
		case "unique-chip-id":
			if id.ECID, err = strconv.ParseUint(value, 0, 64); err != nil {
				return Identity{}, fmt.Errorf("%s: unique-chip-id: %v", path, err)
			}
		}
	}
	if len(id.Serial) == 0 || len(id.Serial) > 31 || len(id.BoardSerial) == 0 || len(id.BoardSerial) > 31 || id.ECID == 0 || parseUUID(id.BootUUID) == nil {
		return Identity{}, fmt.Errorf("%s: a serial-number, an mlb-serial-number (each at most 31 letters), a unique-chip-id and a boot-uuid are wanted", path)
	}
	if err := keepMACs(path, &id, model); err != nil {
		return Identity{}, err
	}
	return id, keepInstalled(path, &id)
}

// cardMACKey is the line of the identity kept that holds its network card's address.
const cardMACKey = "network-card-address"

// keepCardMAC gives the identity kept in the data volume's directory its network card's
// address, made up as Virtualization makes one (newLocalMAC), if it has none, and keeps it there.
func keepCardMAC(dir string, id *Identity) error {
	if id.CardMAC != nil {
		return nil
	}
	mac := newLocalMAC()
	f, err := os.OpenFile(filepath.Join(dir, identityFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "%s %02x:%02x:%02x:%02x:%02x:%02x\n", cardMACKey, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]); err != nil {
		f.Close()
		return err
	}
	id.CardMAC = mac
	return f.Close()
}

// keepInstalled gives the identity kept at path what installing a system makes, if it has none,
// and keeps it there: a Preboot volume's UUID, the time its volumes were made and the hash of the
// manifest it starts by.
func keepInstalled(path string, id *Identity) error {
	var lines string
	if id.PrebootUUID == "" {
		u, err := newUUID()
		if err != nil {
			return err
		}
		id.PrebootUUID = u
		lines += "preboot-uuid " + u + "\n"
	}
	if id.Formatted == 0 {
		id.Formatted = time.Now().UnixNano()
		lines += fmt.Sprintf("volumes-formatted %d\n", id.Formatted)
	}
	if id.BootManifest == nil {
		hash := make([]byte, sha512.Size384)
		if _, err := rand.Read(hash); err != nil {
			return err
		}
		id.BootManifest = hash
		lines += fmt.Sprintf("boot-manifest-hash %x\n", hash)
	}
	if lines == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(lines); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// keepMACs gives the identity kept at path the network addresses a device of the model has, if
// it has none, and keeps them with it.
func keepMACs(path string, id *Identity, model string) error {
	if len(id.MACs) > 0 {
		return nil
	}
	macs, err := newMACs(model)
	if err != nil || len(macs) == 0 {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	names := slices.Sorted(maps.Keys(macs))
	for _, name := range names {
		mac := macs[name]
		if _, err := fmt.Fprintf(f, "%s %02x:%02x:%02x:%02x:%02x:%02x\n", name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]); err != nil {
			f.Close()
			return err
		}
	}
	id.MACs = macs
	return f.Close()
}

// newMACs makes up the network addresses a device of the model has, each in the form a real
// one's takes. A virtual Mac's boot loader gives it four in a row, ethernet0's first, then
// ethernet1's, wifi0's and bluetooth0's, of a locally administered address (measured in a
// Virtualization.framework VM, macOS 27.2). A Mac's are its Wi-Fi's and its Bluetooth's, each
// under one of Apple's own prefixes, not in a row (measured on a Mac15,9, macOS 27.2.1).
// limit(unmeasured): a virtual Mac's first address is taken to end in two zero bits, as the one measured did; only one VM was measured.
// limit(unmeasured): an iPhone's or iPad's addresses are taken to be a Mac's: its Wi-Fi's and Bluetooth's, of Apple's, not measured on a device; a Mac with Ethernet (a Mac mini) is not given an Ethernet address, not measured.
func newMACs(model string) (map[string][]byte, error) {
	random := func() ([]byte, error) {
		b := make([]byte, 6)
		_, err := rand.Read(b)
		return b, err
	}
	if strings.HasPrefix(model, "VirtualMac") {
		base, err := random()
		if err != nil {
			return nil, err
		}
		base[0] = base[0]&^1 | 2 // one address, not a group's; locally administered
		base[5] &^= 3
		macs := map[string][]byte{}
		for i, name := range []string{"mac-address-ethernet0", "mac-address-ethernet1", "mac-address-wifi0", "mac-address-bluetooth0"} {
			mac := slices.Clone(base)
			mac[5] += byte(i)
			macs[name] = mac
		}
		return macs, nil
	}
	macs := map[string][]byte{}
	for _, name := range []string{"mac-address-wifi0", "mac-address-bluetooth0"} {
		mac, err := random()
		if err != nil {
			return nil, err
		}
		copy(mac, []byte{0x60, 0x3e, 0x5f}) // one of Apple's prefixes (as measured on a Mac15,9)
		macs[name] = mac
	}
	return macs, nil
}

func newIdentity() (Identity, error) {
	letters := func(n int) (string, error) {
		b := make([]byte, n)
		for i := range b {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(serialLetters))))
			if err != nil {
				return "", err
			}
			b[i] = serialLetters[k.Int64()]
		}
		return string(b), nil
	}
	serial, err := letters(10)
	if err != nil {
		return Identity{}, err
	}
	board, err := letters(17)
	if err != nil {
		return Identity{}, err
	}
	ecid, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 52))
	if err != nil {
		return Identity{}, err
	}
	boot, err := newUUID()
	if err != nil {
		return Identity{}, err
	}
	return Identity{Serial: serial, BoardSerial: board, ECID: 1<<52 | ecid.Uint64(), BootUUID: boot}, nil
}

// newUUID is a random UUID (version 4), as APFS makes a volume's.
func newUUID() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0F | 0x40
	u[8] = u[8]&0x3F | 0x80
	return uuidText(u[:]), nil
}

// uuidText is a UUID as the kernel writes one: in capitals, with dashes.
func uuidText(u []byte) string {
	return fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// parseUUID reads a UUID as uuid_parse does (either case, with dashes), or nil.
func parseUUID(s string) []byte {
	s = strings.TrimRight(s, "\x00")
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil {
		return nil
	}
	return b
}

// identityValues are what the boot loader puts in the device's own properties from its
// identity: its serial numbers, 32 bytes each padded with zeros, as a Mac's are (measured).
func (m *Machine) identityValues() map[string][]byte {
	id := m.cfg.Identity
	if id == nil {
		return nil
	}
	padded := func(s string) []byte {
		b := make([]byte, 32)
		copy(b, s)
		return b
	}
	return map[string][]byte{"serial-number": padded(id.Serial), "mlb-serial-number": padded(id.BoardSerial)}
}

// chooseIdentity puts in /chosen what the boot loader adds there of the device's identity: the
// UUID of the volumes it started from (boot-uuid), 37 bytes with the zero that ends it, and the
// hash of the manifest it started by (boot-manifest-hash) where the device's are SHA-384s
// (crypto-hash-method), both measured on a Mac. Image4's driver does not start without the hash.
func (m *Machine) chooseIdentity(device *ioEntry) {
	id, chosen := m.cfg.Identity, device.child("chosen")
	if id == nil || chosen == nil {
		return
	}
	add := func(name string, value []byte) {
		if _, ok := property(chosen.properties, name); !ok {
			chosen.setBootProperty(name, value, true)
		}
	}
	add("boot-uuid", append([]byte(id.BootUUID), 0))
	if method, _ := property(chosen.properties, "crypto-hash-method"); string(bytes.TrimRight(method, "\x00")) == "sha2-384" && id.BootManifest != nil {
		add("boot-manifest-hash", id.BootManifest)
	}
}

// platformProperties are those the kernel gives the device from its tree (xnu's
// IOPlatformExpert.cpp): its serial number as a string, from serial-number, and its UUID, made
// on Apple silicon from /chosen's unique-chip-id and chip-id (a name-based UUID of SHA-1 under a
// namespace of the kernel's), which a Mac's IOPlatformUUID is (measured).
func platformProperties(device *ioEntry) []ioProperty {
	var out []ioProperty
	if serial, ok := property(device.properties, "serial-number"); ok {
		s, _, _ := strings.Cut(string(serial), "\x00")
		out = append(out, ioProperty{name: "IOPlatformSerialNumber", value: []byte(s), text: true})
	}
	for _, chosen := range device.children {
		if chosen.name != "chosen" {
			continue
		}
		ecid, ok1 := property(chosen.properties, "unique-chip-id")
		chip, ok2 := property(chosen.properties, "chip-id")
		if !ok1 || !ok2 || len(ecid) != 8 || len(chip) != 4 {
			break
		}
		space := []byte{0xA6, 0xDD, 0x4C, 0xCB, 0xB5, 0xE8, 0x4A, 0xF5, 0xAC, 0xDD, 0xB6, 0xDC, 0x6A, 0x05, 0x42, 0xB8}
		sum := sha1.Sum(append(append(space, ecid...), chip...))
		sum[6] = sum[6]&0x0F | 0x50
		sum[8] = sum[8]&0x3F | 0x80
		out = append(out, ioProperty{name: "IOPlatformUUID", value: []byte(uuidText(sum[:16])), text: true})
	}
	return out
}
