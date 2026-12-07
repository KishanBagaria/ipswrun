package emulator

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Identity is what makes a device itself and no other, which no restore image has: its serial
// number, its main logic board's serial number, its chip's unique ID (ECID) and the UUID of the
// group of volumes it was installed on. A run is given one only when asked (Run.Identity), and
// then it is made up, as no real device's are known here, and kept with the data volume, so the
// machine is the same device from run to run.
type Identity struct {
	Serial      string // 10 letters and digits, as an Apple silicon Mac's is
	BoardSerial string // 17, as an Apple silicon Mac's main logic board's is
	ECID        uint64 // of 53 bits, as an Apple silicon Mac's is
	BootUUID    string // /chosen's boot-uuid: a Mac's APFS volume group's, in capitals (measured)
}

// identityFile is where in the data volume's directory its identity is kept.
const identityFile = "identity"

// serialLetters are those an identity's serial numbers are made of: the digits and the capital
// letters but for I and O, which Apple's serial numbers leave out.
const serialLetters = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// DataIdentity is the identity kept in a data volume's directory, made and kept there first if
// there is none.
func DataIdentity(dir string) (Identity, error) {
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
		return id, os.WriteFile(path, []byte(text), 0o644)
	}
	if err != nil {
		return Identity{}, err
	}
	var id Identity
	for line := range strings.Lines(string(text)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch key {
		case "serial-number":
			id.Serial = value
		case "mlb-serial-number":
			id.BoardSerial = value
		case "boot-uuid":
			id.BootUUID = value
		case "unique-chip-id":
			if id.ECID, err = strconv.ParseUint(value, 0, 64); err != nil {
				return Identity{}, fmt.Errorf("%s: unique-chip-id: %v", path, err)
			}
		}
	}
	if len(id.Serial) == 0 || len(id.Serial) > 31 || len(id.BoardSerial) == 0 || len(id.BoardSerial) > 31 || id.ECID == 0 || parseUUID(id.BootUUID) == nil {
		return Identity{}, fmt.Errorf("%s: a serial-number, an mlb-serial-number (each at most 31 letters), a unique-chip-id and a boot-uuid are wanted", path)
	}
	return id, nil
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
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return Identity{}, err
	}
	u[6] = u[6]&0x0F | 0x40 // random (version 4), as APFS makes them
	u[8] = u[8]&0x3F | 0x80
	return Identity{Serial: serial, BoardSerial: board, ECID: 1<<52 | ecid.Uint64(), BootUUID: uuidText(u[:])}, nil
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
// UUID of the volumes it started from (boot-uuid), 37 bytes with the zero that ends it (measured).
func (m *Machine) chooseIdentity(device *ioEntry) {
	id := m.cfg.Identity
	if id == nil {
		return
	}
	for _, chosen := range device.children {
		if chosen.name == "chosen" {
			if _, ok := property(chosen.properties, "boot-uuid"); !ok {
				uuid := ioProperty{name: "boot-uuid", value: append([]byte(id.BootUUID), 0)}
				chosen.properties = append(chosen.properties, uuid)
				chosen.loaded = append(chosen.loaded, uuid)
			}
		}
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
