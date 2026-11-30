package emulator

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/blacktop/go-macho"
)

// The kernel's own number (kern.uuid), which is the one its program was built with: read from
// the release's kernelcache, where the kernel is one of the programs kept together. And what the
// kernel says of the extensions it has loaded (kext_request), which is asked of the host's port.

// uuidReading names what kernelUUID makes of a kernelcache, for keeping it between runs.
const (
	uuidReading = "kernel uuid, 1"
	cpuReading  = "kernel cpu, 1"
)

// kernelCPU is the kernel's Mach-O cputype and cpusubtype (8 little-endian bytes), which XNU
// publishes as OSKernelCPUType and OSKernelCPUSubtype on the I/O Registry root (OSKext.cpp).
func kernelCPU(kc []byte) ([]byte, error) {
	f, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	return le32(uint32(f.FileHeader.CPU), uint32(f.FileHeader.SubCPU)), nil
}

// kernelUUID is the number of the kernel in a kernelcache, as its 16 bytes.
func kernelUUID(kc []byte) ([]byte, error) {
	f, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	u := f.UUID()
	if u == nil {
		return nil, errors.New("the kernel in the kernelcache has no number of its own")
	}
	return u.UUID[:], nil
}

// kernelProgram is the kernel in a kernelcache: the program of its name where several are kept
// together, and otherwise the kernelcache itself.
func kernelProgram(kc []byte) (*macho.File, error) {
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return nil, err
	}
	if f.FileHeader.Type == 0xc { // MH_FILESET
		return f.GetFileSetFileByName("com.apple.kernel")
	}
	return f, nil
}

// logStringsReading names what kernelLogStrings makes of a kernelcache.
const logStringsReading = "kernel log strings, 1"

// kernelLogStrings is what the kernel says its messages are written from (OSBundleLogStrings,
// as libkern/c++/OSKext.cpp makes it): a count of three sections of its program, where each is
// from the program's start and how long, and then what the first two hold: __os_log and
// __cstring of __TEXT, and __asan_cstring, which a kernel as released has not. Of a section
// that is not there the kernel says no length, and for where it is, nothing less the address
// its program is at, in 32 bits: which on a running Mac has in it how far the kernel was
// moved as it started, and here is by the address the kernelcache gives, the kernel not moved.
func kernelLogStrings(kc []byte) ([]byte, error) {
	f, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	text := f.Segment("__TEXT")
	if text == nil {
		return nil, errors.New("the kernel in the kernelcache has no __TEXT")
	}
	out := le32(1, 3)
	var held [][]byte
	for _, name := range []string{"__os_log", "__cstring", "__asan_cstring"} {
		sec := f.Section("__TEXT", name)
		if sec == nil {
			out = append(out, le32(uint32(-text.Addr), 0)...)
			continue
		}
		data, err := sec.Data()
		if err != nil {
			return nil, err
		}
		out = append(out, le32(uint32(sec.Addr-text.Addr), uint32(len(data)))...)
		held = append(held, data)
	}
	return append(out, bytes.Join(held, nil)...), nil
}

// kernelUUID is the kernel's number, read from the release's kernelcache once. With no
// kernelcache to read, or none that has it, it is not known.
func (m *Machine) kernelUUID() ([]byte, bool) {
	if m.cfg.KernelReading == nil {
		return nil, false
	}
	if m.uuid == nil && m.uuidErr == nil {
		m.uuid, m.uuidErr = away(m.clock, func() ([]byte, error) { // the host's work, not the guest's time
			return m.cfg.KernelReading(uuidReading, kernelUUID)
		})
		if m.uuidErr == nil && len(m.uuid) != 16 {
			m.uuidErr = fmt.Errorf("a kernel's number of %d bytes", len(m.uuid))
		}
	}
	return m.uuid, m.uuidErr == nil
}

// kernelUUIDText is the number as kern.uuid says it.
func (m *Machine) kernelUUIDText() (string, bool) {
	u, ok := m.kernelUUID()
	if !ok {
		return "", false
	}
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])), true
}

// kernelCPU is the kernel's Mach-O cputype and cpusubtype, read from the release's kernelcache
// once. With no kernelcache to read, or none that parses, it is not known.
func (m *Machine) kernelCPU() (uint32, uint32, bool) {
	if m.cfg.KernelReading == nil {
		return 0, 0, false
	}
	if !m.cpuRead && m.cpuErr == nil {
		raw, err := away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading(cpuReading, kernelCPU)
		})
		if err != nil {
			m.cpuErr = err
		} else if len(raw) != 8 {
			m.cpuErr = fmt.Errorf("a kernel's cpu header of %d bytes", len(raw))
		} else {
			m.cpuType = le.Uint32(raw[0:4])
			m.cpuSubtype = le.Uint32(raw[4:8])
			m.cpuRead = true
		}
	}
	return m.cpuType, m.cpuSubtype, m.cpuRead
}

// kernelLogStrings is that, read from the release's kernelcache once.
func (m *Machine) kernelLogStrings() ([]byte, bool) {
	if m.cfg.KernelReading == nil {
		return nil, false
	}
	if m.logStrings == nil && m.logStringsErr == nil {
		m.logStrings, m.logStringsErr = away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading(logStringsReading, kernelLogStrings)
		})
	}
	return m.logStrings, m.logStringsErr == nil
}

// kextRequest is kext_request of the host's port, which a user may ask too: a question written
// as a property list, answered with one, with what the kernel logged meanwhile (nothing) and
// how it went. Two questions are answered, those logd and its helper ask, and any other is
// not:
//
// Which extensions are loaded, by the number of each one's program. Which of a release's
// extensions a Mac has loaded depends on what that Mac is made of (one had 257 of the 356 its
// kernelcache holds), which nothing here is: so the kernel itself is said, whose number is
// known, and no extension.
//
// What is loaded that has a number, by where it is kept, what its messages are written from,
// and its number: of the kernel's own number, the kernel, as measured (it has no place it is
// kept); of any other, nothing.
//
// The answers are as a Mac writes them, measured of the same questions asked of the kernel
// alone, and what they hold was held against a Mac's own kernelcache.
func (p *Process) kextRequest(body []byte) (migReply, bool) {
	if len(body) < 60 {
		return migReply{}, false
	}
	question := strings.TrimRight(string(p.read(le.Uint64(body[28:]), uint64(le.Uint32(body[40:])))), "\x00")
	const (
		loaded = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleTextUUID</string></array></dict></dict>"
		byUUID = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info By UUID</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleExecutablePath</string><string>OSBundleLogStrings</string><string>OSBundleTextUUID</string></array><key>CFBundleIdentifier</key><array><string>"
		ending = "</string></array></dict></dict>"
	)
	uuid, ok := p.m.kernelUUID()
	text, _ := p.m.kernelUUIDText()
	number := base64.StdEncoding.EncodeToString(uuid)
	var answer string
	switch asked, isByUUID := strings.CutPrefix(question, byUUID); {
	case !ok:
	case question == loaded:
		answer = `<dict ID="0"><key>__kernel__</key><dict ID="1"><key>CFBundleIdentifier</key><string ID="2">__kernel__</string><key>OSBundleTextUUID</key><data ID="3">` + number + "</data></dict></dict>"
	case isByUUID && asked == text+ending:
		strings_, ok := p.m.kernelLogStrings()
		if !ok {
			break
		}
		answer = `<dict ID="0"><key>` + text + `</key><dict ID="1"><key>OSBundleLogStrings</key><data ID="2">` + base64.StdEncoding.EncodeToString(strings_) +
			`</data><key>CFBundleIdentifier</key><string ID="3">__kernel__</string><key>OSBundleTextUUID</key><data ID="4">` + number + "</data></dict></dict>"
	case isByUUID && len(asked) == 36+len(ending) && strings.HasSuffix(asked, ending):
		answer = `<dict ID="0"></dict>`
	case strings.Contains(question, "<key>Kext Request Predicate</key><string>Get Loaded Kext Info</string>") &&
		strings.Contains(question, "<key>CFBundleIdentifier</key><array><string>") &&
		!strings.Contains(question, "<string>__kernel__</string>"):
		// Measured on macOS 27.2.1 (avbdiagnose): querying specific non-kernel bundle IDs
		// when no kexts are loaded returns an empty dict.
		answer = `<dict ID="0"></dict>`
	case strings.Contains(question, "<key>Kext Request Predicate</key><string>Get Kexts in Collection</string>") &&
		strings.Contains(question, "<key>Collection Type</key><string>Auxiliary</string>"):
		// Measured on macOS 27.2.1 (driverkitd): querying Auxiliary collection with no
		// auxiliary kexts loaded returns an empty dict.
		answer = `<dict ID="0"></dict>`
	}
	if answer == "" {
		p.note("  kext_request not answered: %q", question)
		return migReply{}, false
	}
	said, logged := []byte(answer+"\x00"), []byte("<array ID=\"0\"></array>\x00")
	reply := migReply{complex: true, memory: []outOfLine{{at: 24 + 4, data: said}, {at: 24 + 4 + 16, data: logged}}}
	reply.body = append(le32(2), memoryDescriptor(len(said))...)
	reply.body = append(reply.body, memoryDescriptor(len(logged))...)
	reply.body = append(append(reply.body, ndr...), le32(uint32(len(said)), uint32(len(logged)), 0)...)
	return reply, true
}
