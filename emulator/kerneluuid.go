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
	uuidReading   = "kernel uuid, 1"
	cpuReading    = "kernel cpu, 1"
	layoutReading = "kernel layout, 1"
)

// kernelLayout is the kernel's unslid Mach-O load address, total span, and first executable
// segment address/size (24 little-endian bytes: loadAddr u64, loadSize u32, execAddr u64,
// execSize u32), matching XNU OSKext::allocAndInitFakeKext & OSKext::copyInfo (OSKext.cpp).
func kernelLayout(kc []byte) ([]byte, error) {
	f, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	text := f.Segment("__TEXT")
	if text == nil {
		return nil, errors.New("the kernel in the kernelcache has no __TEXT")
	}
	loadAddr := text.Addr
	last := loadAddr
	var execAddr uint64
	var execSize uint32
	for _, seg := range f.Segments() {
		if seg.Memsz == 0 {
			continue
		}
		if seg.Addr >= loadAddr && seg.Addr+seg.Memsz > last {
			last = seg.Addr + seg.Memsz
		}
		if execAddr == 0 && seg.Prot&4 != 0 { // VM_PROT_EXECUTE
			execAddr = seg.Addr
			execSize = uint32(seg.Memsz)
		}
	}
	var loadSize uint32
	if last > loadAddr && last-loadAddr <= 0xffffffff {
		loadSize = uint32(last - loadAddr)
	}
	out := make([]byte, 24)
	le.PutUint64(out[0:8], loadAddr)
	le.PutUint32(out[8:12], loadSize)
	le.PutUint64(out[12:20], execAddr)
	le.PutUint32(out[20:24], execSize)
	return out, nil
}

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
	return imageLogStrings(f)
}

func imageLogStrings(f *macho.File) ([]byte, error) {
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

// kernelLayout is the kernel's unslid load address/size and first executable segment, read from
// the release's kernelcache once.
func (m *Machine) kernelLayout() (loadAddr uint64, loadSize uint32, execAddr uint64, execSize uint32, ok bool) {
	if m.cfg.KernelReading == nil {
		return 0, 0, 0, 0, false
	}
	if m.layout == nil && m.layoutErr == nil {
		m.layout, m.layoutErr = away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading(layoutReading, kernelLayout)
		})
		if m.layoutErr == nil && len(m.layout) != 24 {
			m.layoutErr = fmt.Errorf("a kernel's layout of %d bytes", len(m.layout))
		}
	}
	if m.layoutErr != nil || len(m.layout) != 24 {
		return 0, 0, 0, 0, false
	}
	return le.Uint64(m.layout[0:8]), le.Uint32(m.layout[8:12]), le.Uint64(m.layout[12:20]), le.Uint32(m.layout[20:24]), true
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

// kextRequestLog is what kext_request hands back of the kernel's log for a request with these
// user_log_flags: with none, an empty array, as no array was made to gather into; with some,
// the array of the two it gathered the messages' flags and the messages into
// (OSKext::setUserSpaceLogFilter and clearUserSpaceLogFilter, libkern/c++/OSKext.cpp), which
// here are empty, as the kernel logs nothing. As measured as root on macOS 27.2 of a query of
// the Auxiliary collection with flags 0 and 0xff2 (kernelmanagerd's, which ends itself if
// the array has not the two).
func kextRequestLog(flags uint32) string {
	if flags == 0 {
		return `<array ID="0"></array>`
	}
	return `<array ID="0"><array ID="1"></array><array ID="2"></array></array>`
}

// kextRequest is kext_request of the host's port, which a user may ask too: a question written
// as a property list, answered with one, with what the kernel logged meanwhile (nothing) and
// how it went. OSBundleAllPrelinked includes inactive bundles. The loaded-only
// queries below report the kernel itself.
// limit(divergence): loaded-only kext queries omit active drivers and a UUID lookup only recognizes the kernel.
func (p *Process) kextRequest(body []byte, privileged bool) (migReply, bool) {
	if len(body) < 60 {
		return migReply{}, false
	}
	raw := p.read(le.Uint64(body[28:]), uint64(le.Uint32(body[40:])))
	question := strings.TrimRight(string(raw), "\x00")
	if k := p.kernelHandlesKextRequest(question); k != nil {
		result, said, logged := k.handleKextRequest(p, privileged, le.Uint32(body[52:]), raw)
		p.note("  kext_request %s answered by the kernel: %#x", kextPredicate(question), result)
		return kextRequestReply(said, logged, result), true
	}
	const (
		loaded       = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleTextUUID</string></array></dict></dict>"
		loadedAll    = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array></array></dict></dict>"
		loadedNoArgs = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict></dict></dict>"
		byUUID       = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info By UUID</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleExecutablePath</string><string>OSBundleLogStrings</string><string>OSBundleTextUUID</string></array><key>CFBundleIdentifier</key><array><string>"
		ending       = "</string></array></dict></dict>"
	)
	uuid, ok := p.m.kernelUUID()
	text, _ := p.m.kernelUUIDText()
	number := base64.StdEncoding.EncodeToString(uuid)
	var answer string
	isGetLoaded := strings.Contains(question, "<key>Kext Request Predicate</key><string>Get Loaded Kext Info</string>")
	hasInfoKeys := strings.Contains(question, "<key>Kext Request Info Keys</key>")
	switch asked, isByUUID := strings.CutPrefix(question, byUUID); {
	case !ok:
	case strings.Contains(question, "OSBundleAllPrelinked"):
		q, valid := parsePrelinkedQuery(question)
		if !valid {
			break
		}
		var err error
		answer, err = p.m.prelinkedInfo(q)
		if err != nil {
			if decode, ok := errors.AsType[prelinkedInfoError](err); ok {
				stopKind(StopUnimplemented, "prelinked bundle information: %v", decode)
			}
			stopf("reading prelinked bundles: %v", err)
		}
	case isGetLoaded && strings.Contains(question, "<string>OSBundleMachOHeaders</string>") && p.cache != nil:
		q, valid := parseKextQuery(question, false)
		if valid {
			answer = p.m.loadedHeaders(q, p.cache.Platform.Embedded())
		}
	case question == loaded:
		answer = `<dict ID="0"><key>__kernel__</key><dict ID="1"><key>CFBundleIdentifier</key><string ID="2">__kernel__</string><key>OSBundleTextUUID</key><data ID="3">` + number + "</data></dict></dict>"
	case question == loadedAll || question == loadedNoArgs ||
		(isGetLoaded && !hasInfoKeys && strings.Contains(question, "<string>__kernel__</string>")):
		// Full loaded-kext info query (e.g. kextstat, kextstat -b __kernel__): report __kernel__
		// per XNU OSKext::allocAndInitFakeKext & OSKext::copyInfo (OSKext.cpp:824-960, 12035-12710).
		// __kernel__ has no executable path (flags.builtin==0, path==NULL), prelinked==false,
		// loadTag==0, retainCount==0 (with no kexts depending on it), and real kernelcache
		// UUID, CPU type/subtype, release version, and unslid Mach-O segment addresses/sizes.
		var b strings.Builder
		b.WriteString(`<dict ID="0"><key>__kernel__</key><dict ID="1">`)
		b.WriteString(`<key>CFBundleIdentifier</key><string ID="2">__kernel__</string>`)
		if rel := p.os["release"]; rel != "" {
			fmt.Fprintf(&b, `<key>CFBundleVersion</key><string>%s</string>`, rel)
		}
		if ct, st, hasCPU := p.m.kernelCPU(); hasCPU {
			fmt.Fprintf(&b, `<key>OSBundleCPUType</key><integer size="32">%#x</integer>`, ct)
			fmt.Fprintf(&b, `<key>OSBundleCPUSubtype</key><integer size="32">%#x</integer>`, st)
		}
		fmt.Fprintf(&b, `<key>OSBundleUUID</key><data>%s</data>`, number)
		fmt.Fprintf(&b, `<key>OSBundleTextUUID</key><data>%s</data>`, number)
		b.WriteString(`<key>OSBundleLoadTag</key><integer size="32">0x0</integer>`)
		b.WriteString(`<key>OSBundleRetainCount</key><integer size="32">0x0</integer>`)
		if loadAddr, loadSize, execAddr, execSize, hasLayout := p.m.kernelLayout(); hasLayout {
			fmt.Fprintf(&b, `<key>OSBundleLoadAddress</key><integer size="64">%#x</integer>`, loadAddr)
			fmt.Fprintf(&b, `<key>OSBundleLoadSize</key><integer size="32">%#x</integer>`, loadSize)
			fmt.Fprintf(&b, `<key>OSBundleWiredSize</key><integer size="32">%#x</integer>`, loadSize)
			fmt.Fprintf(&b, `<key>OSBundleExecLoadAddress</key><integer size="64">%#x</integer>`, execAddr)
			fmt.Fprintf(&b, `<key>OSBundleExecLoadSize</key><integer size="32">%#x</integer>`, execSize)
		}
		b.WriteString(`<key>OSBundleStarted</key><true/>`)
		b.WriteString(`<key>OSBundlePrelinked</key><false/>`)
		b.WriteString(`<key>OSKernelResource</key><true/>`)
		b.WriteString(`<key>OSBundleIsInterface</key><false/>`)
		b.WriteString(`</dict></dict>`)
		answer = b.String()
	case isByUUID && asked == text+ending:
		strings_, ok := p.m.kernelLogStrings()
		if !ok {
			break
		}
		answer = `<dict ID="0"><key>` + text + `</key><dict ID="1"><key>OSBundleLogStrings</key><data ID="2">` + base64.StdEncoding.EncodeToString(strings_) +
			`</data><key>CFBundleIdentifier</key><string ID="3">__kernel__</string><key>OSBundleTextUUID</key><data ID="4">` + number + "</data></dict></dict>"
	case isByUUID && len(asked) == 36+len(ending) && strings.HasSuffix(asked, ending):
		answer = `<dict ID="0"></dict>`
	case isGetLoaded &&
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
	return kextRequestReply([]byte(answer+"\x00"), []byte(kextRequestLog(le.Uint32(body[52:]))+"\x00"), 0), true
}

// kextRequestReply is kext_request's reply: the response and the log, each out of line, and
// how the request went.
func kextRequestReply(said, logged []byte, result uint32) migReply {
	// An empty region is passed as none, at address 0 (ipc_kmsg_copyout_ool_descriptor).
	reply := migReply{complex: true}
	if len(said) > 0 {
		reply.memory = append(reply.memory, outOfLine{at: 24 + 4, data: said})
	}
	if len(logged) > 0 {
		reply.memory = append(reply.memory, outOfLine{at: 24 + 4 + 16, data: logged})
	}
	reply.body = append(le32(2), memoryDescriptor(len(said))...)
	reply.body = append(reply.body, memoryDescriptor(len(logged))...)
	reply.body = append(append(reply.body, ndr...), le32(uint32(len(said)), uint32(len(logged)), result)...)
	return reply
}
