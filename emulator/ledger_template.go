package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
)

// Each public ledger_template_info is three 32-byte strings. In the kernel's
// entry_template those are followed by private flags and callback data.
const ledgerRecordSize = 96

func ledgerRecord(name, group, units string) []byte {
	b := make([]byte, ledgerRecordSize)
	copy(b, name)
	copy(b[32:], group)
	copy(b[64:], units)
	return b
}

// The common prefix in XNU task.c across the arm64 releases. Kernels which
// construct the table at boot instead of shipping it can still answer small
// queries for this prefix.
var ledgerPrefix = bytes.Join([][]byte{
	ledgerRecord("cpu_time", "sched", "ns"),
	ledgerRecord("tkm_private", "physmem", "bytes"),
	ledgerRecord("tkm_shared", "physmem", "bytes"),
	ledgerRecord("phys_mem", "physmem", "bytes"),
	ledgerRecord("wired_mem", "physmem", "bytes"),
}, nil)

// kernelLedgerTemplate is the per-task template of the kernel: the table it
// ships, or where it ships none, the one it builds as it starts.
func kernelLedgerTemplate(kc []byte) ([]byte, error) {
	table, err := shippedLedgerTemplate(kc)
	if errors.Is(err, errNoShippedLedgerTemplate) {
		return builtLedgerTemplate(kc)
	}
	return table, err
}

var errNoShippedLedgerTemplate = errors.New("no complete task ledger template")

// shippedLedgerTemplate finds the per-task table by its prefix, deriving
// the stride from successive entries. Other ledgers also start with cpu_time.
// The entire macOS 27.2.1 result was compared to ledger(LEDGER_TEMPLATE_INFO).
// Require the observed final record so a malformed field or a truncated
// image cannot silently give a short count. Never export the private tail.
func shippedLedgerTemplate(kc []byte) ([]byte, error) {
	first := ledgerPrefix[:ledgerRecordSize]
	second := ledgerPrefix[ledgerRecordSize : 2*ledgerRecordSize]
	last := ledgerRecord("fs_metadata_writes", "res", "bytes")
	var table []byte
	for {
		start := bytes.Index(kc, first)
		if start < 0 {
			break
		}
		raw := kc[start:]
		kc = raw[ledgerRecordSize:]
		stride := bytes.Index(raw[:min(len(raw), 512)], second)
		if stride < ledgerRecordSize || stride%8 != 0 {
			continue
		}
		var records []byte
		seen := make(map[string]bool)
		for len(raw) >= stride {
			record := raw[:ledgerRecordSize]
			if !ledgerField(record[:32]) || !ledgerField(record[32:64]) || !ledgerField(record[64:]) {
				break
			}
			key := string(record[:32])
			if seen[key] {
				break
			}
			seen[key] = true
			records = append(records, record...)
			raw = raw[stride:]
		}
		if !bytes.HasPrefix(records, ledgerPrefix) || !bytes.HasSuffix(records, last) {
			continue
		}
		if table != nil && !bytes.Equal(table, records) {
			return nil, errors.New("conflicting task ledger templates")
		}
		table = records
	}
	if table == nil {
		return nil, errNoShippedLedgerTemplate
	}
	return table, nil
}

// builtLedgerTemplate is the template of a kernel that ships none but builds
// it as it starts (macOS 11 to 15 do): init_task_ledgers in osfmk/kern/task.c
// makes it by ledger_template_create("Per-task ledger") and then one
// ledger_entry_add or ledger_entry_add_with_flags for each entry, in the
// order of the template, its name, group and units in x1, x2 and x3. Between
// them a loop adds one entry of group "sfi" for each SFI ledger, its name
// from the table the SFI classes register (kernelSFILedgers).
// limit(unmeasured): The task ledger template of a kernel that builds it at boot (macOS 11 to 15) is in the order of its calls and the SFI loop of the source; no machine of those releases was measured.
func builtLedgerTemplate(kc []byte) ([]byte, error) {
	k, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	text := k.Section("__TEXT_EXEC", "__text")
	if text == nil {
		return nil, errors.New("no kernel text for the task ledger template")
	}
	code, err := text.Data()
	if err != nil {
		return nil, err
	}
	str, err := kernelCStrings(k)
	if err != nil {
		return nil, err
	}
	sfi, err := kernelSFILedgers(kc, k, str)
	if err != nil {
		return nil, err
	}
	return ledgerTemplateFromCode(code, text.Addr, str, sfi)
}

// ledgerTemplateFromCode follows the addresses of strings that code (at
// address at) leaves in registers, from the call that has "Per-task ledger"
// in x0 to the return after it. A call with a group and units in x2 and x3 adds
// an entry: named by x1, or for the SFI loop, which loads x1 from its table
// and has group "sfi", by sfi; the loop's other call (for a class whose ledger
// is another's) adds none. A template with any other entry, a call to a
// function that has added one whose group or units are not followed here, or
// none of the order every kernel starts with, is not taken.
func ledgerTemplateFromCode(code []byte, at uint64, str func(uint64) string, sfi []string) ([]byte, error) {
	var regs [32]uint64
	var records []byte
	started, sfiAdded := false, false
	seen := make(map[string]bool)
	adders := make(map[uint64]bool) // the functions called by a bl that added an entry
	add := func(name, group, units string) error {
		if seen[name] {
			return fmt.Errorf("task ledger entry %s is added twice", name)
		}
		seen[name] = true
		records = append(records, ledgerRecord(name, group, units)...)
		return nil
	}
	for i := 0; i+4 <= len(code); i += 4 {
		pc, w := at+uint64(i), le.Uint32(code[i:])
		switch {
		case isReturnInsn(w):
			if started {
				if !bytes.HasPrefix(records, ledgerPrefix) {
					return nil, errors.New("the task ledger template the kernel builds starts with other entries")
				}
				if len(sfi) > 0 && !sfiAdded {
					return nil, errors.New("no SFI entries are added to the task ledger template")
				}
				return records, nil
			}
			regs = [32]uint64{}
			continue
		case w&0xFC000000 == 0x94000000, w&0xFEFF0000 == 0xD63F0000: // bl, blr and its kin
			name, group, units := str(regs[1]), str(regs[2]), str(regs[3])
			isBL, _, callee := decodeBranch(pc, w)
			switch {
			case !started:
				started = str(regs[0]) == "Per-task ledger"
			case !isLedgerField(group) || !isLedgerField(units):
				if isBL && adders[callee] {
					return nil, fmt.Errorf("a call at %#x to a function that adds task ledger entries has a group or units not followed here", pc)
				}
			case !isLedgerField(name) && group != "sfi":
				return nil, fmt.Errorf("a task ledger entry of group %s is named by no string", group)
			case !isLedgerField(name) && len(sfi) == 0:
				return nil, errors.New("the kernel adds SFI entries to the task ledger template but registers no SFI class")
			default:
				names := []string{name}
				switch {
				case isLedgerField(name):
				case sfiAdded: // the loop's other call
					names = nil
				default:
					names, sfiAdded = sfi, true
				}
				for _, name := range names {
					if err := add(name, group, units); err != nil {
						return nil, err
					}
				}
				if isBL {
					adders[callee] = true
				}
			}
		}
		rd := w & 31
		switch {
		case w&0x9F000000 == 0x90000000:
			_, regs[rd], _ = decodeADRP(pc, w)
		case w&0x9F000000 == 0x10000000: // adr
			regs[rd] = pc + uint64(int64((w>>5&0x7FFFF)<<2|w>>29&3)<<43>>43)
		case w&0xFF800000 == 0x91000000:
			_, rn, imm, _ := decodeADDImm(w)
			if regs[rn] != 0 {
				regs[rd] = regs[rn] + imm
			} else {
				regs[rd] = 0
			}
		case w&0xFFE0FFE0 == 0xAA0003E0: // mov xd, xm
			regs[rd] = regs[w>>16&31]
		default:
			forget(&regs, gprWrites(w), 0)
		}
	}
	if started {
		return nil, errors.New("the kernel's task ledger template has no end")
	}
	return nil, errors.New("no task ledger template is created in the kernel")
}

// isLedgerField says whether s fits a ledger_template_info field as a name.
func isLedgerField(s string) bool {
	return len(s) < 32 && ledgerField([]byte(s+strings.Repeat("\x00", 32-len(s))))
}

// kernelCStrings is the string of the kernel's __TEXT,__cstring at an address,
// "" where there is none.
func kernelCStrings(k *macho.File) (func(uint64) string, error) {
	section := k.Section("__TEXT", "__cstring")
	if section == nil {
		return nil, errors.New("no kernel __cstring")
	}
	data, err := section.Data()
	if err != nil {
		return nil, err
	}
	return func(addr uint64) string {
		if addr < section.Addr || addr-section.Addr >= uint64(len(data)) {
			return ""
		}
		s := data[addr-section.Addr:]
		end := bytes.IndexByte(s, 0)
		if end < 0 {
			return ""
		}
		return string(s[:end])
	}, nil
}

// kernelSFILedgers is the ledger of each SFI class in the order init_task_ledgers
// adds them (osfmk/kern/sfi.c): by class, a ledger that an earlier class has
// already named taken once. Each class registers itself by a
// sfi_class_registration_t, its class ID, its continuation and the addresses
// of its name and its ledger's, "SFI_CLASS_" each. The IDs run without a gap
// from 1, as sfi_init panics at any other. A kernel without SFI has none.
func kernelSFILedgers(kc []byte, k *macho.File, str func(uint64) string) ([]string, error) {
	// A pointer is read as the kernelcache's fixups make it, whatever their format.
	top, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return nil, err
	}
	pointer := func(addr uint64) string {
		p, err := top.GetSlidPointerAtAddress(addr)
		if err != nil {
			return ""
		}
		return str(p)
	}
	ledgers := make(map[uint32]string)
	for _, section := range k.Sections {
		if strings.HasPrefix(section.Seg, "__TEXT") || section.Offset == 0 {
			continue
		}
		data, err := section.Data()
		if err != nil {
			continue
		}
		for o := 0; o+32 <= len(data); o += 8 {
			id := le.Uint32(data[o:])
			if id == 0 || id >= 64 || le.Uint32(data[o+4:]) != 0 {
				continue
			}
			at := section.Addr + uint64(o)
			name, ledger := pointer(at+16), pointer(at+24)
			if !strings.HasPrefix(name, "SFI_CLASS_") || !strings.HasPrefix(ledger, "SFI_CLASS_") {
				continue
			}
			if _, ok := ledgers[id]; ok {
				return nil, fmt.Errorf("SFI class %d registers twice", id)
			}
			ledgers[id] = ledger
		}
	}
	var names []string
	for id := uint32(1); id <= uint32(len(ledgers)); id++ {
		ledger, ok := ledgers[id]
		if !ok {
			return nil, fmt.Errorf("the SFI classes registered skip class %d", id)
		}
		if !isLedgerField(ledger) {
			return nil, fmt.Errorf("SFI ledger %q does not fit a ledger name", ledger)
		}
		if !slices.Contains(names, ledger) {
			names = append(names, ledger)
		}
	}
	return names, nil
}

func ledgerField(field []byte) bool {
	for i, c := range field {
		switch {
		case c == 0:
			return i > 0 && bytes.Count(field[i:], []byte{0}) == len(field)-i
		case c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9':
		default:
			return false
		}
	}
	return false
}

func (m *Machine) taskLedgerTemplate() ([]byte, error) {
	if m.cfg.KernelReading != nil {
		return away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading("task ledger template, 3", kernelLedgerTemplate)
		})
	}
	kc, err := m.readKernelCache()
	if err != nil {
		return nil, err
	}
	return kernelLedgerTemplate(kc)
}
