package emulator

import (
	"bytes"
	"errors"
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

// kernelLedgerTemplate finds the per-task table by its prefix, deriving
// the stride from successive entries. Other ledgers also start with cpu_time.
// The entire macOS 27.2.1 result was compared to ledger(LEDGER_TEMPLATE_INFO).
// Require the observed final record so a malformed field or a truncated
// image cannot silently give a short count. Never export the private tail.
func kernelLedgerTemplate(kc []byte) ([]byte, error) {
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
		return nil, errors.New("no complete task ledger template")
	}
	return table, nil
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
			return m.cfg.KernelReading("task ledger template, 1", kernelLedgerTemplate)
		})
	}
	kc, err := m.readKernelCache()
	if err != nil {
		return nil, err
	}
	return kernelLedgerTemplate(kc)
}
