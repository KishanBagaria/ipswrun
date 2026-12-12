package emulator

import "testing"

func TestKextSleepWakeInterest(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		const method = "__ZN9IOService16registerInterestEPK8OSSymbolPFiPvS3_jPS_S3_mES3_S3_"
		const handler, target, ref, sym = 123, 456, 789, 101
		var kind string
		var registered, released int
		var result uint64
		k.symByName["__ZN8OSSymbol11withCStringEPKc"] = k.allocStub("withCString", func(k *kextHost) {
			kind = k.cstr(k.x(0))
			k.setX(0, sym)
		})
		k.symByName["__ZNK8OSObject7releaseEv"] = k.allocStub("release", func(k *kextHost) {
			if k.x(0) != sym {
				t.Errorf("released %#x instead of the interest symbol", k.x(0))
			}
			released++
		})
		register := k.allocStub("registerInterest", func(k *kextHost) {
			for i, want := range []uint64{k.rootDomain, sym, handler, target, ref} {
				if got := k.x(i); got != want {
					t.Errorf("%s x%d = %#x, want %#x", kind, i, got, want)
				}
			}
			registered++
			k.setX(0, result)
		})
		table := k.mallocZero(32)
		k.write(table+16, le64(register))
		k.symByName["__ZTV9IOService"] = table
		k.symByName[method] = register
		k.rootDomain = k.mallocZero(8)
		k.write(k.rootDomain, le64(table+16))
		for i, tc := range []struct {
			fn   kextKPIHandler
			name string
		}{
			{kpiRegisterSleepWakeInterest, "IOGeneralInterest"},
			{kpiRegisterPrioritySleepWakeInterest, "IOPriorityPowerStateInterest"},
		} {
			name, err := kextHandlerName(tc.fn)
			if err != nil {
				t.Error(err)
				continue
			}
			fn := k.allocStub(name, kextHandlers[name])
			for j, notifier := range []uint64{0x12345, 0} {
				result, kind = notifier, ""
				got := k.call(fn, handler, target, ref)
				if got != notifier || kind != tc.name {
					t.Errorf("%s returned %#x for %q, want %#x for %q", name, got, kind, notifier, tc.name)
				}
				if calls := 2*i + j + 1; registered != calls || released != calls {
					t.Errorf("%d registrations and %d releases after %d calls", registered, released, calls)
				}
			}
		}
	})
}

// The initializer must allocate its collections but not proceed to boot
// state. Both public and internal argument parsers resume normal operation
// after initialization.
func TestKextInitCollections(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		for arg, name := range []string{"_PE_parse_boot_argn", "_PE_parse_boot_argn_internal"} {
			fn := uint64(kextImageBase) + uint64(arg+1)*pageSize
			k.mapZero(fn, pageSize, protAll)
			k.write(fn, le32(
				0x90000002,             // adrp x2, this page
				0x52800023,             // mov w3, #1
				0xb9018043,             // str w3, [x2, #0x180]
				0x91040040|uint32(arg), // add x0 (or x1), x2, #0x100
				0x1400000c,             // b fn+0x40
			))
			k.write(fn+0x100, []byte("kextlog\x00"))
			calls := 0
			k.patchAddr(fn+0x40, name, func(k *kextHost) { calls++ })
			k.initKextCollections(fn)
			if k.u32(fn+0x180) != 1 || calls != 0 {
				t.Errorf("initialization did not stop at %s", name)
			}
			k.call(fn+0x40, fn+0x100, fn+0x100)
			if calls != 1 {
				t.Errorf("%s handler was not restored", name)
			}
		}
	})
}
