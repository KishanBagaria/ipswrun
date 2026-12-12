package emulator

import "testing"

func TestSysctlWritePermissions(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid, p.survey = 501, true
		for name, f := range sysctlFormats {
			if f.kind&0x40000000 == 0 {
				continue
			}
			want := int64(-ePERM)
			if _, ok := p.sysctlValue(name); !ok {
				want = -eNOENT
			}
			if got := p.sysctlWrite(name, nil); got != want {
				t.Errorf("%s: got %d, want %d", name, got, want)
			}
		}
		p.uid = 0
		if got := p.sysctlWrite("kern.ostype", nil); got != -ePERM {
			t.Errorf("root write to read-only node: %d", got)
		}
		if got := p.sysctlWrite("kern.hostname", nil); got != -eNOSYS || len(p.missing) != 1 || p.missing[0].name != "sysctl write kern.hostname" {
			t.Errorf("root write: %d, missing %v", got, p.missing)
		}
	})
}
