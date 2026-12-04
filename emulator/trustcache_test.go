package emulator

import (
	"bytes"
	"testing"
)

// list is a trust cache of a version with these hashes.
func trustList(version uint32, hashes ...byte) []byte {
	out := append(le32(version), make([]byte, 16)...)
	out = append(out, le32(uint32(len(hashes)))...)
	for _, h := range hashes {
		out = append(out, bytes.Repeat([]byte{h}, 20)...)
		out = append(out, make([]byte, map[uint32]int{1: 2, 2: 4}[version])...)
	}
	return out
}

func TestAMFITrusted(t *testing.T) {
	p := newProcess(t)
	p.m.cfg.TrustCaches = func() (map[string][]byte, error) {
		return map[string][]byte{staticTrustCache: trustList(2, 1, 2), appTrustCache: trustList(2, 3), "Cryptex1,SystemTrustCache": trustList(1, 4), "RestoreTrustCache": trustList(1, 1)}, nil
	}
	onMain(func() {
		ask := func(hash byte, length uint32) (int64, uint64) {
			p.write(dataAddr+0x100, bytes.Repeat([]byte{hash}, 20))
			p.write(dataAddr, append(le64(dataAddr+0x100), le64(uint64(length), 0xee)...))
			r := p.amfiTrusted([]uint64{0, 95, dataAddr})
			return r, p.u64(dataAddr + 16)
		}
		for hash, want := range map[byte]uint64{1: 1, 2: 1, 3: 2, 9: 0} {
			if r, got := ask(hash, 20); r != 0 || got != want {
				t.Errorf("hash %d: %d, answer %d, want %d", hash, r, got, want)
			}
		}
		if r, got := ask(1, 19); r != -eRANGE || got != 0xee {
			t.Errorf("19 bytes: %d, answer %#x", r, got)
		}
		p.survey = true
		if r, _ := ask(4, 20); r != -eNOSYS {
			t.Errorf("a hash on the system cryptex's list: %d, want a stop", r)
		}
	})
}
