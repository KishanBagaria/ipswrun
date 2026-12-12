package emulator

import (
	"bytes"
	"testing"
)

func TestNfsStats(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			iov     = dataAddr
			out     = dataAddr + 64
			length  = dataAddr + 128
			exports = 0x10
			users   = 0x20
			count   = 0x40
		)
		p.uid = 501
		for _, flag := range []uint64{exports, users, count} {
			if got := p.result(t, "nfssvc", flag, 0); got != -ePERM {
				t.Errorf("unprivileged %#x: %d", flag, got)
			}
		}
		p.entitlements = "<plist><dict><key>com.apple.private.system-nfssvc</key><true/></dict></plist>"
		for _, flag := range []uint64{exports, users, count} {
			if got := p.result(t, "nfssvc", flag, 1); got != -eFAULT {
				t.Errorf("bad iovec %#x: %d", flag, got)
			}
		}

		// Check exact copyout widths, including untouched tail bytes, and
		// the order in which an invalid address can interrupt the query.
		exportDesc, userDesc := le32(1, 0, 0), le32(1, 0)
		check := func(flag, buf, size, to, room uint64, want int64, data, n []byte) {
			t.Helper()
			p.write(iov, le64(buf, size, to, room))
			wantOut, wantLen := bytes.Repeat([]byte{0xa5}, 16), bytes.Repeat([]byte{0xa5}, 8)
			p.write(out, wantOut)
			p.write(length, wantLen)
			copy(wantOut, data)
			copy(wantLen, n)
			got := p.result(t, "nfssvc", flag, iov)
			b, l := p.read(out, 16), p.read(length, 8)
			if got != want || !bytes.Equal(b, wantOut) || !bytes.Equal(l, wantLen) {
				t.Errorf("flag %#x: got (%d, %x, %x), want (%d, %x, %x)", flag, got, b, l, want, wantOut, wantLen)
			}
		}
		check(exports, 0, 0, length, 8, 0, nil, le32(12))
		check(exports, out, 16, 0, 0, 0, nil, nil)
		check(exports, out, 11, length, 4, -eNOMEM, nil, le32(12))
		check(exports, out, 12, length, 3, -eNOMEM, nil, nil)
		check(exports, out, 11, 1, 4, -eNOMEM, nil, nil)
		check(exports, out, 12, 1, 4, -eFAULT, nil, nil)
		check(exports, 1, 12, length, 4, -eFAULT, nil, le32(12))
		check(exports|users, out, 16, length, 8, 0, exportDesc, le32(12))
		check(users, 0, 0, length, 8, -eNOMEM, nil, nil)
		check(users, 0, 8, length, 8, -eFAULT, nil, nil)
		check(users, out, 7, length, 8, -eNOMEM, nil, nil)
		check(users, out, 8, length, 3, 0, userDesc, nil)
		check(users, out, 8, 1, 4, -eFAULT, userDesc, nil)
		check(users|count, out, 16, length, 8, 0, userDesc, le32(8))
		check(count, 0, 0, length, 7, 0, nil, nil)
		check(count, 0, 0, length, 8, 0, nil, le64(4))
		check(count, 0, 0, 1, 8, -eFAULT, nil, nil)
		check(count, out, 3, 1, 8, -eNOMEM, nil, nil)
		check(count, out, 3, length, 8, -eNOMEM, nil, le64(4))
		check(count|0x100, out, 16, length, 8, 0, le32(0), nil)
		p.uid, p.entitlements = 0, ""
		check(exports, out, 12, length, 4, 0, exportDesc, le32(12))
		check(users, out, 8, 0, 0, 0, userDesc, nil)
		check(count, out, 4, 1, 8, 0, le32(0), nil)
	})
}
