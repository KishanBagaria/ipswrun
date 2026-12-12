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

func TestNfsStatsPopulated(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		// Exercise the server's traversal order rather than path sorting.
		long := string(bytes.Repeat([]byte{'x'}, 1024))
		p.m.nfsExports = []nfsExport{
			{FSPath: "/", Subpath: "z", FSID: 1, ID: 7},
			{FSPath: "/data", Subpath: "nested", FSID: 2, ID: 3},
			{FSPath: "/data", FSID: 2, ID: 4},
			{FSPath: "/data", Subpath: long, FSID: 2, ID: 5},
		}
		paths := []string{"/z", "/data/nested", "/data", "/data/" + long[:1018]}
		const (
			iov        = dataAddr
			length     = dataAddr + 64
			out        = dataAddr + 128
			exportSize = 12 + 4*1049
			userSize   = 8 + 4*1026
		)
		query := func(flag, buf, size uint64, want int64, need uint32) {
			t.Helper()
			p.write(out, bytes.Repeat([]byte{0xa5}, exportSize+1))
			p.write(length, le64(^uint64(0)))
			p.write(iov, le64(buf, size, length, 8))
			got := p.result(t, "nfssvc", flag, iov)
			if got != want || p.u64(length) != 0xffffffff00000000|uint64(need) {
				t.Errorf("flag %#x, size %d: got %d length %#x, want %d length %d", flag, size, got, p.u64(length), want, need)
			}
		}
		query(0x10, 0, 0, 0, exportSize)
		query(0x10, out, 11, -eNOMEM, exportSize)
		if p.u32(out) != 0xa5a5a5a5 {
			t.Error("undersized export descriptor modified")
		}
		p.survey = true
		query(0x10, out, exportSize-1, -eNOSYS, ^uint32(0))
		p.survey = false
		if p.u32(out) != 0xa5a5a5a5 || len(p.missing) != 1 {
			t.Error("ambiguous partial export result should stop before writing")
		}
		query(0x10, out, exportSize, 0, exportSize)
		if p.u32(out) != 1 || p.u64(out+4) != 4 || p.read(out+exportSize, 1)[0] != 0xa5 {
			t.Error("bad packed export descriptor or write past buffer")
		}
		for i, path := range paths {
			record := make([]byte, 1049)
			copy(record, path)
			if got := p.read(out+12+uint64(i)*1049, 1049); !bytes.Equal(got, record) {
				t.Errorf("export record %d: wrong path, padding or counters", i)
			}
		}
		for _, tc := range []struct{ size, count uint64 }{
			{8, 0}, {8 + 1025, 0}, {8 + 1026, 1}, {userSize - 1, 3}, {userSize, 4},
		} {
			query(0x20, out, tc.size, 0, userSize)
			if p.u32(out) != 1 || uint64(p.u32(out+4)) != tc.count {
				t.Errorf("user descriptor size %d: version %d, count %d", tc.size, p.u32(out), p.u32(out+4))
			}
			for i, path := range paths[:tc.count] {
				record := make([]byte, 1026)
				record[0] = 1
				copy(record[1:], path)
				if got := p.read(out+8+uint64(i)*1026, 1026); !bytes.Equal(got, record) {
					t.Errorf("user path record %d: wrong type, path or padding", i)
				}
			}
			if p.read(out+8+tc.count*1026, 1)[0] != 0xa5 {
				t.Errorf("partial user path at size %d", tc.size)
			}
		}
	})
}
