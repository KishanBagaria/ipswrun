package emulator

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNecpClient(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.cfg.Network = true
		const cidAddr, bufAddr, outAddr = dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x400

		// Bad fd -> EBADF; open non-NECP fd -> ENODEV (measured on macOS 27.2.1).
		if got := sysNecpClientAction(p, []uint64{99, necpClientActionAdd, cidAddr, 16, bufAddr, 6}); got != -eBADF {
			t.Fatalf("necp_client_action(bad fd) = %d, want %d", got, -eBADF)
		}
		if got := sysNecpClientAction(p, []uint64{0, necpClientActionAdd, cidAddr, 16, bufAddr, 6}); got != -eNODEV {
			t.Fatalf("necp_client_action(stdio fd) = %d, want %d", got, -eNODEV)
		}
		// Observer flag without root -> EACCES.
		p.uid = 501
		if got := sysNecpOpen(p, []uint64{necpOpenFlagObserver}); got != -eACCES {
			t.Fatalf("necp_open(OBSERVER) as non-root = %d, want %d", got, -eACCES)
		}

		// Open NECP client fd.
		fdNum := sysNecpOpen(p, []uint64{0})
		if fdNum < 0 {
			t.Fatalf("necp_open(0) = %d", fdNum)
		}
		if !p.cloexec[uint64(fdNum)] || !p.clofork[uint64(fdNum)] {
			t.Fatalf("necp_open did not set CLOEXEC|CLOFORK")
		}

		// ADD with TCP protocol TLV.
		p.write(bufAddr, []byte{7, 1, 0, 0, 0, 6})
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionAdd, cidAddr, 16, bufAddr, 6}); got != 0 {
			t.Fatalf("ADD = %d, want 0", got)
		}
		cid := p.read(cidAddr, 16)
		if cid[9]&0x01 != 0 {
			t.Fatalf("client UUID has flow bit set: %x", cid)
		}

		// COPY_RESULT returns TLV buffer; COPY_UPDATED_RESULT right after returns 0.
		n := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionCopyResult, cidAddr, 16, outAddr, 512})
		if n <= 0 {
			t.Fatalf("COPY_RESULT = %d, want > 0", n)
		}
		res := p.read(outAddr, uint64(n))
		if res[0] != necpClientResultFlags {
			t.Fatalf("first result TLV = %d, want %d", res[0], necpClientResultFlags)
		}
		flags := le.Uint32(res[5:9])
		if flags&necpClientResultFlagSatisfied == 0 || flags&necpClientResultFlagIsGlobalInternet == 0 {
			t.Fatalf("unexpected NECP flags %#x under --network", flags)
		}
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionCopyUpdatedResult, cidAddr, 16, outAddr, 512}); got != 0 {
			t.Fatalf("second COPY_UPDATED_RESULT = %d, want 0", got)
		}

		// COPY_INTERFACE for lo0 (1).
		p.write(bufAddr, le32(1))
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionCopyInterface, bufAddr, 4, outAddr, necpIfDetailsSize}); got != 0 {
			t.Fatalf("COPY_INTERFACE(1) = %d", got)
		}
		if name := string(p.read(outAddr, 3)); name != "lo0" {
			t.Fatalf("interface 1 name = %q, want lo0", name)
		}
		// The host's way out, where the host is a Mac and has one: by the host's own name, with
		// no signature of its network.
		if o := p.m.outside(); o != nil && runtime.GOOS == "darwin" {
			p.write(bufAddr, le32(o.index))
			if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionCopyInterface, bufAddr, 4, outAddr, necpIfDetailsSize}); got != 0 {
				t.Errorf("COPY_INTERFACE(%d) = %d", o.index, got)
			}
			said := p.read(outAddr, necpIfDetailsSize)
			if name := strings.TrimRight(string(said[:24]), "\x00"); name != o.name || le.Uint32(said[24:]) != o.index || le.Uint32(said[44:]) != o.mtu {
				t.Errorf("the interface beyond the machine is said as %q, %d, %d; the host has %q, %d, %d", name, le.Uint32(said[24:]), le.Uint32(said[44:]), o.name, o.index, o.mtu)
			}
			if !bytes.Equal(said[48:90], make([]byte, 42)) {
				t.Errorf("its network's signatures are passed on")
			}
		}

		// ADD_FLOW assigns a flow UUID with bit 0 of byte 9 set, and REMOVE_FLOW succeeds.
		p.write(outAddr, make([]byte, 36))
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionAddFlow, cidAddr, 16, outAddr, 36}); got != 0 {
			t.Fatalf("ADD_FLOW = %d", got)
		}
		fid := p.read(outAddr+16, 16)
		if fid[9]&0x01 == 0 {
			t.Fatalf("flow UUID missing flow bit: %x", fid)
		}
		p.write(bufAddr, fid)
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionRemoveFlow, bufAddr, 16, 0, 0}); got != 0 {
			t.Fatalf("REMOVE_FLOW = %d", got)
		}

		// COPY_ROUTE_STATISTICS and MAP_SYSCTLS.
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionCopyRouteStats, cidAddr, 16, outAddr, 72}); got != 0 {
			t.Fatalf("COPY_ROUTE_STATISTICS = %d", got)
		}
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionMapSysctls, 0, 0, outAddr, 8}); got != 0 {
			t.Fatalf("MAP_SYSCTLS = %d", got)
		}
		if p.u64(outAddr) == 0 {
			t.Fatalf("MAP_SYSCTLS returned 0 address")
		}

		// REMOVE removes client; subsequent REMOVE returns ENOENT.
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionRemove, cidAddr, 16, 0, 0}); got != 0 {
			t.Fatalf("REMOVE = %d", got)
		}
		if got := sysNecpClientAction(p, []uint64{uint64(fdNum), necpClientActionRemove, cidAddr, 16, 0, 0}); got != -eNOENT {
			t.Fatalf("second REMOVE = %d, want %d", got, -eNOENT)
		}
	})
}

func TestChangeFdguard(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const g1Addr, g2Addr, flAddr = dataAddr + 0x100, dataAddr + 0x110, dataAddr + 0x120
		p.write(g1Addr, le64(0x123456789abcdef0))
		p.write(g2Addr, le64(0x1111222233334444))

		if got := sysChangeFdguard(p, []uint64{99, 0, 0, g1Addr, 0x1f, 0}); got != -eBADF {
			t.Fatalf("bad fd = %d, want %d", got, -eBADF)
		}
		if got := sysChangeFdguard(p, []uint64{0, 0, 0, g1Addr, 0, 0}); got != -eINVAL {
			t.Fatalf("zero nguardflags = %d, want %d", got, -eINVAL)
		}
		if got := sysChangeFdguard(p, []uint64{0, 0, 0, g1Addr, 0x1f, flAddr}); got != 0 {
			t.Fatalf("guard = %d", got)
		}
		if fl := p.u32(flAddr); fl != 0 {
			t.Fatalf("old flags before guard = %#x, want 0", fl)
		}
		if !p.cloexec[0] || !p.clofork[0] {
			t.Fatalf("guard did not set CLOEXEC|CLOFORK")
		}
		if got := sysChangeFdguard(p, []uint64{0, g1Addr, 0x1f, g2Addr, 0x3, flAddr}); got != 0 {
			t.Fatalf("change guard = %d", got)
		}
		if fl := p.u32(flAddr); fl != 0x3 {
			t.Fatalf("old flags on second change = %#x, want 0x3", fl)
		}
		if got := sysChangeFdguard(p, []uint64{0, g2Addr, 0x3, 0, 0, 0}); got != 0 {
			t.Fatalf("unguard = %d", got)
		}
	})
}

func TestStdioNonblockAndReadiness(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	// Write-end pipe as stdioFD (stdout): writable, not readable, allows O_NONBLOCK.
	outFD := &stdioFile{host: int(w.Fd())}
	if got := outFD.input(); got != inputOutPipe {
		t.Fatalf("pipe write-end input() = %v, want inputOutPipe", got)
	}
	if ready, known := hostFDInput(outFD.host, outFD.input()).inputSelected(false); !known || ready {
		t.Fatalf("outPipe select(read) = (%v, %v), want (false, true)", ready, known)
	}
	if ready, known := hostFDInput(outFD.host, outFD.input()).inputSelected(true); !known || !ready {
		t.Fatalf("outPipe select(write) = (%v, %v), want (true, true)", ready, known)
	}
	if rev, ok := hostFDInput(outFD.host, outFD.input()).inputPolled(pollIn | pollOut); !ok || rev != pollOut {
		t.Fatalf("outPipe poll = (%#x, %v), want (%#x, true)", rev, ok, pollOut)
	}

	// Socketpair as stdioFD: behaves as inputStream (writable, readable when data arrives).
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[0])
	defer syscall.Close(pair[1])
	sockOut := &stdioFile{host: pair[0]}
	if got := sockOut.input(); got != inputOutPipe {
		t.Fatalf("socketpair non-zero stdio input() = %v, want inputOutPipe", got)
	}

	p := newProcess(t)
	onMain(func() {
		p.fds[5] = outFD
		if got := p.setFileFlags(outFD, flagNonblock); got != 0 {
			t.Fatalf("setFileFlags(O_NONBLOCK) on outPipe = %d, want 0", got)
		}
		if outFD.status().flags&flagNonblock == 0 {
			t.Fatalf("O_NONBLOCK not stored on stdioFD")
		}
	})
}

func TestDNSSDFraming(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Create client socket connected to virtual /var/run/mDNSResponder.
		client := newLocalStreamSocket(&socketPair{id: 1}, false, false)
		client.local().sends, client.local().takes = socketSize, socketSize
		if rc := p.dnsConnect(client); rc != 0 {
			t.Fatalf("dnsConnect = %d", rc)
		}
		end := client.peer

		// 1. connection_request (op=1) -> 4-byte 0x00000000 reply on client socket.
		var connHdr [dnssdHdrSize]byte
		binary.BigEndian.PutUint32(connHdr[0:4], dnssdVersion)
		binary.BigEndian.PutUint32(connHdr[12:16], dnssdOpConnection)
		end.data = append(end.data, connHdr[:]...)
		p.dnsFeed(end)
		if len(client.data) != 4 || binary.BigEndian.Uint32(client.data) != 0 {
			t.Fatalf("connection_request reply = %x, want 00000000", client.data)
		}
		client.data = nil

		// 2. query_request (op=8) for a record other than an address (SRV=33) with SCM_RIGHTS err
		// socket: init err 0 on errPeer at once, then, once the host's resolver has answered,
		// query_reply_op (68) with cb_flags=0x2 (dnssdFlagAdd) and cb_err=-65554 (NoSuchRecord) on
		// client, as a name under .invalid has none.
		errPeer := newLocalStreamSocket(&socketPair{id: 2}, false, false)
		errPeer.local().sends, errPeer.local().takes = socketSize, socketSize
		errEnd := newLocalStreamSocket(errPeer.pair, true, false)
		errEnd.peer = errPeer
		errEnd.local().sends, errEnd.local().takes = socketSize, socketSize
		errPeer.peer = errEnd

		var body []byte
		body = append(body, 0) // empty control path string
		body = binary.BigEndian.AppendUint32(body, 0x1000)
		body = binary.BigEndian.AppendUint32(body, 0)
		body = append(body, "example.invalid\x00"...)
		body = binary.BigEndian.AppendUint16(body, 33) // SRV
		body = binary.BigEndian.AppendUint16(body, dnssdClassIN)

		var qHdr [dnssdHdrSize]byte
		binary.BigEndian.PutUint32(qHdr[0:4], dnssdVersion)
		binary.BigEndian.PutUint32(qHdr[4:8], uint32(len(body)))
		binary.BigEndian.PutUint32(qHdr[12:16], dnssdOpQuery)
		binary.BigEndian.PutUint64(qHdr[16:24], 0xdeadbeef)

		// Split like dnssd_clientstub: total-1 bytes first, then final byte with SCM_RIGHTS.
		full := append(qHdr[:], body...)
		end.data = append(end.data, full[:len(full)-1]...)
		p.dnsFeed(end)
		if len(errPeer.data) != 0 || len(client.data) != 0 {
			t.Fatalf("dnsFeed processed incomplete message before SCM_RIGHTS")
		}
		el := end.local()
		el.rights = append(el.rights, &rights{at: len(full) - 1, files: []fd{&socketFD{refFD: refFD{refs: 1}, sock: errEnd}}})
		end.data = append(end.data, full[len(full)-1])
		p.dnsFeed(end)

		if len(errPeer.data) != 4 || binary.BigEndian.Uint32(errPeer.data) != 0 {
			t.Fatalf("query_request init err = %x, want 00000000", errPeer.data)
		}
		for limit := p.m.clock.now().Add(10 * time.Second); p.m.dnsActive > 0; {
			if !p.m.hostWait(limit) {
				t.Fatalf("no answer from the host's resolver for an SRV record")
			}
		}
		if len(client.data) < dnssdHdrSize+12 {
			t.Fatalf("short query_reply_op: %d bytes", len(client.data))
		}
		if op := binary.BigEndian.Uint32(client.data[12:16]); op != dnssdReplyQuery {
			t.Fatalf("reply op = %d, want %d", op, dnssdReplyQuery)
		}
		rbody := client.data[dnssdHdrSize:]
		cbFlags := binary.BigEndian.Uint32(rbody[0:4])
		cbErr := int32(binary.BigEndian.Uint32(rbody[8:12]))
		if cbFlags != dnssdFlagAdd || cbErr != dnssdErrNoSuchRecord {
			t.Fatalf("reply cbFlags=%#x cbErr=%d, want %#x %d", cbFlags, cbErr, dnssdFlagAdd, dnssdErrNoSuchRecord)
		}
	})
}

func TestTCPSockEvents(t *testing.T) {
	s := &socket{proto: &tcp{state: tcpFresh}}
	if bits, eof, _, ok := s.proto.sockEvents(s); !ok || bits != 0 || eof {
		t.Fatalf("fresh TCP socket events = (%#x, %v, %v), want (0, false, true)", bits, eof, ok)
	}
	s.tcpProto().state = tcpConnected
	if bits, eof, data, ok := s.proto.sockEvents(s); !ok || bits != noteConnected || eof || data != 1 {
		t.Fatalf("connected TCP socket events = (%#x, %v, %d, %v), want (%#x, false, 1, true)", bits, eof, data, ok, noteConnected)
	}
	s.tcpProto().state = tcpRefused
	s.tcpProto().failed = eCONNREFUSED
	if bits, eof, data, ok := s.proto.sockEvents(s); !ok || bits&noteDisconnected == 0 || !eof || data != eCONNREFUSED {
		t.Fatalf("refused TCP socket events = (%#x, %v, %d, %v)", bits, eof, data, ok)
	}
}

// The host's resolver is asked for a name's addresses and says how long each holds.
func TestHostLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	found, err := hostLookup(ctx, "localhost", dnssdProtoIPv4|dnssdProtoIPv6)
	if err != nil {
		t.Fatalf("localhost: %v", err)
	}
	var four, six bool
	for _, a := range found {
		four = four || a.ip.Equal(net.IPv4(127, 0, 0, 1))
		six = six || a.ip.Equal(net.IPv6loopback)
		if a.ttl == 0 {
			t.Errorf("%v holds for no time", a.ip)
		}
	}
	want4, want6 := true, true
	if runtime.GOOS == "linux" {
		// Some Linux distributions name ::1 only ip6-localhost. Check
		// the actual host families without changing guest DNS behavior.
		names, err := net.DefaultResolver.LookupHost(ctx, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		want4, want6 = false, false
		for _, name := range names {
			ip := net.ParseIP(name)
			want4 = want4 || ip.Equal(net.IPv4(127, 0, 0, 1))
			want6 = want6 || ip.Equal(net.IPv6loopback)
		}
	}
	if !four && !six || four != want4 || six != want6 {
		t.Errorf("localhost is %v, want 127.0.0.1=%v, ::1=%v", found, want4, want6)
	}
	for protocol, want := range map[uint32]bool{dnssdProtoIPv4: want4, dnssdProtoIPv6: want6} {
		if !want {
			continue
		}
		only, err := hostLookup(ctx, "localhost", protocol)
		loopback := false
		for _, a := range only {
			if (a.ip.To4() != nil) != (protocol == dnssdProtoIPv4) {
				t.Errorf("localhost protocol %d returned %v", protocol, a.ip)
			}
			loopback = loopback || a.ip.IsLoopback()
		}
		if err != nil || !loopback {
			t.Errorf("localhost protocol %d: %v, %v", protocol, only, err)
		}
	}
}
