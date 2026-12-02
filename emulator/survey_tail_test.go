package emulator

import (
	"testing"
)

func TestMigPortExtractRight(t *testing.T) {
	p := newProcess(t)
	task := kernelPort{kind: kindTask, of: p}
	makeReq := func(name, msgt uint32) []byte {
		body := make([]byte, 40)
		le.PutUint32(body[20:], 3215)
		le.PutUint32(body[32:], name)
		le.PutUint32(body[36:], msgt)
		return body
	}
	call := func(name, msgt uint32) (migReply, bool) {
		return task.request(p, 3215, makeReq(name, msgt))
	}
	errCode := func(rep migReply) uint32 {
		if rep.complex || len(rep.body) < 12 {
			t.Fatalf("expected error reply, got complex=%v body=% x", rep.complex, rep.body)
		}
		return le.Uint32(rep.body[8:])
	}
	portReply := func(rep migReply) (name uint32, disp byte) {
		if !rep.complex || len(rep.body) < 16 || le.Uint32(rep.body[0:]) != 1 {
			t.Fatalf("expected complex 1-port reply, got complex=%v body=% x", rep.complex, rep.body)
		}
		return le.Uint32(rep.body[4:]), rep.body[4+10]
	}

	// Allocate a receive right.
	q := &port{m: p.m}
	pname := p.giveOut(carried{port: q, disposition: moveReceive}, nil)

	// Error cases (measured natively on macOS 27.2.1).
	if rep, ok := task.request(p, 3215, make([]byte, 32)); !ok || errCode(rep) != migBadArguments {
		t.Fatalf("short body: ok=%v code=%#x", ok, errCode(rep))
	}
	if rep, ok := call(pname, 99); !ok || errCode(rep) != 18 { // KERN_INVALID_VALUE
		t.Fatalf("bad msgt_name: ok=%v code=%d, want 18", ok, errCode(rep))
	}
	if rep, ok := call(0, makeSend); !ok || errCode(rep) != 17 { // KERN_INVALID_RIGHT
		t.Fatalf("null name: ok=%v code=%d, want 17", ok, errCode(rep))
	}
	if rep, ok := call(portDead, makeSend); !ok || errCode(rep) != 17 {
		t.Fatalf("dead name: ok=%v code=%d, want 17", ok, errCode(rep))
	}
	if rep, ok := call(0x123456, makeSend); !ok || errCode(rep) != kernInvalidName {
		t.Fatalf("missing name: ok=%v code=%d, want %d", ok, errCode(rep), kernInvalidName)
	}
	if rep, ok := call(pname, copySend); !ok || errCode(rep) != 17 {
		t.Fatalf("COPY_SEND on recv-only: ok=%v code=%d, want 17", ok, errCode(rep))
	}

	// MAKE_SEND -> returns same name, disposition=moveSend (17), srefs=1.
	rep, ok := call(pname, makeSend)
	if !ok {
		t.Fatal("MAKE_SEND unhandled")
	}
	outName, disp := portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 1 {
		t.Fatalf("MAKE_SEND: out=%#x disp=%d sends=%d, want %#x/%d/1", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// COPY_SEND -> same name, srefs=2.
	rep, _ = call(pname, copySend)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 2 {
		t.Fatalf("COPY_SEND: out=%#x disp=%d sends=%d, want %#x/%d/2", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// MOVE_SEND -> net srefs unchanged (2).
	rep, _ = call(pname, moveSend)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 2 {
		t.Fatalf("MOVE_SEND: out=%#x disp=%d sends=%d, want %#x/%d/2", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// MAKE_SEND_ONCE -> new name, disposition=moveSendOnce (18); then MOVE_SEND_ONCE.
	rep, _ = call(pname, makeSendOnce)
	soName, disp := portReply(rep)
	if soName == 0 || soName == pname || disp != moveSendOnce || !p.names[soName].once {
		t.Fatalf("MAKE_SEND_ONCE: out=%#x disp=%d", soName, disp)
	}
	rep, _ = call(soName, moveSendOnce)
	soName2, disp := portReply(rep)
	if soName2 == 0 || disp != moveSendOnce || p.names[soName] != nil || !p.names[soName2].once {
		t.Fatalf("MOVE_SEND_ONCE: out=%#x disp=%d", soName2, disp)
	}

	// MOVE_RECEIVE -> keeps receive right in task.
	rep, _ = call(pname, moveReceive)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveReceive || !p.names[pname].receive {
		t.Fatalf("MOVE_RECEIVE: out=%#x disp=%d", outName, disp)
	}
}

func TestKeventReadMissingFDAndDeviceCamera(t *testing.T) {
	p := newProcess(t)
	wl := p.kqueue(0x1000)

	// Deleting a missing EVFILT_READ watch without EV_RECEIPT (as libdispatch does after close(fd))
	// must neither record an ignored filter nor enqueue an error.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evDelete | evEnable | evDispatch}})
	if p.ignored[int(filterRead)] != 0 || len(wl.errors) != 0 {
		t.Fatalf("EV_DELETE missing fd without EV_RECEIPT: ignored=%d errors=%+v", p.ignored[int(filterRead)], wl.errors)
	}

	// With EV_RECEIPT, deleting a missing watch reports EV_ERROR + ENOENT.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evDelete | evReceipt}})
	if len(wl.errors) != 1 || wl.errors[0].flags&evError == 0 || wl.errors[0].data != eNOENT {
		t.Fatalf("EV_DELETE missing fd with EV_RECEIPT: errors=%+v, want ENOENT", wl.errors)
	}
	wl.errors = nil

	// EV_ADD on a closed fd reports EV_ERROR + EBADF without counting as ignored.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evAdd}})
	if p.ignored[int(filterRead)] != 0 || len(wl.errors) != 1 || wl.errors[0].flags&evError == 0 || wl.errors[0].data != eBADF {
		t.Fatalf("EV_ADD closed fd: ignored=%d errors=%+v, want EBADF", p.ignored[int(filterRead)], wl.errors)
	}

	// sandbox_check("device-camera") is a valid operation (measured on macOS 27.2.1).
	onMain(func() {
		buf := uint64(dataAddr)
		resAddr := buf
		opAddr := buf + 64
		argAddr := buf + 128
		p.write(resAddr, le64(999))
		p.write(opAddr, append([]byte("device-camera"), 0))
		p.write(argAddr, le64(resAddr, uint64(p.pid), opAddr, 0, 0, 0))
		if errno := p.sandboxCheck([]uint64{0, 2, argAddr}); errno != 0 {
			t.Fatalf("sandboxCheck(device-camera) errno = %d, want 0", errno)
		}
		if got := p.u64(resAddr); got != 0 {
			t.Fatalf("sandboxCheck(device-camera) result = %d, want 0", got)
		}
	})
}
