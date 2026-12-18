package emulator

import (
	"bytes"
	"slices"
	"testing"
)

// testDriver doubles the numbers it is given, reverses the bytes, and reads a byte of its
// client's memory when asked to by method 2.
type testDriver struct {
	opened, closed int
	client         Client
}

func (d *testDriver) Class() string { return "com_example_driver_Test" }

func (d *testDriver) Open(client Client, kind uint32) (UserClient, uint32) {
	if kind != 7 {
		return nil, ioReturnUnsupported
	}
	d.opened++
	d.client = client
	return d, 0
}

func (d *testDriver) Close() { d.closed++ }

func (d *testDriver) Call(call Call) Result {
	switch call.Selector {
	case 1:
		var out Result
		for _, n := range call.Scalars {
			out.Scalars = append(out.Scalars, 2*n)
		}
		for i := len(call.Input) - 1; i >= 0; i-- {
			out.Output = append(out.Output, call.Input[i])
		}
		return out
	case 2:
		data, err := d.client.Read(call.Scalars[0], 1)
		if err != nil {
			return Result{Code: ioReturnBadArgument}
		}
		return Result{Scalars: []uint64{uint64(data[0])}}
	}
	return Result{Code: ioReturnUnsupported}
}

// A process finds a driver by its class, opens it and calls its methods, in the messages
// IOKit.framework sends.
func TestIOKit(t *testing.T) {
	p := newProcess(t)
	driver := &testDriver{}
	p.m.cfg.Drivers = []Driver{driver}
	onMain(func() {
		const out, msg, in_, far = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000, dataAddr + 0x8000
		p.trap(-16, 0x203, rightReceive, out)
		answers := p.u32(out)
		// ask sends a request to a port of the kernel's and returns the answer without its header.
		ask := func(to, id uint32, complex uint32, body []byte) []byte {
			request := append(header(complex|copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}
		// search is a description of services of a class, as IOServiceMatching makes it.
		search := func(class string) []byte {
			d := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
			d = append(append(d, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|uint32(len(class)))...)
			d = xpcPadded(append(d, class...))
			return append(append(bytes.Clone(ndr), le32(uint32(len(d)))...), d...)
		}
		main := le.Uint32(ask(uint32(machHostSelf(p, nil)), 205, 0, nil)[4:])
		if version := ask(main, 2877, 0, nil); le.Uint64(version[12:]) != ioServerVersion {
			t.Errorf("io_server_version: % x", version)
		}
		// A class no driver has: an iterator with nothing in it, and no single service.
		none := le.Uint32(ask(main, 2881, 0, search("com_example_driver_Other"))[4:])
		if next := ask(none, 2802, 0, nil); le.Uint32(next[4:]) != 0 {
			t.Errorf("next of an empty search: % x", next)
		}
		if one := ask(main, 2880, 0, search("com_example_driver_Other")); le.Uint32(one[8:]) != ioReturnNotFound {
			t.Errorf("the one service of an empty search: % x", one)
		}
		found := le.Uint32(ask(main, 2881, 0, search(driver.Class()))[4:])
		service := le.Uint32(ask(found, 2802, 0, nil)[4:])
		if next := ask(found, 2802, 0, nil); service == 0 || le.Uint32(next[4:]) != 0 {
			t.Errorf("the search found %#x, and then % x", service, next)
		}
		if cls := ask(service, 2800, 0, nil); string(cls[20:20+le.Uint32(cls[16:])-1]) != driver.Class() {
			t.Errorf("driver service class: % x", cls)
		}
		// Driver does not declare a superclass, so 2860 stops rather than guessing IOService.
		supBody := append(bytes.Clone(ndr), ioText(driver.Class())...)
		supReq := append(header(copySend|makeSendOnce<<8, uint32(24+len(supBody)), answers, 2860), supBody...)
		le.PutUint32(supReq[8:], main)
		p.write(msg, supReq)
		if _, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(supReq))); stopped == "" {
			t.Errorf("driver superclass query did not stop")
		}
		if eid := ask(service, 2871, 0, nil); le.Uint32(eid[8:]) != 0 || le.Uint64(eid[12:]) <= ioRegistryRootID {
			t.Errorf("driver entry ID: % x", eid)
		}
		// While the matching iterator `found` is still alive, service retain count is 4
		// (IOService link + Mach port + in-flight MIG lookup + iterator); releasing `found` drops it to 3.
		if rc := ask(service, 2830, 0, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 4 {
			t.Errorf("driver retain count with iterator: % x, want 4", rc)
		}
		p.trap(-18, 0x203, uint64(found))
		if rc := ask(service, 2830, 0, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 3 {
			t.Errorf("driver retain count after releasing iterator: % x, want 3", rc)
		}
		if loc := ask(service, 2854, 0, append(bytes.Clone(ndr), ioText(servicePlane)...)); le.Uint32(loc[8:]) != ioReturnNotFound {
			t.Errorf("driver location: % x", loc)
		}
		// open asks for a connection of a type: the task and no properties, as descriptors, first.
		open := func(kind uint32) (connection, code uint32) {
			body := append(le32(2), portDescriptor(0x203, copySend)...)
			body = append(append(body, make([]byte, 11)...), 1, 0, 0, 0, 0)
			body = append(append(append(body, ndr...), le32(kind)...), append(bytes.Clone(ndr), le32(0)...)...)
			answer := ask(service, 2862, bitsComplex, body)
			return le.Uint32(answer[4:]), le.Uint32(answer[24:])
		}
		if connection, code := open(1); connection != 0 || code != ioReturnUnsupported || driver.opened != 0 {
			t.Errorf("open of a type the driver refuses: %#x, %#x", connection, code)
		}
		connection, code := open(7)
		if connection == 0 || code != 0 || driver.opened != 1 || driver.client.PID != p.pid {
			t.Fatalf("open: %#x, %#x; the driver was opened %d times by pid %d", connection, code, driver.opened, driver.client.PID)
		}
		if rc := ask(service, 2830, 0, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 4 {
			t.Errorf("driver retain count with open connection: % x, want 4", rc)
		}
		// io_object_t-only introspection routines on io_connect_t return kIOReturnBadArgument
		// (XNU iokit_lookup_object_port only accepts IKOT_IOKIT_OBJECT, measured on macOS 27.2.1).
		for _, id := range []uint32{2800, 2810, 2830, 2856, 2871} {
			if ans := ask(connection, id, 0, nil); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("connection routine %d: % x, want ioReturnBadArgument", id, ans)
			}
		}
		for _, id := range []uint32{2801, 2813, 2814, 2826, 2829, 2843, 2854} {
			if ans := ask(connection, id, 0, append(bytes.Clone(ndr), ioText(servicePlane)...)); le.Uint32(ans[8:]) != ioReturnBadArgument {
				t.Errorf("connection routine %d: % x, want ioReturnBadArgument", id, ans)
			}
			badCnt := append(bytes.Clone(ndr), le32(0, 0)...)
			if ans := ask(connection, id, 0, badCnt); le.Uint32(ans[8:]) != migBadArguments {
				t.Errorf("connection routine %d with cnt=0: % x, want migBadArguments", id, ans)
			}
		}
		// method calls one: numbers and bytes in the message, or bytes left in memory at inputAt,
		// and room for what comes out in the message or at outputAt.
		method := func(selector uint32, scalars []uint64, input []byte, inputAt, outputAt, outputRoom uint64) []byte {
			body := append(bytes.Clone(ndr), le32(selector, uint32(len(scalars)))...)
			body = append(append(body, le64(scalars...)...), le32(uint32(len(input)))...)
			body = append(append(body, xpcPadded(bytes.Clone(input))...), le64(inputAt, 0)...)
			if inputAt != 0 {
				le.PutUint64(body[len(body)-8:], 5000)
			}
			body = append(append(body, le32(ioInbandMax, ioScalarMax)...), le64(outputAt, outputRoom)...)
			return ask(connection, 2865, 0, body)[8:] // after the NDR record
		}
		got := method(1, []uint64{3, 40}, []byte("abcde"), 0, 0, 0)
		if le.Uint32(got) != 0 || le.Uint32(got[4:]) != 5 || string(got[8:13]) != "edcba" || le.Uint32(got[16:]) != 2 || le.Uint64(got[20:]) != 6 || le.Uint64(got[28:]) != 80 {
			t.Errorf("method 1: % x", got)
		}
		// Too much to travel in a message goes in and comes out through the caller's memory.
		large := bytes.Repeat([]byte("0123456789"), 500)
		p.write(far, large)
		got = method(1, nil, nil, far, far+0x4000, 8192)
		back := p.read(far+0x4000, 5000)
		if le.Uint32(got) != 0 || le.Uint32(got[4:]) != 0 || le.Uint64(got[12:]) != 5000 || back[0] != '9' || back[4999] != '0' {
			t.Errorf("method 1 through memory: % x, %q…%q", got, back[:3], back[4997:])
		}
		// A driver reads its client's memory, and its refusals arrive as they are.
		if got = method(2, []uint64{far + 3}, nil, 0, 0, 0); le.Uint32(got) != 0 || le.Uint64(got[12:]) != '3' {
			t.Errorf("method 2: % x", got)
		}
		if got = method(2, []uint64{nowhere}, nil, 0, 0, 0); le.Uint32(got) != ioReturnBadArgument {
			t.Errorf("method 2 of memory the client does not have: % x", got)
		}
		if got = method(9, nil, nil, 0, 0, 0); le.Uint32(got) != ioReturnUnsupported {
			t.Errorf("a method the driver does not have: % x", got)
		}
		// The connection is closed once, by the last right to it going.
		p.trap(-18, 0x203, uint64(connection))
		if driver.closed != 1 {
			t.Errorf("after the connection's right went, the driver was closed %d times", driver.closed)
		}
		if x0, _, _ := p.trap(-31, msg, machSendMsg, 24); x0 == 0 {
			t.Errorf("a request to a connection that is gone was taken")
		}
		if rc := ask(service, 2830, 0, nil); le.Uint32(rc[8:]) != 0 || le.Uint32(rc[12:]) != 3 {
			t.Errorf("driver retain count after closing connection: % x, want 3", rc)
		}
	})
}

func TestIODictionary(t *testing.T) {
	d := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|3, ioSymbolType<<24|2)
	d = append(append(d, 'a', 0, 0, 0), le32(ioStringType<<24|3)...)
	d = append(append(d, 'x', 'y', 'z', 0), le32(ioSymbolType<<24|2)...)
	d = append(append(d, 'b', 0, 0, 0), le32(ioNumberType<<24|64)...)
	d = append(append(d, le64(77)...), le32(ioSymbolType<<24|2)...)
	d = append(append(d, 'c', 0, 0, 0), le32(ioLast|ioBooleanType<<24|1)...)
	got, ok := ioDictionary(d)
	if !ok || len(got) != 3 || got["a"] != "xyz" || got["b"] != uint64(77) || got["c"] != true {
		t.Errorf("read %v %v", got, ok)
	}
	for name, bad := range map[string][]byte{"cut short": d[:len(d)-6], "no magic": d[4:], "an array": le32(ioSerializeMagic, ioLast|0x02<<24)} {
		if got, ok := ioDictionary(bad); ok {
			t.Errorf("%s was read as %v", name, got)
		}
	}
}

func TestDuplicateDriverRegistryIDs(t *testing.T) {
	p := newProcess(t)
	d1, d2 := &testDriver{}, &testDriver{}
	p.m.cfg.Drivers = []Driver{d1, d2}
	onMain(func() {
		const out, msg, in_ = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000
		p.trap(-16, 0x203, rightReceive, out)
		answers := p.u32(out)
		ask := func(to, id uint32, body []byte) []byte {
			t.Helper()
			request := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}
		class := d1.Class()
		desc := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
		desc = append(append(desc, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|uint32(len(class)))...)
		desc = xpcPadded(append(desc, class...))
		searchBody := append(append(bytes.Clone(ndr), le32(uint32(len(desc)))...), desc...)

		main := le.Uint32(ask(uint32(machHostSelf(p, nil)), 205, nil)[4:])
		lookupIDs := func() (uint64, uint64) {
			iter := le.Uint32(ask(main, 2881, searchBody)[4:])
			s1 := le.Uint32(ask(iter, 2802, nil)[4:])
			s2 := le.Uint32(ask(iter, 2802, nil)[4:])
			if s1 == 0 || s2 == 0 || le.Uint32(ask(iter, 2802, nil)[4:]) != 0 {
				t.Fatalf("expected 2 matching services, got %#x %#x", s1, s2)
			}
			id1 := le.Uint64(ask(s1, 2871, nil)[12:])
			id2 := le.Uint64(ask(s2, 2871, nil)[12:])
			return id1, id2
		}
		id1, id2 := lookupIDs()
		if id1 <= ioRegistryRootID || id2 <= ioRegistryRootID || id1 == id2 {
			t.Fatalf("duplicate-class driver IDs not unique: %#x, %#x", id1, id2)
		}
		again1, again2 := lookupIDs()
		if again1 != id1 || again2 != id2 {
			t.Errorf("driver IDs not stable across lookups: (%#x, %#x) vs (%#x, %#x)", again1, again2, id1, id2)
		}
	})
}

func TestKextServiceInPlane(t *testing.T) {
	p := newProcess(t)
	reqBody := func(plane string) []byte {
		body := make([]byte, 32)
		return append(body, ioText(plane)...)
	}
	for _, class := range []string{"IOSurfaceRoot", "com_apple_driver_FairPlayIOKit"} {
		s := kextService{class: class}
		for plane, want := range map[string]uint32{
			servicePlane: 1,
			"":           1,
			"Unknown":    1,
			dtPlane:      0,
			powerPlane:   0,
		} {
			reply, ok := s.request(p, 2829, reqBody(plane))
			if !ok || len(reply.body) != 16 || le.Uint32(reply.body[8:]) != 0 || le.Uint32(reply.body[12:]) != want {
				t.Errorf("%s 2829(%q) = (body=% x ok=%v), want %d", class, plane, reply.body, ok, want)
			}
		}
		bad := append(make([]byte, 32), le32(0, 0)...)
		if reply, ok := s.request(p, 2829, bad); !ok || le.Uint32(reply.body[8:]) != migBadArguments {
			t.Errorf("%s 2829 cnt=0 = (body=% x ok=%v), want migBadArguments", class, reply.body, ok)
		}
	}
	// An unmeasured kext service class must report unhandled rather than guessing plane membership.
	unmeasured := kextService{class: "com_example_UnmeasuredKext"}
	if reply, ok := unmeasured.request(p, 2829, reqBody(servicePlane)); ok {
		t.Errorf("unmeasured kextService 2829 = (body=% x ok=%v), want unhandled", reply.body, ok)
	}
}

func TestKextServiceIDsAndRetainCounts(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	surf := k.mallocZero(64)
	fp := k.mallocZero(64)
	k.services["IOSurfaceRoot"] = surf
	k.services["com_apple_driver_FairPlayIOKit"] = fp
	k.drivers["IOSurfaceRoot"] = surf
	k.drivers["com_apple_driver_FairPlayIOKit"] = fp
	k.registered[surf] = true
	k.registered[fp] = true
	const openFn = kextImageBase + 0x10000
	k.mapZero(openFn, pageSize, protAll)
	var nextClient uint64 = 0x50000
	k.patchAddr(openFn, "__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient", func(k *kextHost) {
		nextClient += 0x100
		k.write(k.x(5), le64(nextClient))
		k.setX(0, 0)
	})
	k.symByName["__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient"] = openFn
	// The kernel numbers its entries from the one after Root's; here each by where it is.
	idFn := openFn + 0x10
	k.patchAddr(idFn, "__ZN15IORegistryEntry18getRegistryEntryIDEv", func(k *kextHost) {
		k.setX(0, ioRegistryRootID+1+k.x(0)>>4&0xffff)
	})
	k.symByName["__ZN15IORegistryEntry18getRegistryEntryIDEv"] = idFn
	p.m.kext = k

	onMain(func() {
		const out, msg, in_ = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000
		p.trap(-16, 0x203, rightReceive, out)
		answers := p.u32(out)
		ask := func(to, id, complex uint32, body []byte) []byte {
			t.Helper()
			request := append(header(complex|copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %s", id, to, x0, stopped)
			}
			p.write(in_, make([]byte, 8192))
			if x0, _, _ := p.trap(-31, in_, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || p.u32(in_+20) != id+100 {
				t.Fatalf("answer to request %d: %#x, id %d", id, x0, p.u32(in_+20))
			}
			return p.read(in_+24, uint64(p.u32(in_+4)-24))
		}
		search := func(class string) []byte {
			d := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
			d = append(append(d, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|uint32(len(class)))...)
			d = xpcPadded(append(d, class...))
			return append(append(bytes.Clone(ndr), le32(uint32(len(d)))...), d...)
		}
		openConn := func(svc uint32) uint32 {
			t.Helper()
			body := append(le32(2), portDescriptor(0x203, copySend)...)
			body = append(append(body, make([]byte, 11)...), 1, 0, 0, 0, 0)
			body = append(append(append(body, ndr...), le32(0)...), append(bytes.Clone(ndr), le32(0)...)...)
			answer := ask(svc, 2862, bitsComplex, body)
			conn, code := le.Uint32(answer[4:]), le.Uint32(answer[24:])
			if conn == 0 || code != 0 {
				t.Fatalf("open %#x: conn=%#x code=%#x", svc, conn, code)
			}
			return conn
		}
		retainCount := func(svc uint32) uint32 {
			t.Helper()
			rc := ask(svc, 2830, 0, nil)
			if le.Uint32(rc[8:]) != 0 {
				t.Fatalf("2830 on %#x: % x", svc, rc)
			}
			return le.Uint32(rc[12:])
		}
		entryID := func(svc uint32) uint64 {
			t.Helper()
			eid := ask(svc, 2871, 0, nil)
			if le.Uint32(eid[8:]) != 0 {
				t.Fatalf("2871 on %#x: % x", svc, eid)
			}
			return le.Uint64(eid[12:])
		}

		main := le.Uint32(ask(uint32(machHostSelf(p, nil)), 205, 0, nil)[4:])

		// Superclasses for both kext services are IOService.
		for _, class := range []string{"IOSurfaceRoot", "com_apple_driver_FairPlayIOKit"} {
			sup := ask(main, 2860, 0, append(bytes.Clone(ndr), ioText(class)...))
			if le.Uint32(sup[8:]) != 0 || string(sup[20:20+le.Uint32(sup[16:])-1]) != "IOService" {
				t.Errorf("2860(%s) = % x, want IOService", class, sup)
			}
		}

		// Look up both services via iterators and verify distinct, stable registry entry IDs.
		surfIter := le.Uint32(ask(main, 2881, 0, search("IOSurfaceRoot"))[4:])
		surf := le.Uint32(ask(surfIter, 2802, 0, nil)[4:])
		fpIter := le.Uint32(ask(main, 2881, 0, search("com_apple_driver_FairPlayIOKit"))[4:])
		fp := le.Uint32(ask(fpIter, 2802, 0, nil)[4:])
		if surf == 0 || fp == 0 || surf == fp {
			t.Fatalf("expected distinct service ports, got surf=%#x fp=%#x", surf, fp)
		}

		surfID := entryID(surf)
		fpID := entryID(fp)
		if surfID <= ioRegistryRootID || fpID <= ioRegistryRootID || surfID == fpID {
			t.Fatalf("expected distinct kext registry IDs > %#x, got surf=%#x fp=%#x", ioRegistryRootID, surfID, fpID)
		}
		// IOCoreSurfaceRoot matches the same IOSurfaceRoot service and ID.
		coreSurf := le.Uint32(ask(main, 2880, 0, search("IOCoreSurfaceRoot"))[4:])
		if got := entryID(coreSurf); got != surfID {
			t.Errorf("IOCoreSurfaceRoot ID = %#x, want %#x", got, surfID)
		}
		// Repeated lookup of FairPlayIOKit keeps the same ID.
		fpAgain := le.Uint32(ask(main, 2880, 0, search("com_apple_driver_FairPlayIOKit"))[4:])
		if got := entryID(fpAgain); got != fpID {
			t.Errorf("FairPlayIOKit second lookup ID = %#x, want %#x", got, fpID)
		}

		// Iterator retain counts are tracked independently per service.
		if got := retainCount(surf); got != 4 {
			t.Errorf("IOSurfaceRoot retain count with surfIter = %d, want 4", got)
		}
		if got := retainCount(fp); got != 4 {
			t.Errorf("FairPlayIOKit retain count with fpIter = %d, want 4", got)
		}
		p.trap(-18, 0x203, uint64(surfIter))
		if got := retainCount(surf); got != 3 {
			t.Errorf("IOSurfaceRoot retain count after releasing surfIter = %d, want 3", got)
		}
		if got := retainCount(fp); got != 4 {
			t.Errorf("FairPlayIOKit retain count after releasing surfIter = %d, want 4", got)
		}
		p.trap(-18, 0x203, uint64(fpIter))
		if got := retainCount(fp); got != 3 {
			t.Errorf("FairPlayIOKit retain count after releasing fpIter = %d, want 3", got)
		}

		// Open connection retain counts are tracked independently per service.
		surfConn := openConn(surf)
		if got := retainCount(surf); got != 4 {
			t.Errorf("IOSurfaceRoot retain count with surfConn = %d, want 4", got)
		}
		if got := retainCount(fp); got != 3 {
			t.Errorf("FairPlayIOKit retain count with surfConn = %d, want 3", got)
		}
		fpConn := openConn(fp)
		if got := retainCount(surf); got != 4 {
			t.Errorf("IOSurfaceRoot retain count with both conns = %d, want 4", got)
		}
		if got := retainCount(fp); got != 4 {
			t.Errorf("FairPlayIOKit retain count with fpConn = %d, want 4", got)
		}
		if ans := ask(surfConn, 2816, 0, nil); le.Uint32(ans[8:]) != 0 {
			t.Errorf("2816(surfConn) = % x, want 0", ans)
		}
		if got := retainCount(surf); got != 3 {
			t.Errorf("IOSurfaceRoot retain count after closing surfConn = %d, want 3", got)
		}
		if got := retainCount(fp); got != 4 {
			t.Errorf("FairPlayIOKit retain count after closing surfConn = %d, want 4", got)
		}
		p.trap(-18, 0x203, uint64(fpConn))
		if got := retainCount(fp); got != 3 {
			t.Errorf("FairPlayIOKit retain count after releasing fpConn = %d, want 3", got)
		}

		// 2829 (io_registry_entry_in_plane) over MIG for both services.
		for name, svc := range map[string]uint32{"IOSurfaceRoot": surf, "com_apple_driver_FairPlayIOKit": fp} {
			for plane, want := range map[string]uint32{
				servicePlane: 1,
				"":           1,
				"Unknown":    1,
				dtPlane:      0,
				powerPlane:   0,
			} {
				ans := ask(svc, 2829, 0, append(bytes.Clone(ndr), ioText(plane)...))
				if le.Uint32(ans[8:]) != 0 || le.Uint32(ans[12:]) != want {
					t.Errorf("%s 2829(%q) = % x, want %d", name, plane, ans, want)
				}
			}
		}
	})
}

func TestIOKitSetProperties(t *testing.T) {
	p := newProcess(t)
	root := &ioEntry{name: "Root", root: true, id: 0x100000100}
	dev := &ioEntry{name: "device-tree", parent: root, id: 0x100000101}
	chosen := &ioEntry{name: "chosen", parent: dev, id: 0x100000102}
	options := &ioEntry{name: "options", parent: dev, id: 0x100000103}
	root.children = []*ioEntry{dev}
	dev.children = []*ioEntry{chosen, options}

	makeReq := func(bufAddr uint64, oolSize, cnt uint32, descKind byte) []byte {
		body := make([]byte, 56)
		le.PutUint32(body[0:], bitsComplex)
		le.PutUint32(body[4:], uint32(len(body)))
		le.PutUint32(body[20:], 2828)
		le.PutUint32(body[24:], 1) // 1 descriptor
		le.PutUint64(body[28:], bufAddr)
		body[28+11] = descKind
		le.PutUint32(body[28+12:], oolSize)
		le.PutUint32(body[52:], cnt)
		return body
	}
	replyCode := func(rep migReply) uint32 {
		if len(rep.body) < 12 {
			t.Fatalf("short reply body: % x", rep.body)
		}
		return le.Uint32(rep.body[8:])
	}

	onMain(func() {
		buf := uint64(dataAddr)
		send := func(obj kernelObject, payload []byte) (retCode, result uint32) {
			if len(payload) > 0 {
				p.write(buf, payload)
			}
			rep, ok := obj.request(p, 2828, makeReq(buf, uint32(len(payload)), uint32(len(payload)), 1))
			if !ok {
				t.Fatalf("2828 on %T was unhandled", obj)
			}
			rc := replyCode(rep)
			if rc != 0 {
				return rc, 0
			}
			if len(rep.body) < 16 {
				t.Fatalf("2828 reply missing result word: % x", rep.body)
			}
			return 0, le.Uint32(rep.body[12:])
		}

		// Wire validation: mismatched count -> MIG_BAD_ARGUMENTS; oversized -> kIOReturnMessageTooLarge.
		if rep, ok := chosen.request(p, 2828, makeReq(buf, 10, 20, 1)); !ok || replyCode(rep) != migBadArguments {
			t.Fatalf("mismatched cnt: ok=%v code=%#x, want migBadArguments", ok, replyCode(rep))
		}
		if rep, ok := chosen.request(p, 2828, makeReq(buf, 10, 10, 0)); !ok || replyCode(rep) != migBadArguments {
			t.Fatalf("wrong desc kind: ok=%v code=%#x, want migBadArguments", ok, replyCode(rep))
		}
		over := uint32(ioInbandMax*1024 + 1)
		if rep, ok := chosen.request(p, 2828, makeReq(buf, over, over, 1)); !ok || replyCode(rep) != ioReturnMessageTooLarge {
			t.Fatalf("oversized cnt: ok=%v code=%#x, want ioReturnMessageTooLarge", ok, replyCode(rep))
		}

		// Non-IORegistryEntry ports (IOUserIterator, ioConnection) return kIOReturnBadArgument.
		iter := newIOIterator(p.m, nil)
		validBin := serializeIODict([]ioProp{{"foo", "bar"}})
		p.write(buf, validBin)
		if rep, ok := iter.request(p, 2828, makeReq(buf, uint32(len(validBin)), uint32(len(validBin)), 1)); !ok || replyCode(rep) != ioReturnBadArgument {
			t.Fatalf("iterator 2828: ok=%v code=%#x, want ioReturnBadArgument", ok, replyCode(rep))
		}
		conn := &ioConnection{}
		if rep, ok := conn.request(p, 2828, makeReq(buf, uint32(len(validBin)), uint32(len(validBin)), 1)); !ok || replyCode(rep) != ioReturnBadArgument {
			t.Fatalf("connection 2828: ok=%v code=%#x, want ioReturnBadArgument", ok, replyCode(rep))
		}

		// Root, device, and unmatched DT entries return kIOReturnUnsupported for valid XML/binary,
		// and kIOReturnBadArgument for invalid/empty payloads.
		for _, entry := range []*ioEntry{root, dev, chosen} {
			if rc, res := send(entry, validBin); rc != 0 || res != ioReturnUnsupported {
				t.Errorf("%s binary: rc=%#x res=%#x, want 0/%#x", entry.name, rc, res, ioReturnUnsupported)
			}
			if rc, res := send(entry, []byte("<dict><key>foo</key><string>bar</string></dict>\x00")); rc != 0 || res != ioReturnUnsupported {
				t.Errorf("%s xml: rc=%#x res=%#x, want 0/%#x", entry.name, rc, res, ioReturnUnsupported)
			}
			if rc, res := send(entry, []byte("not xml")); rc != 0 || res != ioReturnBadArgument {
				t.Errorf("%s bad xml: rc=%#x res=%#x, want 0/%#x", entry.name, rc, res, ioReturnBadArgument)
			}
			if rc, res := send(entry, nil); rc != 0 || res != ioReturnBadArgument {
				t.Errorf("%s empty: rc=%#x res=%#x, want 0/%#x", entry.name, rc, res, ioReturnBadArgument)
			}
		}

		// IOPMrootDomain checks Boolean true, not just presence. Root
		// without it can set a single alarm, never a group of settings.
		power := powerRoot{}
		if rep, ok := power.request(p, 2828, makeReq(buf, 10, 20, 1)); !ok || replyCode(rep) != migBadArguments {
			t.Fatal("power root accepted mismatched property counts")
		}
		checkPower := func(want uint32, props ...ioProp) {
			t.Helper()
			if rc, res := send(power, serializeIODict(props)); rc != 0 || res != want {
				t.Errorf("power properties %v: got %#x/%#x, want 0/%#x", props, rc, res, want)
			}
		}
		flag := ioProp{"Standby Enabled", true}
		alarm := ioProp{"PowerByCalendarDate", []byte{1, 2}}
		uid := p.uid
		p.uid = 501
		p.entitlements = `<plist><dict><key>` + powerSetEntitlement + `</key><false/></dict></plist>`
		checkPower(ioReturnNotPermitted, flag)
		checkPower(ioReturnNotPrivileged, alarm)
		p.uid = 0
		checkPower(ioReturnNotPermitted, flag)
		checkPower(ioReturnNotPermitted, alarm, flag)
		if p.m.powerFlags != nil || p.m.powerSettings != nil {
			t.Fatal("denied power write changed state")
		}
		checkPower(0, alarm)
		p.uid = uid
		p.entitlementsDER = derCE(derMap(derPair(powerSetEntitlement, derBool(true))))
		checkPower(0, flag, ioProp{"SleepWakeUUID", "next"}, ioProp{"SleepDisabled", false})
		checkPower(0, ioProp{"Standby Enabled", "wrong type"}, ioProp{"SleepWakeUUID", false})
		decoded, _ := ioUnserializeBinary(serializeIODict(p.powerProperties()))
		public, ok := decoded.(map[string]any)
		if !ok || public[flag.name] != true || public["SleepDisabled"] != false || public[alarm.name] != nil || public["SleepWakeUUID"] != nil {
			t.Fatalf("unexpected public settings: %v", public)
		}
		if p.m.queuedSleepUUID != "next" || !bytes.Equal(p.m.powerSettings[alarm.name].([]byte), []byte{1, 2}) {
			t.Fatal("lost queued UUID or alarm")
		}
		p.entitlements, p.entitlementsDER = "", nil

		// IODeviceTree:/options (IODTNVRAM) unprivileged semantics (measured natively on macOS 27.2.1).
		if rc, res := send(options, serializeIODict(nil)); rc != 0 || res != 0 {
			t.Errorf("options empty dict: rc=%#x res=%#x, want 0/0", rc, res)
		}
		if rc, res := send(options, append(le32(ioSerializeMagic), serializeIOVal("str", true)...)); rc != 0 || res != ioReturnBadArgument {
			t.Errorf("options non-dict: rc=%#x res=%#x, want 0/%#x", rc, res, ioReturnBadArgument)
		}
		if rc, res := send(options, validBin); rc != 0 || res != ioReturnNotPrivileged {
			t.Errorf("options unpriv write: rc=%#x res=%#x, want 0/%#x", rc, res, ioReturnNotPrivileged)
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-SYNCNOW-PROPERTY", "k"}})); rc != 0 || res != 0 {
			t.Errorf("options sync string: rc=%#x res=%#x, want 0/0", rc, res)
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-SYNCNOW-PROPERTY", uint64(1)}})); rc != 0 || res != ioReturnError {
			t.Errorf("options sync non-string: rc=%#x res=%#x, want 0/%#x", rc, res, ioReturnError)
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-DELETE-PROPERTY", "foo"}})); rc != 0 || res != 0 {
			t.Errorf("options unpriv delete: rc=%#x res=%#x, want 0/0", rc, res)
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-DELETE-PROPERTY-WRET", "foo"}})); rc != 0 || res != ioReturnNotPrivileged {
			t.Errorf("options unpriv delete-wret: rc=%#x res=%#x, want 0/%#x", rc, res, ioReturnNotPrivileged)
		}

		// Entitled/root write, readback, and delete on IODeviceTree:/options.
		p.entitlements = `<plist><dict><key>com.apple.private.iokit.nvram-write-access</key><true/></dict></plist>`
		if rc, res := send(options, serializeIODict([]ioProp{{"user_language_enum", []byte("9")}})); rc != 0 || res != 0 {
			t.Fatalf("options entitled write: rc=%#x res=%#x, want 0/0", rc, res)
		}
		raw, found := property(options.properties, "user_language_enum")
		if !found || string(raw) != "9" {
			t.Fatalf("options readback = (%q, %v), want (\"9\", true)", raw, found)
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-DELETE-PROPERTY-WRET", "user_language_enum"}})); rc != 0 || res != 0 {
			t.Fatalf("options entitled delete-wret: rc=%#x res=%#x, want 0/0", rc, res)
		}
		if _, found := property(options.properties, "user_language_enum"); found {
			t.Fatal("user_language_enum still present after delete")
		}
		if rc, res := send(options, serializeIODict([]ioProp{{"IONVRAM-DELETE-PROPERTY-WRET", "user_language_enum"}})); rc != 0 || res != ioReturnNotFound {
			t.Fatalf("options entitled delete-wret absent: rc=%#x res=%#x, want 0/%#x", rc, res, ioReturnNotFound)
		}

		// Binary unserializer edge cases: ioRefType to populated array, cyclic ref rejection,
		// non-NUL symbol rejection, and XML consecutive <key> rejection.
		// Build: array(2) { array(1) { string("x") }, ref(1) } -> objs[0]=outer, objs[1]=inner, objs[2]="x".
		arrRefBin := slices.Concat(
			le32(ioSerializeMagic),
			le32(ioLast|ioArrayType<<24|2),
			le32(ioArrayType<<24|1),
			le32(ioLast|ioStringType<<24|1),
			[]byte("x\x00\x00\x00"),
			le32(ioLast|ioRefType<<24|1),
		)
		if v, _, ok := ioUnserialize(arrRefBin); !ok {
			t.Fatal("ioUnserialize(arrRefBin) failed")
		} else if outer, ok := v.([]any); !ok || len(outer) != 2 {
			t.Fatalf("arrRefBin outer = %#v", v)
		} else if refArr, ok := outer[1].([]any); !ok || len(refArr) != 1 || refArr[0] != "x" {
			t.Fatalf("arrRefBin ref element = %#v, want [\"x\"]", outer[1])
		}
		// Cyclic ref to outer array (index 0) must be rejected.
		cyclicBin := slices.Concat(
			le32(ioSerializeMagic),
			le32(ioLast|ioArrayType<<24|1),
			le32(ioLast|ioRefType<<24|0),
		)
		if _, _, ok := ioUnserialize(cyclicBin); ok {
			t.Fatal("ioUnserialize accepted cyclic ioRefType")
		}
		// Non-NUL terminated OSSymbol must be rejected.
		badSymBin := slices.Concat(
			le32(ioSerializeMagic),
			le32(ioLast|ioSymbolType<<24|3),
			[]byte("abc\x00"),
		)
		if _, _, ok := ioUnserialize(badSymBin); ok {
			t.Fatal("ioUnserialize accepted non-NUL terminated ioSymbolType")
		}
		// Consecutive XML <key> tags without a value must be rejected.
		if _, _, ok := ioUnserialize([]byte("<dict><key>a</key><key>b</key><string>v</string></dict>")); ok {
			t.Fatal("ioUnserializeXML accepted consecutive <key> elements")
		}

		// OOL dealloc=TRUE cleanup on rejected iterator/connection 2828 requests.
		oolPage, ok := p.alloc(pageSize, allocation{})
		if !ok {
			t.Fatal("p.alloc failed")
		}
		p.write(oolPage, validBin)
		deallocReq := makeReq(oolPage, uint32(len(validBin)), uint32(len(validBin)), 1)
		deallocReq[28+8] = 1 // deallocate = TRUE
		if rep, ok := iter.request(p, 2828, deallocReq); !ok || replyCode(rep) != ioReturnBadArgument {
			t.Fatalf("iterator 2828 dealloc: ok=%v code=%#x", ok, replyCode(rep))
		}
		if p.isMapped(oolPage) {
			t.Fatal("iterator 2828 with dealloc=TRUE did not unmap OOL page")
		}
	})
}

func TestIOResourcesPropertiesBinBuf(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, msg, in, bufAddr = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000, dataAddr + 0x6000
		p.trap(-16, uint64(machTaskSelf(p, nil)), rightReceive, out)
		answers := p.u32(out)
		ask := func(to, id uint32, body []byte) []byte {
			request := append(header(copySend|makeSendOnce<<8, uint32(24+len(body)), answers, id), body...)
			le.PutUint32(request[8:], to)
			p.write(msg, request)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(request))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d to %#x: %#x %q", id, to, x0, stopped)
			}
			p.write(in, make([]byte, 8192))
			if x0, _, stopped := p.trap(-31, in, machRcvMsg|machRcvTimeout, 0, 8192, uint64(answers), 0); x0 != 0 || stopped != "" || p.u32(in+20) != id+100 {
				t.Fatalf("answer to request %d: %#x %q id %d", id, x0, stopped, p.u32(in+20))
			}
			return p.read(in+24, uint64(p.u32(in+4)-24))
		}

		p.m.resources = map[string]any{"CustomRes": true}
		main := le.Uint32(ask(uint32(machHostSelf(p, nil)), 205, nil)[4:])
		match := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
		match = append(append(match, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|11)...)
		match = xpcPadded(append(match, "IOResources"...))
		searchBody := append(append(bytes.Clone(ndr), le32(uint32(len(match)))...), match...)
		resPort := le.Uint32(ask(main, 2880, searchBody)[4:])
		if resPort == 0 {
			t.Fatalf("IOResources service port is 0")
		}
		rep := ask(resPort, 2888, append(bytes.Clone(ndr), le64(bufAddr, 4096)...))
		if code := le.Uint32(rep[8:]); code != 0 {
			t.Fatalf("IOResources 2888 ret=%#x", code)
		}
		val, _, ok := ioUnserialize(p.read(bufAddr, uint64(le.Uint32(rep[12:]))))
		if !ok {
			t.Fatalf("IOResources 2888 invalid serialized dict")
		}
		dict := val.(map[string]any)
		for k, want := range map[string]any{"IOKit": "IOService", "IOBSD": "IOService", "CustomRes": true} {
			if dict[k] != want {
				t.Errorf("IOResources 2888[%q] = %#v, want %#v", k, dict[k], want)
			}
		}
	})
}

func TestServiceMatchTableWire(t *testing.T) {
	s := kextService{}
	for _, tc := range []struct {
		count uint32
		size  int
	}{
		{8, 4}, {4, 8}, {3, 3}, {ioInbandMax + 4, ioInbandMax + 4},
	} {
		body := make([]byte, 36+tc.size)
		le.PutUint32(body[32:], tc.count)
		if reply, ok := s.request(nil, 2882, body); !ok || le.Uint32(reply.body[8:]) != migBadArguments {
			t.Errorf("match count %d, buffer %d: %x, handled %v", tc.count, tc.size, reply.body, ok)
		}
	}
}

func TestIOServiceCloseRejectsServicePorts(t *testing.T) {
	p := newProcess(t)
	for _, service := range []kernelObject{&ioEntry{}, ioService{}, powerRoot{}, ioResources{}, kextService{}} {
		reply, ok := service.request(p, 2816, nil)
		if !ok || len(reply.body) != 12 || le.Uint32(reply.body[8:]) != ioReturnBadArgument {
			t.Errorf("%T close: handled=%t body=%x", service, ok, reply.body)
		}
	}
}

// setterClient is a user client that takes properties set on its connection.
type setterClient struct {
	UserClient
	got [][]byte
}

func (c *setterClient) SetProperties(p *Process, data []byte) (uint32, bool) {
	c.got = append(c.got, slices.Clone(data))
	return 0, true
}

// io_connect_set_properties hands what was sent to the user client as it was, for the kernel's
// own OSUnserializeXML to read, and of a connection that is closed is kIOReturnBadArgument
// before what was sent is read (CHECK(IOUserClient) of is_io_connect_set_properties).
func TestConnectSetProperties(t *testing.T) {
	p := newProcess(t)
	makeReq := func(bufAddr uint64, oolSize, cnt uint32) []byte {
		body := make([]byte, 56)
		le.PutUint32(body[0:], bitsComplex)
		le.PutUint32(body[4:], uint32(len(body)))
		le.PutUint32(body[20:], 2821)
		le.PutUint32(body[24:], 1)
		le.PutUint64(body[28:], bufAddr)
		body[28+11] = 1
		le.PutUint32(body[28+12:], oolSize)
		le.PutUint32(body[52:], cnt)
		return body
	}
	onMain(func() {
		buf := uint64(dataAddr)
		hex := []byte(`<dict><key>a</key><data format="hex">0102</data></dict>` + "\x00")
		p.write(buf, hex)
		c := &setterClient{}
		conn := &ioConnection{client: c}
		if rep, ok := conn.request(p, 2821, makeReq(buf, uint32(len(hex)), uint32(len(hex)))); !ok || len(rep.body) < 16 || le.Uint32(rep.body[12:]) != 0 {
			t.Fatalf("open connection: ok=%v reply % x", ok, rep.body)
		}
		if len(c.got) != 1 || !bytes.Equal(c.got[0], hex) {
			t.Fatalf("the client was given %q, want what was sent", c.got)
		}
		conn.closed = true
		over := uint32(ioInbandMax*1024 + 1)
		if rep, ok := conn.request(p, 2821, makeReq(buf, over, over)); !ok || le.Uint32(rep.body[8:]) != ioReturnBadArgument {
			t.Fatalf("closed connection: ok=%v reply % x, want kIOReturnBadArgument", ok, rep.body)
		}
		if len(c.got) != 1 {
			t.Fatalf("a closed connection's client was given properties")
		}
	})
}
