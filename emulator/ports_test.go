package emulator

import (
	"bytes"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestXPCRoundTrip(t *testing.T) {
	sent := (&xpcDictionary{}).set("name", "com.example.service").set("type", uint64(7)).set("flags", int64(-2)).
		set("instance", []byte{1, 2, 3, 4, 5}).set("yes", true).set("port", xpcPort{xpcSend, 0x1234}).set("nothing", nil).
		set("list", []any{"one", int64(2)}).set("none", []any{}).set("uuid", xpcUUIDValue{15: 1})
	data, rights := xpcEncode(sent)
	if len(data)%4 != 0 || len(rights) != 1 || rights[0].name != 0x1234 {
		t.Errorf("encoded to %d bytes with rights %v", len(data), rights)
	}
	got, err := xpcDecode(data, []uint32{0x1234})
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != sent.String() || got.string("name") != "com.example.service" || got.uint("type") != 7 || got.values["flags"] != int64(-2) ||
		!bytes.Equal(got.values["instance"].([]byte), []byte{1, 2, 3, 4, 5}) || got.values["port"] != (xpcPort{xpcSend, 0x1234}) || got.values["uuid"] != (xpcUUIDValue{15: 1}) {
		t.Errorf("decoded %v, sent %v", got, sent)
	}
	for name, bad := range map[string][]byte{
		"cut short":        data[:len(data)-6],
		"another version":  append(le32(xpcMagic, 4), data[8:]...),
		"not a dictionary": append(le32(xpcMagic, xpcVersion), le32(xpcBool, 1)...),
		"unknown type":     append(le32(xpcMagic, xpcVersion), le32(0x77000)...),
	} {
		if d, err := xpcDecode(bad, nil); err == nil {
			t.Errorf("%s decoded to %v", name, d)
		}
	}
}

func TestPorts(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, msg, in = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x400
		allocate := func() uint32 {
			if x0, _, stopped := p.trap(-16, 0x203, rightReceive, out); x0 != 0 || stopped != "" {
				t.Errorf("mach_port_allocate: %#x %s", x0, stopped)
			}
			return p.u32(out)
		}
		send := func(to, reply, bits, id uint32, text string) uint64 {
			body := append(header(bits, 0, reply, id), text...)
			le.PutUint32(body[8:], to)
			p.write(msg, body)
			x0, _, _ := p.trap(-31, msg, machSendMsg, uint64(len(body)))
			return x0
		}
		receive := func(from uint32, option uint64) uint64 {
			p.write(in, make([]byte, 256))
			x0, _, _ := p.trap(-31, in, machRcvMsg|option, 0, 256, uint64(from), 0)
			return x0
		}

		// A message waits in its port's queue, and arrives with its header turned around and a trailer.
		a, b := allocate(), allocate()
		if r := receive(a, machRcvTimeout); r != rcvTimedOut {
			t.Errorf("receive from an empty port, not waiting: %#x", r)
		}
		if r := send(a, b, makeSend|makeSendOnce<<8, 7, "hello123"); r != 0 {
			t.Errorf("send: %#x", r)
		}
		if r := receive(a, machRcvTimeout); r != 0 {
			t.Errorf("receive: %#x", r)
		}
		got := p.read(in, 24+8+8)
		once := le.Uint32(got[8:])
		if le.Uint32(got) != moveSendOnce|moveSend<<8 || le.Uint32(got[4:]) != 32 || le.Uint32(got[12:]) != a || le.Uint32(got[20:]) != 7 ||
			string(got[24:32]) != "hello123" || le.Uint32(got[36:]) != 8 {
			t.Errorf("received % x", got)
		}
		// The right to reply once has a name of its own, and its port is told if it is dropped unused.
		if r := p.names[once]; once == b || r == nil || !r.once || r.port != p.owned(b) {
			t.Errorf("the reply right arrived as %#x; the reply port is %#x", once, b)
		}
		p.trap(-18, 0x203, uint64(once))
		if r := receive(b, machRcvTimeout); r != 0 || p.u32(in+20) != notifySendOnce {
			t.Errorf("after dropping the reply right: receive %#x, message id %d", r, p.u32(in+20))
		}
		if r := send(a, 0, copySend, 8, "odd"); r != sendTooSmall {
			t.Errorf("send of a message that is not whole words: %#x", r)
		}
		if r := send(once, 0, moveSendOnce, 8, ""); r != sendInvalidDest {
			t.Errorf("send to a right that is gone: %#x", r)
		}

		// The last send right going is told to whoever asked.
		p.trap(-21, 0x203, uint64(a), uint64(a), makeSend)
		p.trap(-77, 0x203, uint64(a), notifyNoSenders, 0, uint64(b), makeSendOnce, out)
		if r := receive(b, machRcvTimeout); r != rcvTimedOut {
			t.Errorf("a no-senders notification while there is a sender: %#x", r)
		}
		p.trap(-18, 0x203, uint64(a))
		if r := receive(b, machRcvTimeout); r != 0 || p.u32(in+20) != notifyNoSenders {
			t.Errorf("after the last send right went: receive %#x, message id %d", r, p.u32(in+20))
		}

		// A second request hands the first one's right back; a request that fails hands nothing
		// back and destroys the right it was given, which its port is told (as measured).
		p.trap(-21, 0x203, uint64(a), uint64(a), makeSend)
		p.trap(-77, 0x203, uint64(a), notifyNoSenders, 0, uint64(b), makeSendOnce, out)
		p.write(out, le32(0x1234))
		if x0, _, _ := p.trap(-77, 0x203, uint64(a), notifyNoSenders, 0, uint64(b), makeSendOnce, out); x0 != 0 || p.names[p.u32(out)] == nil || !p.names[p.u32(out)].once {
			t.Errorf("a second no-senders request: %#x, previous %#x", x0, p.u32(out))
		}
		p.trap(-18, 0x203, uint64(p.u32(out)))
		if r := receive(b, machRcvTimeout); r != 0 || p.u32(in+20) != notifySendOnce {
			t.Errorf("after dropping the previous request's right: receive %#x, message id %d", r, p.u32(in+20))
		}
		for _, bad := range []struct {
			name, id uint64
			want     uint64
		}{{0x7777, notifyNoSenders, kernInvalidName}, {uint64(a), 1234, kernInvalidValue}, {uint64(a), notifyPortDestroyed, 0}, {uint64(a), notifyPortDestroyed, kernFailure},
			{0x7777, notifyDeadName, kernInvalidName}, {0x7777, notifySendPossible, kernInvalidName}, {0, notifyDeadName, kernInvalidArg}} {
			p.write(out, le32(0x1234))
			if x0, _, _ := p.trap(-77, 0x203, bad.name, bad.id, 0, uint64(b), makeSendOnce, out); x0 != bad.want || bad.want != 0 && p.u32(out) != 0x1234 {
				t.Errorf("request %d of %#x: %#x, previous %#x", bad.id, bad.name, x0, p.u32(out))
			}
			if r := receive(b, machRcvTimeout); bad.want != 0 && (r != 0 || p.u32(in+20) != notifySendOnce) {
				t.Errorf("after request %d of %#x failed: receive %#x, message id %d", bad.id, bad.name, r, p.u32(in+20))
			}
		}
		// The right to be told with is looked at first; the event is 32-bit; the earlier
		// request's right handed back to a null address stays in the space and the call fails.
		if x0, _, _ := p.trap(-77, 0x203, uint64(portDead), notifyDeadName, 0, 0x7777, makeSendOnce, out); x0 != kernInvalidName {
			t.Errorf("a request of a dead name with a notify name that is none: %#x", x0)
		}
		names := len(p.names)
		if x0, _, _ := p.trap(-77, 0x203, uint64(a), 1<<32|notifyNoSenders, 0, uint64(b), makeSendOnce, 0); x0 != kernMemoryError || len(p.names) != names+1 {
			t.Errorf("a no-senders request with the event's high bits set and a null previous: %#x, %d names, then %d", x0, names, len(p.names))
		}
		// A right to be told with that is no right to send once is refused before anything, of a
		// name or of none; the disposition is 32-bit.
		for _, c := range []struct{ notify, how uint64 }{{uint64(b), makeSend}, {uint64(b), copySend}, {0, copySend}} {
			if x0, _, _ := p.trap(-77, 0x203, uint64(a), notifyNoSenders, 0, c.notify, c.how, out); x0 != sendInvalidDest {
				t.Errorf("a request told with %#x of disposition %d: %#x", c.notify, c.how, x0)
			}
		}
		if x0, _, _ := p.trap(-77, 0x203, uint64(a), notifyNoSenders, 0, 0, 1<<32|makeSendOnce, out); x0 != 0 {
			t.Errorf("a request given up, its disposition's high bits set: %#x", x0)
		}
		p.trap(-18, 0x203, uint64(a))
		receive(b, machRcvTimeout)

		// A message too large for the room given stays, and says how large it is.
		send(a, 0, makeSend, 9, "0123456789ab")
		p.write(in, make([]byte, 256))
		if x0, _, _ := p.trap(-31, in, machRcvMsg|machRcvLarge|machRcvTimeout, 0, 30, uint64(a), 0); x0 != rcvTooLarge || p.u32(in+4) != 36 {
			t.Errorf("receive into too little room: %#x, size %d", x0, p.u32(in+4))
		}

		// libdispatch is told of it once, as a message too large to have been delivered with the event.
		q := p.kqueue(0)
		p.changeMachport(q, kevent{ident: uint64(a), filter: filterMachport, flags: evAdd | evEnable | evDispatch | evVanished, fflags: machRcvMsg, udata: 5})
		p.watched(q)
		p.watched(q)
		if len(q.ready) != 1 || q.ready[0].fflags != rcvTooLarge || q.ready[0].data != int64(a) || q.ready[0].ext[1] != 36 ||
			q.ready[0].flags&(evVanished|evAdd) != 0 || q.ready[0].ext[0] == 0 {
			t.Errorf("events for a port with a message: %+v", q.ready)
		}

		// A receive from an empty port waits, and a message posted meanwhile is handed straight to it.
		if r := receive(a, 0); r != 0 || p.u32(in+20) != 9 {
			t.Errorf("receive of the waiting message: %#x id %d", r, p.u32(in+20))
		}
		receive(a, 0)
		waiter := p.current
		if waiter.state != waiting || waiter.kind != waitPort {
			t.Errorf("receive from an empty port: state %d", waiter.state)
		}
		post(p.owned(a), machMessage{data: header(0, 24, 0, 55)})
		if waiter.state != runnable || waiter.answer == nil || waiter.answer.x0 != 0 || p.u32(in+20) != 55 || p.u32(in+12) != a || len(p.owned(a).queue) != 0 {
			t.Errorf("after a message for the waiter: state %d answer %v id %d", waiter.state, waiter.answer, p.u32(in+20))
		}
		waiter.answer = nil

		// launchd knows the services the guest provides, and no other.
		p.m.services["com.example.provided"] = &service{provider: p}
		ask := func(routine uint32, name string) *xpcDictionary {
			reply := allocate()
			q := (&xpcDictionary{}).set("name", name)
			if routine == routineCheckIn {
				q.set("type", uint64(6)).set("handle", uint64(0)).set("flags", uint64(512))
			}
			request, _ := xpcEncode(q)
			if !p.m.launchd(p, message{bits: makeSendOnce << 8, id: 0x40000000 | routine, local: reply}, append(header(0, 0, bootstrapPort, 0), request...)) {
				t.Errorf("launchd has no answer to routine %d", routine)
			}
			answer := p.owned(reply).queue[0]
			ports, payload, _ := xpcBody(le.Uint32(answer.data), answer.data)
			d, err := xpcDecode(payload, ports)
			wantPID := uint64(p.pid)
			if routine == routineCheckIn && name == "com.example.provided" {
				wantPID = 0 // serviceport.c: only the port, or EALREADY
			}
			if err != nil || answer.sender != launchdPID || d.uint("req_pid") != wantPID {
				t.Errorf("launchd's answer: %v %v from pid %d", d, err, answer.sender)
			}
			return d
		}
		// Asked which of its domains a process is in, launchd says the user's, or the system's.
		domain := func() string {
			reply := allocate()
			request, _ := xpcEncode((&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(jobManagerName)))
			p.m.launchd(p, message{bits: makeSendOnce << 8, id: 0x40000000 | routineJobValue, local: reply}, append(header(0, 0, bootstrapPort, 0), request...))
			answer := p.owned(reply).queue[0]
			ports, payload, _ := xpcBody(le.Uint32(answer.data), answer.data)
			d, _ := xpcDecode(payload, ports)
			return d.string("out")
		}
		saved := p.initialDomain
		p.initialDomain = bootstrapUser
		user := domain()
		p.uid, p.initialDomain = 0, bootstrapSystem
		if system := domain(); user != "Aqua" || system != "System" {
			t.Errorf("launchd's domains: %q for the user, %q for root", user, system)
		}
		p.uid, p.initialDomain = guestUID, saved
		// The login window asks for the domain of its prompt, and once it has logged the user
		// in to be moved to the user's, where it has launchd start the desktop's agents by label.
		asked := func(routine uint32, request *xpcDictionary) *xpcDictionary {
			reply := allocate()
			body, _ := xpcEncode(request.set("type", uint64(7)).set("handle", uint64(0)))
			if !p.m.launchd(p, message{bits: makeSendOnce << 8, id: 0x40000000 | routine, local: reply}, append(header(0, 0, bootstrapPort, 0), body...)) {
				t.Fatalf("launchd has no answer to routine %d of %v", routine, request)
			}
			answer := p.owned(reply).queue[0]
			ports, payload, _ := xpcBody(le.Uint32(answer.data), answer.data)
			d, _ := xpcDecode(payload, ports)
			return d
		}
		p.uid = 0
		prompt, _ := asked(routineLoginPrompt, (&xpcDictionary{}).set("uid", uint64(0xffffffff))).values["port"].(xpcPort)
		if at := domain(); prompt.kind != xpcSend || !p.loginPrompt || at != "LoginWindow" {
			t.Errorf("the login window's prompt: port %+v, in its domain %v, which is %q", prompt, p.loginPrompt, at)
		}
		p.uid = guestUID
		if d := asked(routineLoginPrompt, (&xpcDictionary{}).set("flags", uint64(2))); d.values["error"] != nil || p.loginPrompt || !p.userSession {
			t.Errorf("the login window moving to the user's domain: %v, prompt %v, user's %v", d, p.loginPrompt, p.userSession)
		}
		p.uid = 0
		if at := domain(); at != "Aqua" {
			t.Errorf("the login window's domain once a user is logged in: %q", at)
		}
		p.plist, p.m.cfg.Agent = &Job{Label: "com.example.agent", Agent: true}, func(label string) (*Guest, bool, error) { return &Guest{}, label == "com.example.agent", nil }
		if d := asked(routineStart, (&xpcDictionary{}).set("label", "com.example.agent")); d.values["error"] != nil || d.uint("pid") != uint64(p.pid) {
			t.Errorf("starting an agent that runs by its label: %v", d)
		}
		p.plist, p.m.cfg.Agent, p.userSession, p.uid = nil, nil, false, guestUID
		if d := ask(routineLookUp, "com.example.other"); d.uint("error") != unknownService {
			t.Errorf("looking up a service nobody provides: %v", d)
		}
		if d := ask(routineCheckIn, "com.example.other"); d.uint("error") != noSuchService {
			t.Errorf("checking in a service the guest does not provide: %v", d)
		}
		checked, _ := ask(routineCheckIn, "com.example.provided").values["port"].(xpcPort)
		found, _ := ask(routineLookUpLegacy, "com.example.provided").values["port"].(xpcPort)
		if checked.kind != xpcReceive || found.kind != xpcSend || checked.name != found.name || p.owned(found.name) == nil || p.owned(found.name).sends != 2 || p.names[found.name].sends != 1 {
			t.Errorf("checked in as %+v, found as %+v", checked, found)
		}
		// A duplicate check-in returns BOOTSTRAP_SERVICE_ACTIVE to
		// bootstrap_check_in and EALREADY to an XPC listener.
		for routine, want := range map[uint32]uint64{routineCheckInMach: 1103, routineCheckIn: eALREADY} {
			if d := ask(routine, "com.example.provided"); d.uint("error") != want || d.values["port"] != nil {
				t.Errorf("checking in again by routine %d: %v", routine, d)
			}
		}
		// The job gives the right up, and launchd has it again: the service is still found, by
		// the port it was, and the job is given the right when it checks in again.
		p.giveUp(p.owned(checked.name))
		if p.owned(checked.name) != nil {
			t.Errorf("the job still has the right it gave up")
		}
		if again, _ := ask(routineLookUpLegacy, "com.example.provided").values["port"].(xpcPort); again.kind != xpcSend || p.names[again.name] == nil || p.names[again.name].port.dead {
			t.Errorf("found once given up as %+v", again)
		}
		if again, _ := ask(routineCheckInMach, "com.example.provided").values["port"].(xpcPort); again.kind != xpcReceive || p.owned(again.name) == nil {
			t.Errorf("checked in again as %+v", again)
		}
		if d := ask(routineCheckInMach, "com.example.other"); d.uint("error") != noSuchService {
			t.Errorf("bootstrap_check_in of a service the guest does not provide: %v", d)
		}

		// User sessions (routine 904): ENOTSUP on macOS, enabled with the caller's session uid on iOS.
		userSessions := func() *xpcDictionary {
			reply := allocate()
			request, _ := xpcEncode(&xpcDictionary{})
			if !p.m.launchd(p, message{bits: makeSendOnce << 8, id: 0x40000000 | routineUserSessions, local: reply}, append(header(0, 0, bootstrapPort, 0), request...)) {
				t.Fatalf("launchd has no answer to routine %d", routineUserSessions)
			}
			answer := p.owned(reply).queue[0]
			ports, payload, _ := xpcBody(le.Uint32(answer.data), answer.data)
			d, _ := xpcDecode(payload, ports)
			return d
		}
		if d := userSessions(); d.values["error"] != int64(eNOTSUP) {
			t.Errorf("user sessions on macOS: %v, want ENOTSUP", d)
		}
		p.cache.Platform = dyldcache.IOS
		if d := userSessions(); !d.bool("enabled") || d.uint("foreground_uid") != guestUID || d.uint("session_uid") != guestUID {
			t.Errorf("user sessions on iOS (user session): %v", d)
		}
		p.systemSession = true
		if d := userSessions(); !d.bool("enabled") || d.uint("foreground_uid") != guestUID || d.uint("session_uid") != 0 {
			t.Errorf("user sessions on iOS (system session): %v", d)
		}
		p.cache.Platform, p.systemSession = dyldcache.MacOS, false

		// bootstrap_parent walks the login, user, and system domains.
		askParent := func(portName uint32) *xpcDictionary {
			reply := allocate()
			req := &xpcDictionary{}
			req.set("type", uint64(7)).set("handle", uint64(0))
			if portName != 0 {
				req.set("port", xpcPort{xpcSend, portName})
			}
			payload, rights := xpcEncode(req)
			var body []byte
			bits := uint32(makeSendOnce << 8)
			if len(rights) > 0 {
				bits |= bitsComplex
				body = append(le32(uint32(len(rights))), portDescriptor(rights[0].name, copySend)...)
			}
			body = append(body, payload...)
			if !p.m.launchd(p, message{bits: bits, id: 0x40000000 | routineParent, local: reply}, append(header(bits, 0, bootstrapPort, 0), body...)) {
				t.Fatalf("launchd has no answer to routine %d", routineParent)
			}
			answer := p.owned(reply).queue[0]
			ports, rpayload, _ := xpcBody(le.Uint32(answer.data), answer.data)
			d, _ := xpcDecode(rpayload, ports)
			return d
		}
		p.initialDomain = bootstrapUser
		userPort := askParent(bootstrapPort).port("parent")
		systemPort := askParent(userPort).port("parent")
		if userPort == 0 || userPort == bootstrapPort || systemPort == 0 || systemPort == userPort || askParent(systemPort).port("parent") != systemPort {
			t.Errorf("bootstrap parents: user %#x, system %#x", userPort, systemPort)
		}
		if d := askParent(0); d.uint("error") != sendInvalidDest {
			t.Errorf("bootstrap_parent(0): %v, want %#x", d, sendInvalidDest)
		}
		if d := askParent(allocate()); d.uint("error") != 112 {
			t.Errorf("bootstrap_parent(other): %v, want 112", d)
		}

		// thread_policy (Mach routine 3616): TIMESHARE, RR, FIFO, invalid policy, invalid count/priority.
		callThreadPolicy := func(policy uint32, words ...uint32) uint32 {
			body := append(append(header(0, 0, 0, 3616), ndr...), le32(policy, uint32(len(words)))...)
			body = append(body, le32(words...)...)
			body = append(body, le32(1)...) // set_limit
			p.target = p.current
			rep := migThreadPolicy(p, body)
			return le.Uint32(rep.body[8:])
		}
		if got := callThreadPolicy(policyTimeshare, 47); got != 0 || p.current.importance != 16 || p.current.fixed {
			t.Errorf("thread_policy TIMESHARE(47): code=%d imp=%d fixed=%v", got, p.current.importance, p.current.fixed)
		}
		if got := callThreadPolicy(policyTimeshare, 100); got != 0 || p.current.importance != 32 {
			t.Errorf("thread_policy TIMESHARE(100): code=%d imp=%d, want 32", got, p.current.importance)
		}
		if got := callThreadPolicy(policyRR, 31, 10); got != 0 || p.current.importance != 0 || !p.current.fixed || p.current.policy() != 2 {
			t.Errorf("thread_policy RR(31,10): code=%d imp=%d fixed=%v pol=%d", got, p.current.importance, p.current.fixed, p.current.policy())
		}
		if got := callThreadPolicy(policyFIFO, 35); got != 0 || p.current.importance != 4 || !p.current.fixed {
			t.Errorf("thread_policy FIFO(35): code=%d imp=%d fixed=%v", got, p.current.importance, p.current.fixed)
		}
		if got := callThreadPolicy(99, 31); got != kernInvalidPolicy {
			t.Errorf("thread_policy invalid(99): %d, want %d", got, kernInvalidPolicy)
		}
		if got := callThreadPolicy(policyRR, 31); got != kernInvalidArg {
			t.Errorf("thread_policy RR wrong count: %d, want %d", got, kernInvalidArg)
		}
		if got := callThreadPolicy(policyTimeshare, 128); got != kernInvalidArg {
			t.Errorf("thread_policy priority 128: %d, want %d", got, kernInvalidArg)
		}
		callThreadPolicy(policyTimeshare, 31)

		// A receive whose aux buffer is unmapped faults cleanly without dropping the queued message.
		auxPort := allocate()
		post(p.owned(auxPort), machMessage{data: header(0, 24, 0, 99), aux: []byte("0123456789abcdef")})
		const vec, auxBuf uint64 = dataAddr + 0x600, dataAddr + 0x700
		p.write(vec, append(le64(in, in), le32(0, 256)...))
		p.write(vec+24, append(le64(nowhere, nowhere), le32(0, 32)...))
		if x0, _, stopped := p.trap(-47, vec, machRcvMsg|msgVector, 0, 0, 0, uint64(auxPort)<<32, 2, 0); stopped != "" || x0 != 1 {
			t.Errorf("mach_msg2 with unmapped aux buffer: x0=%#x stopped=%q", x0, stopped)
		}
		if len(p.owned(auxPort).queue) != 1 {
			t.Fatalf("message was dropped when aux buffer faulted: queue len=%d", len(p.owned(auxPort).queue))
		}
		// Receiving into valid buffers afterward succeeds and delivers both body and aux.
		p.write(vec+24, append(le64(auxBuf, auxBuf), le32(0, 32)...))
		if x0, _, stopped := p.trap(-47, vec, machRcvMsg|msgVector, 0, 0, 0, uint64(auxPort)<<32, 2, 0); stopped != "" || x0 != 0 {
			t.Fatalf("mach_msg2 retry with valid aux buffer: x0=%#x stopped=%q", x0, stopped)
		}
		if got := string(p.read(auxBuf, 16)); got != "0123456789abcdef" {
			t.Errorf("aux data = %q", got)
		}
	})
}

func TestIsSystemSession(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want bool
	}{
		{nil, false},
		{"System", true},
		{"Aqua", false},
		{[]any{"System"}, true},
		{[]any{"System", "Aqua"}, false},
		{[]any{"Aqua"}, false},
	} {
		if got := isSystemSession(tc.v); got != tc.want {
			t.Errorf("isSystemSession(%#v) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestTaskVMInfoTaskNameAndThreadGetExceptionPorts(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		callTaskInfo := func(flavor, count uint32) migReply {
			body := make([]byte, 40)
			le.PutUint32(body[32:], flavor)
			le.PutUint32(body[36:], count)
			return migTaskInfo(p, body)
		}
		// TASK_VM_INFO (22): < 36 -> KERN_INVALID_ARGUMENT, >= 36 rounds down to rev0..rev7.
		for _, tc := range []struct {
			in   uint32
			code uint32
			out  uint32
		}{
			{0, kernInvalidArg, 0},
			{35, kernInvalidArg, 0},
			{36, 0, 36},
			{37, 0, 36},
			{40, 0, 38},
			{50, 0, 42},
			{85, 0, 84},
			{86, 0, 86},
			{88, 0, 87},
			{92, 0, 89},
			{93, 0, 93},
			{97, 0, 93},
		} {
			rep := callTaskInfo(22, tc.in)
			if got := le.Uint32(rep.body[8:]); got != tc.code {
				t.Fatalf("TASK_VM_INFO(in=%d): code=%d, want %d", tc.in, got, tc.code)
			}
			if tc.code == 0 {
				if out := le.Uint32(rep.body[12:]); out != tc.out {
					t.Errorf("TASK_VM_INFO(in=%d): out=%d, want %d", tc.in, out, tc.out)
				}
				payload := rep.body[16:]
				if le.Uint32(payload[12:]) != pageSize {
					t.Errorf("TASK_VM_INFO page_size = %d, want %d", le.Uint32(payload[12:]), pageSize)
				}
			}
		}

		// kindTaskName of self answers flavors 3, 10, 15, 18, 20, 22; refuses 17 with KERN_INVALID_ARGUMENT.
		kp := kernelPort{kind: kindTaskName, of: p}
		for _, fl := range []uint32{3, 10, 15, 18, 20, 22} {
			body := make([]byte, 40)
			le.PutUint32(body[32:], fl)
			le.PutUint32(body[36:], 128)
			rep, ok := kp.request(p, 3405, body)
			if !ok || le.Uint32(rep.body[8:]) != 0 {
				t.Errorf("kindTaskName flavor %d: ok=%v code=%d", fl, ok, le.Uint32(rep.body[8:]))
			}
		}
		body17 := make([]byte, 40)
		le.PutUint32(body17[32:], 17)
		le.PutUint32(body17[36:], 128)
		if rep, ok := kp.request(p, 3405, body17); !ok || le.Uint32(rep.body[8:]) != kernInvalidArg {
			t.Errorf("kindTaskName flavor 17: ok=%v body=%x", ok, rep.body)
		}

		// thread_get_exception_ports (3614): valid masks (0..0x3ffe, bits 1..13) return complex 400-byte reply; invalid -> KERN_INVALID_ARGUMENT.
		for _, mask := range []uint32{0, 2, 0x400, 0x1bfe, 0x2000, 0x3ffe} {
			body := make([]byte, 36)
			le.PutUint32(body[32:], mask)
			rep := migThreadGetExceptionPorts(p, body)
			if !rep.complex || len(rep.body) != 400 || le.Uint32(rep.body[0:]) != 32 || le.Uint32(rep.body[396:]) != 0 {
				t.Errorf("thread_get_exception_ports(%#x): complex=%v len=%d", mask, rep.complex, len(rep.body))
			}
		}
		for _, bad := range []uint32{1, 0x4000, 0x5bfe, 0x80000000} {
			body := make([]byte, 36)
			le.PutUint32(body[32:], bad)
			rep := migThreadGetExceptionPorts(p, body)
			if rep.complex || le.Uint32(rep.body[8:]) != kernInvalidArg {
				t.Errorf("thread_get_exception_ports(%#x): complex=%v code=%d, want %d", bad, rep.complex, le.Uint32(rep.body[8:]), kernInvalidArg)
			}
		}
	})
}

func TestMachPortContextAndHostProcessorSets(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, msg, in = dataAddr + 0x40, dataAddr + 0x100, dataAddr + 0x2000
		self := uint64(machTaskSelf(p, nil))
		if x0, _, stopped := p.trap(-16, self, rightReceive, out); x0 != 0 || stopped != "" {
			t.Fatalf("mach_port_allocate: %#x %q", x0, stopped)
		}
		portName := p.u32(out)

		getCtx := func(name uint32) (uint32, uint64) {
			req := append(make([]byte, 32), le32(name)...)
			rep := migPortGetContext(p, req).body
			if code := le.Uint32(rep[8:]); code != 0 {
				return code, 0
			}
			return 0, le.Uint64(rep[12:])
		}
		setCtx := func(name uint32, ctx uint64) uint32 {
			req := append(append(make([]byte, 32), le32(name)...), le64(ctx)...)
			return le.Uint32(migPortSetContext(p, req).body[8:])
		}

		if code, ctx := getCtx(portName); code != 0 || ctx != 0 {
			t.Fatalf("initial get_context = (%d, %#x), want (0, 0)", code, ctx)
		}
		if code := setCtx(portName, 0x123456789abcdef0); code != 0 {
			t.Fatalf("set_context = %d, want 0", code)
		}
		if code, ctx := getCtx(portName); code != 0 || ctx != 0x123456789abcdef0 {
			t.Fatalf("get_context after set = (%d, %#x)", code, ctx)
		}
		for _, tc := range []struct {
			label string
			name  uint32
			want  uint32
		}{
			{"null", 0, kernInvalidRight},
			{"dead", portDead, kernInvalidRight},
			{"unknown", 0xdead, kernInvalidName},
			{"host_self", uint32(machHostSelf(p, nil)), kernInvalidRight},
		} {
			if code := setCtx(tc.name, 1); code != tc.want {
				t.Errorf("set_context(%s) = %d, want %d", tc.label, code, tc.want)
			}
		}
		p.trap(-16, self, rightPortSet, out)
		pset := p.u32(out)
		if code := setCtx(pset, 1); code != kernInvalidRight {
			t.Errorf("set_context(port_set) = %d, want %d", code, kernInvalidRight)
		}
		if code, _ := getCtx(pset); code != kernInvalidRight {
			t.Errorf("get_context(port_set) = %d, want %d", code, kernInvalidRight)
		}
		// Non-strict guarded port allows updating context.
		p.trap(-41, self, uint64(portName), 0x42, 0)
		if code := setCtx(portName, 0x99); code != 0 {
			t.Errorf("set_context(non-strict guarded) = %d, want 0", code)
		}
		if code, ctx := getCtx(portName); code != 0 || ctx != 0x99 {
			t.Errorf("get_context(non-strict guarded) = (%d, %#x), want (0, 0x99)", code, ctx)
		}
		// Strictly guarded port returns 0 from get_context without revealing the guard.
		p.trap(-16, self, rightReceive, out)
		strictPort := p.u32(out)
		p.trap(-41, self, uint64(strictPort), 0x1122334455, 1)
		if code, ctx := getCtx(strictPort); code != 0 || ctx != 0 {
			t.Errorf("get_context(strict guarded) = (%d, %#x), want (0, 0)", code, ctx)
		}

		// host_processor_sets (419): KERN_INVALID_ARGUMENT for non-root, single default pset for root.
		p.trap(-16, self, rightReceive, out)
		answers := p.u32(out)
		ask := func(to, id uint32) []byte {
			req := header(copySend|makeSendOnce<<8, 24, answers, id)
			le.PutUint32(req[8:], to)
			p.write(msg, req)
			if x0, _, stopped := p.trap(-31, msg, machSendMsg, uint64(len(req))); x0 != 0 || stopped != "" {
				t.Fatalf("request %d: %#x %q", id, x0, stopped)
			}
			p.write(in, make([]byte, 4096))
			if x0, _, stopped := p.trap(-31, in, machRcvMsg|machRcvTimeout, 0, 4096, uint64(answers), 0); x0 != 0 || stopped != "" || p.u32(in+20) != id+100 {
				t.Fatalf("reply %d: %#x %q id=%d", id, x0, stopped, p.u32(in+20))
			}
			return p.read(in+24, uint64(p.u32(in+4)-24))
		}
		p.uid = 501
		host := uint32(machHostSelf(p, nil))
		if rep := ask(host, 419); le.Uint32(rep[8:]) != kernInvalidArg {
			t.Fatalf("non-root host_processor_sets = %d, want %d", le.Uint32(rep[8:]), kernInvalidArg)
		}
		p.uid = 0
		if rep := ask(host, 419); le.Uint32(rep[8:]) != kernInvalidArg {
			t.Fatal("old host right gained privilege")
		}
		host = uint32(machHostSelf(p, nil))
		defPset := le.Uint32(ask(host, 213)[4:])
		rep := ask(host, 419)
		if descCnt, count := le.Uint32(rep[0:]), le.Uint32(rep[28:]); descCnt != 1 || count != 1 {
			t.Fatalf("host_processor_sets desc=%d count=%d, want 1, 1", descCnt, count)
		}
		if gotPset := p.u32(le.Uint64(rep[4:])); gotPset != defPset {
			t.Errorf("host_processor_sets[0] = %#x, want default %#x", gotPset, defPset)
		}
	})
}

func TestLaunchdUserBootstrapRights(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		lookup := func(caller *Process, uid uint32) *xpcDictionary {
			req := (&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("uid", uint64(uid))
			reply := &xpcDictionary{}
			caller.lookupUserBootstrap(req, reply)
			return reply
		}
		if d := lookup(p, 89); d.uint("error") != 144 || d.port("port") != 0 || p.m.userBootstraps[89] != nil {
			t.Fatalf("unauthorized lookup created a domain: %v", d)
		}
		root := siblingProcess(t, p, 0)
		name := lookup(root, 89).port("port")
		if uid, system, ok := root.bootstrapDomain(name); !ok || system || uid != 89 {
			t.Fatalf("root lookup: uid %d system=%t known=%t", uid, system, ok)
		}
		other := siblingProcess(t, p, 89)
		own := lookup(other, 89).port("port")
		if other.names[own].port != root.names[name].port {
			t.Fatal("one user received two domains")
		}
		root.releaseSend(name)
		if _, _, ok := root.bootstrapDomain(name); ok {
			t.Fatal("deallocated right still resolves")
		}
		if again := lookup(other, 89).port("port"); again != own {
			t.Fatal("another client releasing its right changed the domain")
		}
	})
}

func TestBootstrapInheritance(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		check := func(q *Process, user bool) {
			t.Helper()
			d := &xpcDictionary{}
			q.bootstrapParent(bootstrapPort, d)
			parent := d.port("parent")
			if user {
				if uid, system, ok := q.bootstrapDomain(parent); !ok || system || uid != q.m.user.uid {
					t.Errorf("expected user parent, got %v", d)
				}
			} else if parent != bootstrapPort {
				t.Errorf("expected system parent, got %v", d)
			}
			if q.m.userDomain(q, &xpcDictionary{}) != user {
				t.Error("default lookup disagrees with inherited domain")
			}
		}
		p.initialDomain = initialBootstrap(guestUID, nil, false)
		check(p, true)
		p.uid = 0
		check(p, true)
		daemon := siblingProcess(t, p, 89)
		daemon.plist = &Job{}
		daemon.initialDomain = initialBootstrap(daemon.uid, daemon.plist, false)
		child := siblingProcess(t, p, 89)
		daemon.handOn(child, false)
		check(child, false)
		child.systemSession, child.userSession = true, true
		check(child, true)
	})
}

func TestMachTrailerPreservesSenderAtSend(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		p.uid, p.gid = 501, 20
		p.auditAsid = p.m.newAuditSession(auditInfo{auid: 502, kind: 4})
		want := le32(501, 20, 502, 501, 20, 501, 20, p.pid, p.auditAsid, p.version)
		sent, ok := p.outgoing(message{bits: copySend}, make([]byte, 24))
		if !ok {
			t.Fatal("could not queue message")
		}
		// Change both the session record and the task before receiving.
		p.m.auditInfoOf(p.auditAsid).auid = 503
		p.uid, p.gid, p.auditAsid = 0, 0, auditSession
		p.version++
		q := &port{queue: []machMessage{sent}}
		if r := p.hand(q, message{option: 3 << 24, rcvMsg: dataAddr, rcvSize: 256}); r != 0 {
			t.Fatalf("receive: %#x", r)
		}
		if got := p.read(dataAddr+24+12, 40); !bytes.Equal(got, want) {
			t.Errorf("security and audit tokens %x, want %x", got, want)
		}
	})
}
