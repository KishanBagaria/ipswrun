package emulator

import "testing"

// register asks launchd for bootstrap_register of a name by p, giving it the port as libxpc does
// (a right made to send), and is the error it is told, 0 for none.
func register(t *testing.T, p *Process, name string, q *port) int64 {
	t.Helper()
	right := xpcPort{xpcSend, 0}
	if q != nil {
		right.name = p.named[q]
	}
	error, ok := registerRight(t, p, name, right, makeSend)
	if !ok {
		t.Fatalf("launchd had no answer to bootstrap_register of %s", name)
	}
	return error
}

// registerRight asks launchd for bootstrap_register of a name by p, giving it right carried by
// disposition: the error it is told, 0 for none, and whether launchd answered.
func registerRight(t *testing.T, p *Process, name string, right xpcPort, disposition byte) (int64, bool) {
	t.Helper()
	reply := p.newReceive()
	req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("flags", uint64(0)).set("name", name)
	if right.name != 0 {
		req.set("port", right)
	}
	body, rights := xpcEncode(req)
	descriptors := le32(uint32(len(rights)))
	for _, r := range rights {
		descriptors = append(descriptors, portDescriptor(r.name, disposition)...)
	}
	bits := uint32(0x80001513)
	id := uint32(0x40000000 | routineRegister)
	raw := append(header(bits, uint32(24+len(descriptors)+len(body)), reply.name, id), append(descriptors, body...)...)
	if !p.m.launchd(p, message{bits: bits, local: reply.name, id: id}, raw) {
		return 0, false
	}
	if len(reply.queue) != 1 {
		t.Fatalf("%d replies", len(reply.queue))
	}
	ports, payload, _ := xpcBody(le.Uint32(reply.queue[0].data), reply.queue[0].data)
	rep, err := xpcDecode(payload, ports)
	if err != nil {
		t.Fatal(err)
	}
	return int64(rep.uint("error")), true
}

// checkInName asks launchd for bootstrap_check_in of a name by p: the error it is told, 0 for
// none, and the port whose right to receive it was given.
func checkInName(t *testing.T, p *Process, name string) (int64, *port) {
	t.Helper()
	reply := askLaunchdDictionary(t, p, routineCheckInMach, (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("flags", uint64(0)).set("name", name))
	if r := p.names[reply.port("port")]; r != nil && r.receive {
		return int64(reply.uint("error")), r.port
	}
	return int64(reply.uint("error")), nil
}

// asAgent makes q an agent of the user's by a plist of the label, of p's platform.
func asAgent(p, q *Process, label string) {
	q.cache.Platform = p.cache.Platform
	q.plist = &Job{Label: label, Agent: true, plist: &launchdJob{Label: label}}
}

// bootstrap_register by agents of a user's, as measured of agents of ours in gui/501 (macOS
// 27.2): the name found by others, launchd holding a right to send, the name taken (1101) or not
// to be had (1100) while its port lives, free again once it is gone, a plist's name not to be
// had, and a dead name no right (17).
func TestLaunchdRegisterByAgent(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		asAgent(p, p, "test.first")
		second := siblingProcess(t, p, p.uid)
		asAgent(p, second, "test.second")
		m.cfg.ServiceOwner = func(name string) (ServiceOwner, error) {
			if name == "test.plists" {
				return Agents, nil
			}
			return NoJobs, nil
		}
		first := p.newReceive()
		if err := register(t, p, "test.name", first); err != 0 {
			t.Fatalf("first register: %d", err)
		}
		if s := m.serviceIn("test.name", true); s == nil || s.port != first || first.sends != 1 {
			t.Fatalf("the service is %+v, with %d rights to send", s, first.sends)
		}
		if err := register(t, p, "test.name", first); err != 1101 {
			t.Errorf("the same name again by its holder: %d", err)
		}
		other := second.newReceive()
		if err := register(t, second, "test.name", other); err != 1100 {
			t.Errorf("the name by another while its port lives: %d", err)
		}
		if other.sends != 0 || first.sends != 1 {
			t.Errorf("rights to send kept: %d and %d", other.sends, first.sends)
		}
		if err := register(t, second, "test.plists", other); err != 1100 {
			t.Errorf("a plist's name: %d", err)
		}
		first.dead = true // its receive right went with the agent
		if err := register(t, second, "test.name", other); err != 0 || m.serviceIn("test.name", true).port != other {
			t.Errorf("the name after its holder's port is gone: %d", err)
		}
		dead := second.newReceive()
		dead.dead = true
		if err := register(t, second, "test.dead", dead); err != 17 || m.serviceIn("test.dead", true) != nil {
			t.Errorf("a dead name: %d", err)
		}
	})
}

// A user's agent asking what it was started with (routine 711) is told 125, of its own domain
// and of its pid's, as measured of a plist agent of ours started on demand in gui/501.
func TestLaunchdStartedWithAgent(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.plist = &Job{Label: "test.agent", Agent: true, plist: &launchdJob{Label: "test.agent"}}
		for _, req := range []*xpcDictionary{
			(&xpcDictionary{}).set("handle", uint64(0)).set("self", true).set("type", uint64(7)),
			(&xpcDictionary{}).set("handle", uint64(p.pid)).set("self", true).set("type", uint64(5)),
		} {
			if r := askLaunchdDictionary(t, p, routineStartedWith, req); r.values["error"] != int64(125) {
				t.Errorf("%v: told %v", req, r)
			}
		}
	})
}

// A name no plist has is the first holder's while its port lives, whether an agent registered it
// or checked it in, or a program of the user's domain checked it in, as measured of agents of ours
// in gui/501, their children and a user's programs over ssh (macOS 27.2): the holder checking it
// in again is told it is active (1103), anyone else that it may not be had (1100); once the port
// is gone, the name is the next one's.
func TestLaunchdHeldNames(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.cfg.ServiceOwner = func(string) (ServiceOwner, error) { return NoJobs, nil }
		asAgent(p, p, "test.first")
		second := siblingProcess(t, p, p.uid)
		asAgent(p, second, "test.second")
		program := siblingProcess(t, p, p.uid)
		program.userSession = true

		// Registered by an agent.
		first := p.newReceive()
		if err := register(t, p, "test.registered", first); err != 0 {
			t.Fatalf("register: %d", err)
		}
		if err, _ := checkInName(t, p, "test.registered"); err != 1103 {
			t.Errorf("the holder's check-in of the name it registered: %d", err)
		}
		if err, _ := checkInName(t, second, "test.registered"); err != 1100 {
			t.Errorf("another agent's check-in of a registered name: %d", err)
		}
		if err, _ := checkInName(t, program, "test.registered"); err != 1100 {
			t.Errorf("a program's check-in of a registered name: %d", err)
		}
		first.dead = true
		err, q := checkInName(t, program, "test.registered")
		if err != 0 || q == nil || m.serviceIn("test.registered", true) == nil || m.serviceIn("test.registered", true).port != q {
			t.Errorf("a program's check-in once the registered port is gone: %d, %v", err, q)
		}

		// Checked in by a program.
		if err, q = checkInName(t, program, "test.program"); err != 0 || q == nil {
			t.Fatalf("a program's check-in: %d", err)
		}
		other := second.newReceive()
		if err := register(t, second, "test.program", other); err != 1100 || other.sends != 0 {
			t.Errorf("an agent's register of a name a program holds: %d, %d rights to send", err, other.sends)
		}
		if err, _ := checkInName(t, second, "test.program"); err != 1100 {
			t.Errorf("an agent's check-in of a name a program holds: %d", err)
		}
		q.dead = true
		if err := register(t, second, "test.program", other); err != 0 || m.serviceIn("test.program", true).port != other {
			t.Errorf("an agent's register once the program's port is gone: %d", err)
		}

		// Checked in by an agent.
		if err, q = checkInName(t, p, "test.agent"); err != 0 || q == nil || m.userServices["test.agent"] == nil || m.userServices["test.agent"].holder != p {
			t.Fatalf("an agent's check-in of a name no plist has: %d", err)
		}
		if err, _ := checkInName(t, p, "test.agent"); err != 1103 {
			t.Errorf("the agent's check-in again: %d", err)
		}
		if err, _ := checkInName(t, program, "test.agent"); err != 1100 {
			t.Errorf("a program's check-in of an agent's name: %d", err)
		}
		if err := register(t, second, "test.agent", other); err != 1100 {
			t.Errorf("another agent's register of an agent's name: %d", err)
		}
		q.dead = true
		if err, q = checkInName(t, second, "test.agent"); err != 0 || q == nil || m.serviceIn("test.agent", true).port != q {
			t.Errorf("another agent's check-in once the port is gone: %d", err)
		}
	})
}

// A right to receive or to send once is not taken by bootstrap_register: launchd says there is no
// such service (1102), lets the right go and keeps no name, as measured of agents of ours in
// gui/501 (macOS 27.2). A right to send carried as some other kind of right libxpc does not make.
func TestLaunchdRegisterOtherRights(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		asAgent(p, p, "test.agent")
		receive := p.newReceive()
		if err, ok := registerRight(t, p, "test.receive", xpcPort{xpcReceive, receive.name}, moveReceive); !ok || err != 1102 || !receive.dead || m.serviceIn("test.receive", true) != nil {
			t.Errorf("a right to receive: %d, %v, dead %v", err, ok, receive.dead)
		}
		once := p.newReceive()
		if err, ok := registerRight(t, p, "test.once", xpcPort{xpcSendOnce, once.name}, makeSendOnce); !ok || err != 1102 || len(once.queue) != 1 || m.serviceIn("test.once", true) != nil {
			t.Errorf("a right to send once: %d, %v, %d messages", err, ok, len(once.queue))
		} else if id := le.Uint32(once.queue[0].data[20:]); id != notifySendOnce {
			t.Errorf("the right to send once went with message %d, not a send-once notification", id)
		}
		if _, ok := registerRight(t, p, "test.odd", xpcPort{xpcSend, once.name}, makeSendOnce); ok {
			t.Errorf("a right to send carried as one to send once was answered")
		}
	})
}

// A name an agent held in the user's domain and a root program holds in the system's: the
// user's domain finds the root program's once the agent's port is gone, whichever came first,
// launchd letting go of its right to send to the agent's port once; and the agent asking for the
// name while its port lives is told of its own (1101, 1103), not of the root program's.
func TestLaunchdHeldNameInBothDomains(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.cfg.ServiceOwner = func(string) (ServiceOwner, error) { return NoJobs, nil }
		asAgent(p, p, "test.agent")
		second := siblingProcess(t, p, p.uid)
		asAgent(p, second, "test.second")
		program := siblingProcess(t, p, p.uid)
		program.userSession = true
		root := siblingProcess(t, p, 0)
		lookUp := func(name string) *port {
			t.Helper()
			reply := askLaunchdDictionary(t, program, routineLookUp, (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("flags", uint64(0)).set("name", name))
			if r := program.names[reply.port("port")]; r != nil {
				return r.port
			}
			t.Errorf("the user's look-up of %s: %v", name, reply)
			return nil
		}

		// The agent's port gone before the root program checks the name in, and after.
		for _, rootFirst := range []bool{false, true} {
			name := "test.gone"
			if rootFirst {
				name = "test.rootfirst"
			}
			agents := p.newReceive()
			if err := register(t, p, name, agents); err != 0 {
				t.Fatalf("register of %s: %d", name, err)
			}
			agents.sends++ // another's right to send
			if !rootFirst {
				agents.dead = true
			}
			err, roots := checkInName(t, root, name)
			if err != 0 || roots == nil {
				t.Fatalf("the root program's check-in of %s: %d", name, err)
			}
			agents.dead = true
			for range 2 {
				if q := lookUp(name); q != roots {
					t.Errorf("the user's look-up of %s found %p, not the root program's %p", name, q, roots)
				}
			}
			if agents.sends != 1 || m.userServices[name] != nil {
				t.Errorf("%s: %d rights to send to the agent's port, the user's service %+v", name, agents.sends, m.userServices[name])
			}
		}

		// The agent's port alive.
		agents := p.newReceive()
		if err := register(t, p, "test.both", agents); err != 0 {
			t.Fatalf("register: %d", err)
		}
		if err, q := checkInName(t, root, "test.both"); err != 0 || q == nil {
			t.Fatalf("the root program's check-in: %d", err)
		}
		if err := register(t, p, "test.both", agents); err != 1101 {
			t.Errorf("the agent's register again: %d", err)
		}
		if err, _ := checkInName(t, p, "test.both"); err != 1103 {
			t.Errorf("the agent's check-in: %d", err)
		}
		if err, _ := checkInName(t, second, "test.both"); err != 1100 {
			t.Errorf("another agent's check-in: %d", err)
		}
		if q := lookUp("test.both"); q != agents {
			t.Errorf("the user's look-up found %p, not the agent's %p", q, agents)
		}
	})
}

// lookUpName asks launchd for the look-up of a name by p, with flags (8 is a connection's): the
// error it is told, whether the answer had a port, and the name it has for it.
func lookUpName(t *testing.T, p *Process, name string, flags uint64) (int64, bool, uint32) {
	t.Helper()
	reply := askLaunchdDictionary(t, p, routineLookUp, (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("flags", flags).set("name", name))
	_, has := reply.values["port"]
	return int64(reply.uint("error")), has, reply.port("port")
}

// bootstrap_register of no port, by an agent and by a program, as measured over ssh and of agents
// of ours in gui/501 (macOS 27.2): taken, and the name held for good, its lookup given no port
// and a connection's refused, its holder told it is taken or active, anyone else refused. And a
// program's registration with a port, which is held as an agent's is, and a program is refused
// an agent's name.
func TestLaunchdRegisterNoPort(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.cfg.ServiceOwner = func(name string) (ServiceOwner, error) {
			if name == "test.agents" {
				return Agents, nil
			}
			return NoJobs, nil
		}
		asAgent(p, p, "test.first")
		second := siblingProcess(t, p, p.uid)
		asAgent(p, second, "test.second")
		program := siblingProcess(t, p, p.uid)
		other := siblingProcess(t, p, p.uid)
		for _, q := range []*Process{p, second, program, other} {
			q.userSession = true // a user's, as over ssh
		}

		for name, holder := range map[string]*Process{"test.null.agent": p, "test.null.program": program} {
			if err := register(t, holder, name, nil); err != 0 {
				t.Fatalf("%s: register of no port: %d", name, err)
			}
			if err := register(t, holder, name, nil); err != 1101 {
				t.Errorf("%s: again by its holder: %d", name, err)
			}
			if err := register(t, holder, name, holder.newReceive()); err != 1101 {
				t.Errorf("%s: with a port by its holder: %d", name, err)
			}
			if err, _ := checkInName(t, holder, name); err != 1103 {
				t.Errorf("%s: the holder's check-in: %d", name, err)
			}
			holder.exited = true // the name outlives its holder
			for _, asker := range []*Process{second, other} {
				if err, has, port := lookUpName(t, asker, name, 0); err != 0 || !has || port != 0 {
					t.Errorf("%s: lookup: error %d, port %v %#x", name, err, has, port)
				}
				if err, _, _ := lookUpName(t, asker, name, 8); err != 1100 {
					t.Errorf("%s: a connection's lookup: %d", name, err)
				}
				if err, q := checkInName(t, asker, name); err != 1100 || q != nil {
					t.Errorf("%s: another's check-in: %d", name, err)
				}
				if err := register(t, asker, name, nil); err != 1100 {
					t.Errorf("%s: another's register of no port: %d", name, err)
				}
				if err := register(t, asker, name, asker.newReceive()); err != 1100 {
					t.Errorf("%s: another's register: %d", name, err)
				}
			}
			holder.exited = false
		}

		// A program's registration with a port.
		q := program.newReceive()
		if err := register(t, program, "test.program", q); err != 0 {
			t.Fatalf("a program's register: %d", err)
		}
		if err := register(t, program, "test.program", q); err != 1101 {
			t.Errorf("a program's register again: %d", err)
		}
		if err, has, port := lookUpName(t, other, "test.program", 0); err != 0 || !has || other.names[port] == nil || other.names[port].port != q {
			t.Errorf("another's lookup of a program's name: %d", err)
		}
		if err, _ := checkInName(t, other, "test.program"); err != 1100 {
			t.Errorf("another's check-in of a program's name: %d", err)
		}
		q.dead = true
		if err, _, _ := lookUpName(t, other, "test.program", 0); err != unknownService {
			t.Errorf("a lookup once the program's port is gone: %d", err)
		}
		if err := register(t, program, "test.agents", program.newReceive()); err != 1100 {
			t.Errorf("a program's register of an agent's name: %d", err)
		}
		if err := register(t, program, "test.agents", nil); err != 1100 {
			t.Errorf("a program's register of no port of an agent's name: %d", err)
		}
		// A right moved with it is let go, and a dead name is no right, of an agent's name too.
		moved := other.newReceive()
		name := program.sendRight(moved)
		if err, _ := registerRight(t, program, "test.agents", xpcPort{xpcSend, name}, moveSend); err != 1100 || moved.sends != 0 || program.names[name] != nil {
			t.Errorf("a program's register of an agent's name, moving its right: %d, %d rights to send", err, moved.sends)
		}
		gone := program.newReceive()
		gone.dead = true
		if err := register(t, program, "test.agents", gone); err != 17 {
			t.Errorf("a program's register of a dead name for an agent's name: %d", err)
		}

		// The user's domain is not root's own: what a program of the user's registers, with a port
		// or none, is not found there, and there a name it holds may be registered.
		root := siblingProcess(t, p, 0)
		for _, name := range []string{"test.program", "test.null.program"} {
			if name == "test.program" {
				q := program.newReceive()
				if err := register(t, program, name, q); err != 0 {
					t.Fatalf("a program's register again, once its port was gone: %d", err)
				}
			}
			if err, _, _ := lookUpName(t, root, name, 0); err != unknownService {
				t.Errorf("%s: root's lookup in its own domain: %d", name, err)
			}
			if err := register(t, root, name, root.newReceive()); err != 0 {
				t.Errorf("%s: root's register in its own domain: %d", name, err)
			}
		}
		// And a name an agent held, once its port is gone, is root's to register.
		agents := p.newReceive()
		if err := register(t, p, "test.gone", agents); err != 0 {
			t.Fatalf("an agent's register: %d", err)
		}
		agents.dead = true
		if err := register(t, root, "test.gone", root.newReceive()); err != 0 {
			t.Errorf("root's register of a name whose agent's port is gone: %d", err)
		}
	})
}

// A name registered with no port stays held after a snapshot that does not keep its holder.
func TestLaunchdRegisterNoPortSnapshot(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		holder := siblingProcess(t, p, p.uid)
		holder.userSession, p.userSession = true, true
		if err := register(t, holder, "test.null", nil); err != 0 {
			t.Fatalf("register of no port: %d", err)
		}
		e := &snapEncoder{m: m, procIDs: map[*Process]uint32{}, portIDs: map[*port]uint32{}}
		d := &snapDecoder{m: m, procs: map[uint32]*Process{}, ports: map[uint32]*port{}}
		m.userServices["test.null"] = d.service(e.service(m.userServices["test.null"]))
		if err, has, port := lookUpName(t, p, "test.null", 0); err != 0 || !has || port != 0 {
			t.Errorf("lookup: error %d, port %v %#x", err, has, port)
		}
		if err := register(t, p, "test.null", nil); err != 1100 {
			t.Errorf("another's register of no port: %d", err)
		}
		if err, _ := checkInName(t, p, "test.null"); err != 1100 {
			t.Errorf("another's check-in: %d", err)
		}
	})
}
