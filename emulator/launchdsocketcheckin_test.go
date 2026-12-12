package emulator

import (
	"reflect"
	"testing"
)

// Give a synthetic daemon real guest Unix sockets, including a group
// with two distinct file descriptions. Its Mach service is separate.
func socketCheckInJob(t *testing.T, p *Process) {
	t.Helper()
	const label = "com.example.socketjob"
	job, err := parseLaunchdJob(map[string]any{
		"Label":              label,
		"Program":            "/usr/libexec/example",
		"ProgramArguments":   []any{"example", "-f"},
		"EnableTransactions": true,
		"MachServices":       map[string]any{label: true},
		"Sockets": map[string]any{
			"control": map[string]any{"SockPathName": GuestHome + "/control"},
			"events": []any{
				map[string]any{"SockPathName": GuestHome + "/first", "SockType": "dgram"},
				map[string]any{"SockPathName": GuestHome + "/second", "SockType": "dgram"},
			},
		},
	}, false, plistEnv{})
	if err != nil || job == nil {
		t.Fatalf("parse socket job: %v", err)
	}
	p.plist = &Job{Label: job.Label, Program: job.Program, Arguments: job.ProgramArguments, Transactions: job.EnableTransactions, Sockets: true, plist: job}
	p.m.services[label] = &service{provider: p}
	p.m.jobStarts = map[string]int{label: 1}
	p.m.makeJobSockets(p)
	files := p.m.jobSockets[label]
	if len(files["control"]) != 1 || len(files["events"]) != 2 {
		t.Fatalf("missing launchd sockets: %v", files)
	}
}

// Send routine 101 through launchd and decode both the XPC dictionary
// and the Mach descriptors carrying the fileports.
func socketCheckInReply(t *testing.T, p *Process) *xpcDictionary {
	t.Helper()
	q := p.newReceive()
	body, _ := xpcEncode((&xpcDictionary{}).set("type", uint64(6)).set("handle", uint64(0)))
	msg := message{bits: 0x1513, local: q.name, id: 0x40000000 | routineSocketCheckIn}
	raw := append(header(msg.bits, uint32(24+len(body)), msg.local, msg.id), body...)
	if !p.m.launchd(p, msg, raw) || len(q.queue) != 1 {
		t.Fatal("routine 101 did not answer a daemon")
	}
	data := q.queue[0].data
	ports, payload, ok := xpcBody(le.Uint32(data), data)
	if !ok {
		t.Fatal("malformed socket check-in response")
	}
	reply, err := xpcDecode(payload, ports)
	if err != nil {
		t.Fatal(err)
	}
	response, ok := reply.values["response"].(*xpcDictionary)
	if !ok {
		t.Fatalf("no job response: %v", reply)
	}
	if response.string("Label") != p.plist.Label || response.string("Program") != p.plist.Program ||
		!reflect.DeepEqual(response.values["ProgramArguments"], []any{"example", "-f"}) ||
		response.values["PID"] != int64(p.pid) || response.values["LastExitStatus"] != int64(0) ||
		response.string("LimitLoadToSessionType") != "System" || !response.bool("OnDemand") || !response.bool("EnableTransactions") {
		t.Errorf("job fields: %v", response)
	}
	if _, has := response.values["MachServices"]; has || p.m.services[p.plist.Label].given {
		t.Error("socket check-in claimed Mach services")
	}
	sockets, ok := response.values["Sockets"].(*xpcDictionary)
	if !ok || len(sockets.values) != 2 {
		t.Fatalf("missing socket names: %v", response)
	}
	return sockets
}

func checkSocketFiles(t *testing.T, p *Process, value any, want ...*socketFD) {
	t.Helper()
	files, ok := value.([]any)
	if !ok || len(files) != len(want) {
		t.Fatalf("got %v, want an array with %d socket descriptors", value, len(want))
	}
	for i, v := range files {
		port, ok := v.(xpcPort)
		right := p.names[port.name]
		if !ok || port.kind != xpcFD || right == nil || right.port == nil || right.sends == 0 {
			t.Fatalf("socket %d: expected fileport send right, got %v", i, v)
		}
		fp, ok := right.port.object.(*fileport)
		if !ok || fp.file != want[i] {
			t.Errorf("socket %d: wrong fileport or socket order", i)
		}
	}
}

func TestLaunchdSocketCheckIn(t *testing.T) {
	for _, tc := range []struct {
		name          string
		activateFirst bool
	}{
		{"check-in first", false},
		{"activation first", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProcess(t)
			onMain(func() {
				socketCheckInJob(t, p)
				files := p.m.jobSockets[p.plist.Label]
				activate := func(name string) *xpcDictionary {
					reply := &xpcDictionary{}
					if !p.m.activateSocket(p, (&xpcDictionary{}).set("name", name), reply) {
						t.Fatalf("activate %s was unhandled", name)
					}
					return reply
				}
				control := files["control"]
				if tc.activateFirst {
					checkSocketFiles(t, p, activate("control").values["port"], control...)
					control = nil
				}
				sockets := socketCheckInReply(t, p)
				checkSocketFiles(t, p, sockets.values["control"], control...)
				checkSocketFiles(t, p, sockets.values["events"], files["events"][1], files["events"][0])
				again := socketCheckInReply(t, p)
				for _, name := range []string{"control", "events"} {
					checkSocketFiles(t, p, again.values[name])
					if reply := activate(name); reply.uint("error") != 37 {
						t.Errorf("activate %s after check-in: %v", name, reply)
					}
				}
				if names, _ := p.fileports(); len(names) != 3 {
					t.Errorf("expected three fileports after repeated check-in, got %v", names)
				}
			})
		})
	}
}

func TestLaunchdSocketCheckInUnsupportedGroup(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		p.plist.plist.Sockets["unsupported"] = map[string]any{"SockServiceName": "http", "Bonjour": true}
		p.survey = true
		if p.m.socketCheckIn(p, &xpcDictionary{}) {
			t.Error("mixed unsupported group reported success")
		}
		if len(p.missing) != 1 {
			t.Errorf("expected an explicit stop for the unsupported group, got %v", p.missing)
		}
		if names, _ := p.fileports(); len(names) != 0 || len(p.socketsTaken) != 0 {
			t.Fatalf("partial check-in leaked fileports %v or claimed names %v", names, p.socketsTaken)
		}
		for name, files := range p.m.jobSockets[p.plist.Label] {
			for _, f := range files {
				if f.refs != 1 {
					t.Errorf("failed check-in retained %s socket %d times", name, f.refs)
				}
			}
		}
	})
}

func TestLaunchdCheckInSharesSockets(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		req := (&xpcDictionary{}).set("type", uint64(7)).set("request", "CheckIn")
		reply := &xpcDictionary{}
		if !p.m.launchdCheckIn(p, req, reply) {
			t.Fatal("CheckIn failed")
		}
		response := reply.values["response"].(*xpcDictionary)
		services := response.values["MachServices"].(*xpcDictionary)
		if right, ok := services.values[p.plist.Label].(xpcPort); !ok || right.kind != xpcReceive {
			t.Errorf("missing receive right: %v", services)
		}
		sockets := response.values["Sockets"].(*xpcDictionary)
		files := p.m.jobSockets[p.plist.Label]
		checkSocketFiles(t, p, sockets.values["control"], files["control"]...)
		checkSocketFiles(t, p, sockets.values["events"], files["events"][1], files["events"][0])
		reply = &xpcDictionary{}
		if !p.m.socketCheckIn(p, reply) {
			t.Fatal("socket check-in failed")
		}
		sockets = reply.values["response"].(*xpcDictionary).values["Sockets"].(*xpcDictionary)
		checkSocketFiles(t, p, sockets.values["control"])
		checkSocketFiles(t, p, sockets.values["events"])
	})
}
