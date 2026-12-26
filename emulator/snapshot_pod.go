package emulator

import (
	"maps"
	"slices"
)

// Exported snapshot mirror types and bidirectional converters for unexported package-internal
// structs so snapshotMachine can be losslessly serialized and restored with encoding/gob.

type snapResponsibleToken struct {
	UID, GID, PID, Version uint32
	Unique                 uint64
}

type snapUser struct {
	Name, Home, Shell string
	UID, GID          uint32
}

func toSnapUser(u user) snapUser {
	return snapUser{Name: u.name, Home: u.home, Shell: u.shell, UID: u.uid, GID: u.gid}
}

func fromSnapUser(u snapUser) user {
	return user{name: u.Name, home: u.Home, shell: u.Shell, uid: u.UID, gid: u.GID}
}

type snapHostFile struct{ Dev, Ino uint64 }

func toSnapHostFile(h hostFile) snapHostFile   { return snapHostFile{Dev: h.dev, Ino: h.ino} }
func fromSnapHostFile(h snapHostFile) hostFile { return hostFile{dev: h.Dev, ino: h.Ino} }

type snapFileID struct {
	Dev uint32
	Ino uint64
}

func toSnapFileID(f fileID) snapFileID   { return snapFileID{Dev: f.dev, Ino: f.ino} }
func fromSnapFileID(f snapFileID) fileID { return fileID{dev: f.Dev, ino: f.Ino} }

type snapOutOfLine struct {
	At   int
	Data []byte
}

func toSnapOutOfLine(o outOfLine) snapOutOfLine {
	return snapOutOfLine{At: o.at, Data: slices.Clone(o.data)}
}

func fromSnapOutOfLine(o snapOutOfLine) outOfLine {
	return outOfLine{at: o.At, data: slices.Clone(o.Data)}
}

type snapEventFilter struct {
	Vendor, Class, Subclass, Room uint32
}

func toSnapEventFilter(e *eventFilter) *snapEventFilter {
	if e == nil {
		return nil
	}
	return &snapEventFilter{Vendor: e.vendor, Class: e.class, Subclass: e.subclass, Room: e.room}
}

func fromSnapEventFilter(e *snapEventFilter) *eventFilter {
	if e == nil {
		return nil
	}
	return &eventFilter{vendor: e.Vendor, class: e.Class, subclass: e.Subclass, room: e.Room}
}

type snapDatagram struct {
	Stripped   bool
	With       *snapRights
	EOR        bool
	Data, From []byte
}

func toSnapDatagram(d datagram) snapDatagram {
	return snapDatagram{Stripped: d.stripped, EOR: d.eor, Data: slices.Clone(d.data), From: slices.Clone(d.from)}
}

func fromSnapDatagram(d snapDatagram) datagram {
	return datagram{stripped: d.Stripped, eor: d.EOR, data: slices.Clone(d.Data), from: slices.Clone(d.From)}
}

type snapUDPDatagram struct {
	Multicast, Unicast       bool
	Headroom                 udpHeadroom
	Overhead                 int
	Data                     []byte
	Port                     uint16
	Older                    bool
	From                     []byte
	Stamp, ContStamp, Beside []byte
}

func toSnapUDPDatagram(d udpDatagram) snapUDPDatagram {
	return snapUDPDatagram{
		Headroom: d.headroom, Multicast: d.multicast, Unicast: !d.multicast && !d.legacyCopy,
		Overhead: d.overhead,
		Data:     slices.Clone(d.data), Port: d.port, Older: d.older, From: slices.Clone(d.from),
		Stamp: slices.Clone(d.stamp), ContStamp: slices.Clone(d.contStamp), Beside: slices.Clone(d.beside),
	}
}

func (m *Machine) fromSnapUDPDatagram(d snapUDPDatagram) udpDatagram {
	// Older saves included SOFLOW metadata even on kernels without it.
	// Socket options explicitly requested at arrival live in Beside.
	if d.Headroom == udpRoomUnknown && d.Overhead > 28 && m.localMbufs().withoutFlows {
		hidden, _ := udpHiddenDestination(d.Overhead)
		d.Overhead -= hidden
	}
	return udpDatagram{
		headroom: d.Headroom, multicast: d.Multicast,
		// Only unicast sends saved a reservation before Multicast was added.
		legacyCopy: !d.Unicast && !d.Multicast && d.Headroom == udpRoomUnknown && len(d.From) == 0,
		overhead:   d.Overhead,
		data:       slices.Clone(d.Data), port: d.Port, older: d.Older, from: slices.Clone(d.From),
		stamp: slices.Clone(d.Stamp), contStamp: slices.Clone(d.ContStamp), beside: slices.Clone(d.Beside),
	}
}

type snapIPv4McastKey struct {
	Multi [4]byte
	Iface [4]byte
}

type snapIPv6McastKey struct {
	Addr    [16]byte
	Ifindex uint32
}

type snapTCPSlot struct {
	LinkLocal bool
	Port      uint16
	Six       bool
}

type snapNecpSession struct {
	Last     uint32
	Policies map[uint32][]byte
	Priority uint32
}

func toSnapNecpSession(s *necpSession) *snapNecpSession {
	if s == nil {
		return nil
	}
	return &snapNecpSession{Last: s.last, Policies: cloneValues(s.policies, slices.Clone), Priority: s.priority}
}

func fromSnapNecpSession(s *snapNecpSession) *necpSession {
	if s == nil {
		return nil
	}
	return &necpSession{last: s.Last, policies: cloneValues(s.Policies, slices.Clone), priority: s.Priority}
}

type snapNecpClientEntry struct {
	ID         [16]byte
	Params     []byte
	Result     []byte
	ResultRead bool
}

type snapNecpClientFD struct {
	Flags       uint32
	NextID      uint64
	Clients     map[[16]byte]*snapNecpClientEntry
	Flows       map[[16]byte]*snapNecpClientEntry
	Order       [][16]byte
	Changes     uint64
	SysctlsAddr uint64
}

func toSnapNecpClientMap(in map[[16]byte]*necpClientEntry) map[[16]byte]*snapNecpClientEntry {
	out := make(map[[16]byte]*snapNecpClientEntry, len(in))
	for k, v := range in {
		if v != nil {
			out[k] = &snapNecpClientEntry{ID: v.id, Params: slices.Clone(v.params), Result: slices.Clone(v.result), ResultRead: v.resultRead}
		}
	}
	return out
}

func fromSnapNecpClientMap(in map[[16]byte]*snapNecpClientEntry) map[[16]byte]*necpClientEntry {
	out := make(map[[16]byte]*necpClientEntry, len(in))
	for k, v := range in {
		if v != nil {
			out[k] = &necpClientEntry{id: v.ID, params: slices.Clone(v.Params), result: slices.Clone(v.Result), resultRead: v.ResultRead}
		}
	}
	return out
}

func toSnapNecpClientFD(nc *necpClientFD) *snapNecpClientFD {
	if nc == nil {
		return nil
	}
	return &snapNecpClientFD{
		Flags: nc.flags, NextID: nc.nextID, Clients: toSnapNecpClientMap(nc.clients), Flows: toSnapNecpClientMap(nc.flows),
		Order: slices.Clone(nc.order), Changes: nc.changes, SysctlsAddr: nc.sysctlsAddr,
	}
}

func fromSnapNecpClientFD(nc *snapNecpClientFD) *necpClientFD {
	if nc == nil {
		return nil
	}
	return &necpClientFD{
		flags: nc.Flags, nextID: nc.NextID, clients: fromSnapNecpClientMap(nc.Clients), flows: fromSnapNecpClientMap(nc.Flows),
		order: slices.Clone(nc.Order), changes: nc.Changes, sysctlsAddr: nc.SysctlsAddr,
	}
}

type snapDNSConn struct {
	Shared, Closed bool
}

func toSnapDNSConn(c *dnsConn) *snapDNSConn {
	if c == nil {
		return nil
	}
	return &snapDNSConn{Shared: c.shared, Closed: c.closed}
}

type snapNetAgent struct {
	Body     []byte
	Uses     uint64
	Tokens   [][]byte
	LowWater uint32
}

func toSnapNetAgent(a *netAgent) *snapNetAgent {
	if a == nil {
		return nil
	}
	tokCopy := make([][]byte, len(a.tokens))
	for i, t := range a.tokens {
		tokCopy[i] = slices.Clone(t)
	}
	return &snapNetAgent{Body: slices.Clone(a.body), Uses: a.uses, Tokens: tokCopy, LowWater: a.lowWater}
}

func fromSnapNetAgent(a *snapNetAgent) *netAgent {
	if a == nil {
		return nil
	}
	tokCopy := make([][]byte, len(a.Tokens))
	for i, t := range a.Tokens {
		tokCopy[i] = slices.Clone(t)
	}
	return &netAgent{body: slices.Clone(a.Body), uses: a.Uses, tokens: tokCopy, lowWater: a.LowWater}
}

type snapKevent struct {
	Ident          uint64
	Filter         int16
	Flags          uint16
	Qos            uint32
	Udata          uint64
	Fflags, Xflags uint32
	Data           int64
	Ext            [4]uint64
	PipeGeneration uint64
	Deferred       bool
	Armed          uint64 `json:",omitempty"`
	Pending        uint32
}

func toSnapKevent(k kevent) snapKevent {
	return snapKevent{
		Ident: k.ident, Filter: k.filter, Flags: k.flags, Qos: k.qos, Udata: k.udata,
		Fflags: k.fflags, Xflags: k.xflags, Data: k.data, Ext: k.ext, PipeGeneration: k.pipeGeneration,
		Deferred: k.deferred, Pending: k.pending, Armed: k.armed,
	}
}

func fromSnapKevent(k snapKevent) kevent {
	return kevent{
		ident: k.Ident, filter: k.Filter, flags: k.Flags, qos: k.Qos, udata: k.Udata,
		fflags: k.Fflags, xflags: k.Xflags, data: k.Data, ext: k.Ext, pipeGeneration: k.PipeGeneration,
		deferred: k.Deferred, pending: k.Pending, armed: arrivedBy(k.Armed),
	}
}

type snapWatchKey struct{ Ident, Udata uint64 }

type snapSignalWatch struct {
	Event              snapKevent
	Count              int64
	Disabled, Deferred bool
}

type snapPipeWatch struct {
	Filter       int16
	Ident, Udata uint64
}

type snapStretch struct{ Addr, Size uint64 }

type snapTakenPlace struct {
	UID, GID uint32
	Groups   []uint32
}

type snapAMXState struct {
	X, Y [512]byte
	Z    [64][64]byte
}

func toSnapAMX(a *amxState) *snapAMXState {
	if a == nil {
		return nil
	}
	return &snapAMXState{X: a.x, Y: a.y, Z: a.z}
}

func fromSnapAMX(a *snapAMXState) *amxState {
	if a == nil {
		return nil
	}
	return &amxState{x: a.X, y: a.Y, z: a.Z}
}

type snapResult struct {
	X0    uint64
	Carry bool
}

func toSnapResult(r result) snapResult   { return snapResult{X0: r.x0, Carry: r.carry} }
func fromSnapResult(r snapResult) result { return result{x0: r.X0, carry: r.Carry} }

type snapSelecting struct {
	Sets    [3]uint64
	Asked   [3][]byte
	StdinFD int
}

type snapWaiting4 struct {
	PID, Group               uint32
	SignedPID                int32
	Status, Rusage, Options  uint64
	Info                     uint64
	ID, Unended, Leave, NoCh bool
}

func toSnapWaiting4(w *waiting4) *snapWaiting4 {
	if w == nil {
		return nil
	}
	return &snapWaiting4{
		SignedPID: w.pid, Status: w.status, Rusage: w.rusage, Options: w.options, Group: w.group,
		Info: w.info, ID: w.id, Unended: w.unended, Leave: w.leave, NoCh: w.noChildren,
	}
}

func fromSnapWaiting4(w *snapWaiting4) *waiting4 {
	if w == nil {
		return nil
	}
	return &waiting4{
		pid: w.SignedPID, status: w.Status, rusage: w.Rusage, options: w.Options, group: w.Group,
		info: w.Info, id: w.ID, unended: w.Unended, leave: w.Leave, noChildren: w.NoCh,
	}
}

type snapMessage struct {
	Msg, Option, SendSize, RcvSize, RcvMsg uint64
	RcvName, Timeout                       uint32
	Inline                                 bool
	Bits, Remote, Local, ID                uint32
	Aux, AuxSendSize, AuxRcv, AuxRcvSize   uint64
}

func toSnapMessage(m *message) *snapMessage {
	if m == nil {
		return nil
	}
	return &snapMessage{
		Msg: m.msg, Option: m.option, SendSize: m.sendSize, RcvSize: m.rcvSize, RcvMsg: m.rcvMsg,
		RcvName: m.rcvName, Timeout: m.timeout, Inline: m.inline,
		Bits: m.bits, Remote: m.remote, Local: m.local, ID: m.id,
		Aux: m.aux, AuxSendSize: m.auxSendSize, AuxRcv: m.auxRcv, AuxRcvSize: m.auxRcvSize,
	}
}

func fromSnapMessage(m *snapMessage) *message {
	if m == nil {
		return nil
	}
	return &message{
		msg: m.Msg, option: m.Option, sendSize: m.SendSize, rcvSize: m.RcvSize, rcvMsg: m.RcvMsg,
		rcvName: m.RcvName, timeout: m.Timeout, inline: m.Inline,
		bits: m.Bits, remote: m.Remote, local: m.Local, id: m.ID,
		aux: m.Aux, auxSendSize: m.AuxSendSize, auxRcv: m.AuxRcv, auxRcvSize: m.AuxRcvSize,
	}
}

type snapSigAction struct {
	Handler, Tramp uint64
	Mask, Flags    uint32
}

type snapUsed struct {
	User, System         int64
	Most                 uint64
	Minor, Major, Waits  uint64
	Signals, Involuntary uint64
}

type snapTaskPolicy struct {
	Suppression    [9]uint32
	Role           uint32
	Base, Override [2]uint32
}

type snapLineage struct {
	UUID                   [16]byte
	Unique, ParentUnique   uint64
	Version, ParentVersion uint32
}

type snapRestartable struct{ From, To, Back uint64 }

type snapReclaimRing struct {
	Addr, Size, Header, Length, Sampled, Estimate uint64
}

func toSnapReclaimRing(r *reclaimRing) *snapReclaimRing {
	if r == nil {
		return nil
	}
	return &snapReclaimRing{Addr: r.addr, Size: r.size, Header: r.header, Length: r.length, Sampled: r.sampled, Estimate: r.estimate}
}

func fromSnapReclaimRing(r *snapReclaimRing) *reclaimRing {
	if r == nil {
		return nil
	}
	return &reclaimRing{addr: r.Addr, size: r.Size, header: r.Header, length: r.Length, sampled: r.Sampled, estimate: r.Estimate}
}

type snapAttachment struct {
	At uint64
	ID int32
	In bool
}

type snapSemUndo struct {
	Set, By int
	Num     uint16
}

type snapOtherIDs struct {
	RUID, SVUID, RGID, SVGID uint32
}

func toSnapOtherIDs(o *otherIDs) *snapOtherIDs {
	if o == nil {
		return nil
	}
	return &snapOtherIDs{RUID: o.ruid, SVUID: o.svuid, RGID: o.rgid, SVGID: o.svgid}
}

func fromSnapOtherIDs(o *snapOtherIDs) *otherIDs {
	if o == nil {
		return nil
	}
	return &otherIDs{ruid: o.RUID, svuid: o.SVUID, rgid: o.RGID, svgid: o.SVGID}
}

type snapHeldExtension struct {
	Token string
	Times int
}

type snapExtensions struct {
	Last int64
	Held map[int64]*snapHeldExtension
}

func toSnapExtensions(ex *extensions) *snapExtensions {
	if ex == nil {
		return nil
	}
	out := &snapExtensions{Last: ex.last, Held: make(map[int64]*snapHeldExtension, len(ex.held))}
	for k, v := range ex.held {
		if v != nil {
			out.Held[k] = &snapHeldExtension{Token: v.token, Times: v.times}
		}
	}
	return out
}

func fromSnapExtensions(ex *snapExtensions) *extensions {
	if ex == nil {
		return nil
	}
	out := &extensions{last: ex.Last, held: make(map[int64]*heldExtension, len(ex.Held))}
	for k, v := range ex.Held {
		if v != nil {
			out.held[k] = &heldExtension{token: v.Token, times: v.Times}
		}
	}
	return out
}

type snapCPUTimer struct {
	Left, Interval int64
}

type snapIOProp struct {
	Name  string
	Value []byte
	Text  bool
}

type snapSemaphore struct {
	Value uint16
	PID   int32
}

type snapSemDone struct {
	Num       uint16
	By, Flags int16
}

type snapQueued struct {
	Kind int64
	Data []byte
}

type snapTypedLine struct {
	Size int
	End  bool
}

type snapFSEInfo struct {
	Dev, Mode, UID uint32
	Ino            uint64
}

type snapFSEPart struct {
	Path string
	Info *snapFSEInfo
}

func toSnapFSEPart(fp *fsePart) *snapFSEPart {
	if fp == nil {
		return nil
	}
	out := &snapFSEPart{Path: fp.path}
	if fp.info != nil {
		out.Info = &snapFSEInfo{Dev: fp.info.dev, Mode: fp.info.mode, UID: fp.info.uid, Ino: fp.info.ino}
	}
	return out
}

func fromSnapFSEPart(fp *snapFSEPart) *fsePart {
	if fp == nil {
		return nil
	}
	out := &fsePart{path: fp.Path}
	if fp.Info != nil {
		out.info = &fseInfo{dev: fp.Info.Dev, mode: fp.Info.Mode, uid: fp.Info.UID, ino: fp.Info.Ino}
	}
	return out
}

type snapFSEvent struct {
	Kind, PID int32
	Parts     []snapFSEPart
	Time      uint64
}

func toSnapFSEvent(ev *fsEvent) *snapFSEvent {
	if ev == nil {
		return nil
	}
	parts := make([]snapFSEPart, len(ev.parts))
	for i := range ev.parts {
		parts[i] = *toSnapFSEPart(&ev.parts[i])
	}
	return &snapFSEvent{Kind: ev.kind, PID: ev.pid, Parts: parts, Time: ev.time}
}

func fromSnapFSEvent(ev *snapFSEvent) *fsEvent {
	if ev == nil {
		return nil
	}
	parts := make([]fsePart, len(ev.Parts))
	for i := range ev.Parts {
		parts[i] = *fromSnapFSEPart(&ev.Parts[i])
	}
	return &fsEvent{kind: ev.Kind, pid: ev.PID, parts: parts, time: ev.Time}
}

type snapAuditInfo struct {
	Auid, Port, Kind uint32
	Addr             [4]uint32
	Flags            uint64
}

type snapACL struct {
	Flags   uint32
	Entries [][]byte
}

type snapLaunchdJob struct {
	Label, Program, UserName string
	ProgramArguments         []string
	MachServicesGob          []byte
	EnvironmentVariables     map[string]string
	InitGroupsGob            []byte
	LimitLoadGob             []byte
	Disabled, EnableTrans    bool
	KeepAliveGob             []byte
	SocketsGob, EventsGob    []byte
	Agent, XPCService        bool
	ServiceGob, RawGob       []byte
	Path                     string
}

type snapJob struct {
	Environment                     []string
	Label, Program, Session         string
	Arguments                       []string
	Transactions, KeepAlive, Legacy bool
	Sockets, Agent                  bool
	EventsGob                       []byte
	Plist                           *snapLaunchdJob
}

func toSnapJob(j *Job) (*snapJob, error) {
	if j == nil {
		return nil, nil
	}
	evGob, err := encodeAnyGob(j.events)
	if err != nil {
		return nil, err
	}
	out := &snapJob{
		Environment: slices.Clone(j.environment),
		Label:       j.Label, Program: j.Program, Session: j.Session, Arguments: slices.Clone(j.Arguments),
		Transactions: j.Transactions, KeepAlive: j.KeepAlive, Legacy: j.legacy, Sockets: j.Sockets, Agent: j.Agent, EventsGob: evGob,
	}
	if j.plist != nil {
		lp := j.plist
		machGob, err := encodeAnyGob(lp.MachServices)
		if err != nil {
			return nil, err
		}
		initGob, err := encodeAnyGob(lp.InitGroups)
		if err != nil {
			return nil, err
		}
		limGob, err := encodeAnyGob(lp.LimitLoadToSessionType)
		if err != nil {
			return nil, err
		}
		kaGob, err := encodeAnyGob(lp.KeepAlive)
		if err != nil {
			return nil, err
		}
		sockGob, err := encodeAnyGob(lp.Sockets)
		if err != nil {
			return nil, err
		}
		leGob, err := encodeAnyGob(lp.LaunchEvents)
		if err != nil {
			return nil, err
		}
		svcGob, err := encodeAnyGob(lp.service)
		if err != nil {
			return nil, err
		}
		rawGob, err := encodeAnyGob(lp.raw)
		if err != nil {
			return nil, err
		}
		out.Plist = &snapLaunchdJob{
			Label: lp.Label, Program: lp.Program, UserName: lp.UserName,
			ProgramArguments: slices.Clone(lp.ProgramArguments), MachServicesGob: machGob,
			EnvironmentVariables: maps.Clone(lp.EnvironmentVariables), InitGroupsGob: initGob,
			LimitLoadGob: limGob, Disabled: lp.Disabled, EnableTrans: lp.EnableTransactions,
			KeepAliveGob: kaGob, SocketsGob: sockGob, EventsGob: leGob,
			Agent: lp.agent, XPCService: lp.xpcService, ServiceGob: svcGob, RawGob: rawGob, Path: lp.path,
		}
	}
	return out, nil
}

func fromSnapJob(sj *snapJob) (*Job, error) {
	if sj == nil {
		return nil, nil
	}
	evAny, err := decodeAnyGob(sj.EventsGob)
	if err != nil {
		return nil, err
	}
	evMap, _ := evAny.(map[string]any)
	out := &Job{
		environment: slices.Clone(sj.Environment),
		Label:       sj.Label, Program: sj.Program, Session: sj.Session, Arguments: slices.Clone(sj.Arguments),
		Transactions: sj.Transactions, KeepAlive: sj.KeepAlive, legacy: sj.Legacy, Sockets: sj.Sockets, Agent: sj.Agent, events: evMap,
	}
	if sj.Plist != nil {
		sp := sj.Plist
		decMap := func(b []byte) (map[string]any, error) {
			v, err := decodeAnyGob(b)
			if err != nil {
				return nil, err
			}
			m, _ := v.(map[string]any)
			return m, nil
		}
		mach, err := decMap(sp.MachServicesGob)
		if err != nil {
			return nil, err
		}
		initG, err := decodeAnyGob(sp.InitGroupsGob)
		if err != nil {
			return nil, err
		}
		lim, err := decodeAnyGob(sp.LimitLoadGob)
		if err != nil {
			return nil, err
		}
		ka, err := decodeAnyGob(sp.KeepAliveGob)
		if err != nil {
			return nil, err
		}
		sock, err := decMap(sp.SocketsGob)
		if err != nil {
			return nil, err
		}
		le, err := decMap(sp.EventsGob)
		if err != nil {
			return nil, err
		}
		svc, err := decMap(sp.ServiceGob)
		if err != nil {
			return nil, err
		}
		raw, err := decMap(sp.RawGob)
		if err != nil {
			return nil, err
		}
		out.plist = &launchdJob{
			Label: sp.Label, Program: sp.Program, UserName: sp.UserName,
			ProgramArguments: slices.Clone(sp.ProgramArguments), MachServices: mach,
			EnvironmentVariables: maps.Clone(sp.EnvironmentVariables), InitGroups: initG,
			LimitLoadToSessionType: lim, Disabled: sp.Disabled, EnableTransactions: sp.EnableTrans,
			KeepAlive: ka, Sockets: sock, LaunchEvents: le,
			agent: sp.Agent, xpcService: sp.XPCService, service: svc, raw: raw, path: sp.Path,
		}
	}
	return out, nil
}

type snapSandboxPersonaKey struct {
	Persona uint32
	Key     string
}

type snapSandboxUser struct {
	UID        uint32
	Home, Temp string
	Groups     map[string]string
	Data       map[snapSandboxPersonaKey]string
}

type snapSandboxUserTable struct {
	ForegroundUID uint32
	Users         map[uint32]*snapSandboxUser
	SysContainers map[string]string
	SysGroups     map[string]string
}

func toSnapSandboxUserTable(t *sandboxUserTable) *snapSandboxUserTable {
	if t == nil {
		return nil
	}
	out := &snapSandboxUserTable{
		ForegroundUID: t.foregroundUID,
		Users:         make(map[uint32]*snapSandboxUser, len(t.users)),
		SysContainers: maps.Clone(t.sysContainers),
		SysGroups:     maps.Clone(t.sysGroups),
	}
	for uid, u := range t.users {
		if u == nil {
			continue
		}
		dm := make(map[snapSandboxPersonaKey]string, len(u.data))
		for k, v := range u.data {
			dm[snapSandboxPersonaKey{Persona: k.persona, Key: k.key}] = v
		}
		out.Users[uid] = &snapSandboxUser{UID: u.uid, Home: u.home, Temp: u.temp, Groups: maps.Clone(u.groups), Data: dm}
	}
	return out
}

func fromSnapSandboxUserTable(t *snapSandboxUserTable) *sandboxUserTable {
	if t == nil {
		return nil
	}
	out := &sandboxUserTable{
		foregroundUID: t.ForegroundUID,
		users:         make(map[uint32]*sandboxUser, len(t.Users)),
		sysContainers: maps.Clone(t.SysContainers),
		sysGroups:     maps.Clone(t.SysGroups),
	}
	for uid, u := range t.Users {
		if u == nil {
			continue
		}
		dm := make(map[sandboxPersonaKey]string, len(u.Data))
		for k, v := range u.Data {
			dm[sandboxPersonaKey{persona: k.Persona, key: k.Key}] = v
		}
		out.users[uid] = &sandboxUser{uid: u.UID, home: u.Home, temp: u.Temp, groups: maps.Clone(u.Groups), data: dm}
	}
	return out
}

type snapNexusParams struct {
	Name                                                   [64]byte
	Namelen, Typ, Flags, Format, Ifindex, RejectOnClose    uint32
	TxRings, RxRings, TxSlots, RxSlots, BufSize, LargeBuf  uint32
	StatsSize, FlowadvMax, NexusadvSize, Pipes, Extensions uint32
	Mhints, Capabilities, Qmap, MaxFrags                   uint32
}

type snapNexusController struct {
	Order     [][16]byte
	Bindings  map[nexusPort]nexusBinding
	Providers map[[16]byte]snapNexusParams
	Instances map[[16]byte][16]byte // instance UUID -> provider UUID
}

func toSnapNexusController(c *nexusController) *snapNexusController {
	if c == nil {
		return nil
	}
	out := &snapNexusController{
		Order:     slices.Clone(c.order),
		Bindings:  maps.Clone(c.bindings),
		Providers: make(map[[16]byte]snapNexusParams, len(c.providers)),
		Instances: make(map[[16]byte][16]byte, len(c.instances)),
	}
	ptrToID := make(map[*nexusProvider][16]byte, len(c.providers))
	for id, pr := range c.providers {
		if pr == nil {
			continue
		}
		ptrToID[pr] = id
		p := pr.params
		out.Providers[id] = snapNexusParams{
			Name: p.name, Namelen: p.namelen, Typ: p.typ, Flags: p.flags, Format: p.format, Ifindex: p.ifindex, RejectOnClose: p.rejectOnClose,
			TxRings: p.txRings, RxRings: p.rxRings, TxSlots: p.txSlots, RxSlots: p.rxSlots, BufSize: p.bufSize, LargeBuf: p.largeBuf,
			StatsSize: p.statsSize, FlowadvMax: p.flowadvMax, NexusadvSize: p.nexusadvSize, Pipes: p.pipes, Extensions: p.extensions,
			Mhints: p.mhints, Capabilities: p.capabilities, Qmap: p.qmap, MaxFrags: p.maxFrags,
		}
	}
	for instID, pr := range c.instances {
		if provID, ok := ptrToID[pr]; ok {
			out.Instances[instID] = provID
		}
	}
	return out
}

func fromSnapNexusController(c *snapNexusController) *nexusController {
	if c == nil {
		return nil
	}
	out := &nexusController{
		order:     slices.Clone(c.Order),
		bindings:  maps.Clone(c.Bindings),
		providers: make(map[[16]byte]*nexusProvider, len(c.Providers)),
		instances: make(map[[16]byte]*nexusProvider, len(c.Instances)),
	}
	for id, p := range c.Providers {
		out.providers[id] = &nexusProvider{params: nexusParams{
			name: p.Name, namelen: p.Namelen, typ: p.Typ, flags: p.Flags, format: p.Format, ifindex: p.Ifindex, rejectOnClose: p.RejectOnClose,
			txRings: p.TxRings, rxRings: p.RxRings, txSlots: p.TxSlots, rxSlots: p.RxSlots, bufSize: p.BufSize, largeBuf: p.LargeBuf,
			statsSize: p.StatsSize, flowadvMax: p.FlowadvMax, nexusadvSize: p.NexusadvSize, pipes: p.Pipes, extensions: p.Extensions,
			mhints: p.Mhints, capabilities: p.Capabilities, qmap: p.Qmap, maxFrags: p.MaxFrags,
		}}
	}
	for instID, provID := range c.Instances {
		if pr := out.providers[provID]; pr != nil {
			out.instances[instID] = pr
		}
	}
	return out
}
