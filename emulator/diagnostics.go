package emulator

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// String returns a stable machine-readable name for StopKind.
func (k StopKind) String() string {
	switch k {
	case StopUnimplemented:
		return "unimplemented"
	case StopTimeout:
		return "timeout"
	case StopNoCache:
		return "no_cache"
	case StopIdle:
		return "idle"
	case StopCanceled:
		return "canceled"
	default:
		return "other"
	}
}

// MissingCall is a structured summary of an unimplemented syscall, Mach trap, MIG routine, or
// ignored kevent filter encountered under Survey (--missing).
type MissingCall struct {
	Kind  string `json:"kind"`            // "call", "mach_message", or "kevent_filter"
	Name  string `json:"name"`            // e.g. "syscall 2 fork"
	Count int    `json:"count"`           // how many times invoked
	Where string `json:"where,omitempty"` // symbolized first caller
}

// MissingCalls returns structured unimplemented call records for p.
func (p *Process) MissingCalls() []MissingCall {
	var out []MissingCall
	for _, m := range p.missing {
		out = append(out, MissingCall{Kind: "call", Name: m.name, Count: m.count, Where: p.where(m.lr)})
	}
	type msgEntry struct {
		u     unknownMIG
		count int
	}
	var msgs []msgEntry
	for u, count := range p.unknown {
		msgs = append(msgs, msgEntry{u: u, count: count})
	}
	slices.SortFunc(msgs, func(a, b msgEntry) int {
		return cmp.Or(cmp.Compare(a.u.id, b.u.id), cmp.Compare(a.u.port, b.u.port), cmp.Compare(a.u.lr, b.u.lr))
	})
	for _, e := range msgs {
		out = append(out, MissingCall{
			Kind:  "mach_message",
			Name:  fmt.Sprintf("mach message %d to port %#x", e.u.id, e.u.port),
			Count: e.count,
			Where: p.where(e.u.lr),
		})
	}
	var filters []int
	for f := range p.ignored {
		filters = append(filters, f)
	}
	slices.Sort(filters)
	for _, f := range filters {
		out = append(out, MissingCall{
			Kind:  "kevent_filter",
			Name:  fmt.Sprintf("kevent filter %d", f),
			Count: p.ignored[f],
		})
	}
	return out
}

// MissingService records a Mach service lookup that launchd answered with BOOTSTRAP_UNKNOWN_SERVICE (1102).
type MissingService struct {
	Service string `json:"service"`
	Caller  string `json:"caller"`
	Domain  string `json:"domain"` // "system" or "user"
	Count   int    `json:"count"`
	Owner   string `json:"owner"` // "daemon", "agent", "quiet_agent", "none", or "unknown"
}

type missingServiceKey struct {
	service, caller, domain string
}

func (o ServiceOwner) label() string {
	switch o {
	case Daemons:
		return "daemon"
	case Agents:
		return "agent"
	case QuietAgents:
		return "quiet_agent"
	default:
		return "none"
	}
}

func (m *Machine) recordMissingService(p *Process, name string, userDomain bool) {
	if name == "" || m.warming {
		return
	}
	if m.missingServices == nil {
		m.missingServices = map[missingServiceKey]int{}
	}
	domain := "system"
	if userDomain {
		domain = "user"
	}
	m.missingServices[missingServiceKey{service: name, caller: p.label, domain: domain}]++
}

// MissingServices returns every Mach service lookup that launchd refused with 1102 during the run,
// sorted by descending count then service name, annotated with whether the release has a plist
// owning that service.
func (m *Machine) MissingServices() []MissingService {
	if m == nil || len(m.missingServices) == 0 {
		return nil
	}
	owners := map[string]string{}
	out := make([]MissingService, 0, len(m.missingServices))
	for k, count := range m.missingServices {
		owner, seen := owners[k.service]
		if !seen {
			owner = "unknown"
			if m.cfg.ServiceOwner != nil {
				if so, err := m.cfg.ServiceOwner(k.service); err == nil {
					owner = so.label()
				}
			}
			owners[k.service] = owner
		}
		out = append(out, MissingService{
			Service: k.service,
			Caller:  k.caller,
			Domain:  k.domain,
			Count:   count,
			Owner:   owner,
		})
	}
	slices.SortFunc(out, func(a, b MissingService) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Service, b.Service), cmp.Compare(a.Caller, b.Caller), cmp.Compare(a.Domain, b.Domain))
	})
	return out
}

// FormatMissingServices formats refused Mach service lookups as a compact human-readable block.
func FormatMissingServices(list []MissingService) string {
	if len(list) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range list {
		fmt.Fprintf(&b, "  %4d× %s (caller=%s, domain=%s, release=%s)\n", s.Count, s.Service, s.Caller, s.Domain, s.Owner)
	}
	return b.String()
}

// enrichStopError attaches process identity and a symbolized backtrace to a StopError when a
// specific process p caused the stop. Machine-wide stops (idle, wait-timeout, deadlock) pass p == nil.
func (m *Machine) enrichStopError(err error, p *Process) {
	var se *StopError
	if m == nil || p == nil || !errors.As(err, &se) {
		return
	}
	if se.Process == "" {
		se.Process = p.label
	}
	if se.PID == 0 {
		se.PID = p.pid
	}
	if len(se.Backtrace) == 0 && p.uc != nil {
		for _, addr := range p.backtrace() {
			se.Backtrace = append(se.Backtrace, p.where(addr))
		}
	}
}
