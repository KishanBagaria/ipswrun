package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// lockProfile says, for IPSWRUN_LOCKPROF=<seconds>, where a machine of several processors
// spends the time its lock is held: every such stretch, on the standard error, a lockprof line
// with the share of looks that found a processor's thread (or the coordinator) holding the lock,
// in a guest, or waiting for the lock, then the functions on the holder's stack by the share of
// held looks they were on (from the run's start), the innermost function of ipswrun's (in) and
// the function at the top (at), with the innermost of ipswrun's under it. A look is a picture of every goroutine's stack; a thread is
// taken to hold the lock unless its stack shows it in a guest (the hypervisor's run, from
// mcRunThreadLocked, or mcAnswerClock), waiting on the lock or its conditions, or the
// coordinator waiting for an event. "two" counts looks that found two holders, which the lock
// does not allow: what the classification gets wrong. Looks made while the machine's clock
// stood (see away: the host fetching for a guest) are counted apart ("away"), and the functions
// are those of the looks made while it went on, which are what the lock costs the guests' time;
// "away in" is the innermost functions of the others. Last come the system calls and Mach
// traps that took the most host time with the clock going ("call"), with how often each was
// made and how long the clock stood in them: the lock is held for nearly all of a call.
func (m *Machine) lockProfile() {
	every, err := strconv.ParseFloat(os.Getenv("IPSWRUN_LOCKPROF"), 64)
	if err != nil || !(every > 0) || math.IsInf(every, 0) || !m.multiCore() {
		return
	}
	lockCalls.on.Store(true)
	go func() {
		began := time.Now()
		buf := make([]byte, 8<<20)
		var looks, heldLooks, awayLooks, heldAway, two, guest, wait int
		on, inner, leaf, awayInner := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
		next := began.Add(time.Duration(every * float64(time.Second)))
		for ran := false; ; {
			time.Sleep(10 * time.Millisecond)
			holders, machine := 0, false
			m.clock.mu.Lock()
			away := m.clock.aways != 0
			m.clock.mu.Unlock()
			for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
				fns, status := stackFuncs(g)
				state := lockState(fns, status)
				machine = machine || state != ""
				switch state {
				case "held":
					holders++
					if holders > 1 {
						continue
					}
					if away {
						for _, fn := range fns {
							if short, ours := lockProfName(fn); ours {
								awayInner[short]++
								break
							}
						}
						continue
					}
					seen := map[string]bool{}
					first := true
					at := ""
					for i, fn := range fns {
						short, ours := lockProfName(fn)
						if i == 0 {
							at = short
						}
						if at != "" && ours {
							if at != short {
								at += " < " + short
							}
							leaf[at]++
							at = ""
						}
						if !ours || seen[short] {
							continue
						}
						seen[short] = true
						on[short]++
						if first {
							inner[short]++
							first = false
						}
					}
				case "guest":
					guest++
				case "wait":
					wait++
				}
			}
			ended := ran && !machine
			ran = ran || machine
			if !machine && !ended {
				continue
			}
			looks++
			if away {
				awayLooks++
			}
			if holders > 0 && away {
				heldAway++
			} else if holders > 0 {
				heldLooks++
			}
			if holders > 1 {
				two++
			}
			if time.Now().Before(next) && !ended {
				continue
			}
			next = time.Now().Add(time.Duration(every * float64(time.Second)))
			fmt.Fprintf(os.Stderr, "lockprof to %.0fs: held %d%% of %d looks with the clock going, %d%% of %d away (two %d); threads in a guest %d, waiting %d\n",
				time.Since(began).Seconds(), heldLooks*100/max(looks-awayLooks, 1), looks-awayLooks, heldAway*100/max(awayLooks, 1), awayLooks, two, guest, wait)
			for _, fn := range top(on, 60) {
				fmt.Fprintf(os.Stderr, "  lp %3d%% %s\n", on[fn]*100/max(heldLooks, 1), fn)
			}
			for _, fn := range top(inner, 30) {
				fmt.Fprintf(os.Stderr, "  lp in %3d%% %s\n", inner[fn]*100/max(heldLooks, 1), fn)
			}
			for _, fn := range top(leaf, 15) {
				fmt.Fprintf(os.Stderr, "  lp at %3d%% %s\n", leaf[fn]*100/max(heldLooks, 1), fn)
			}
			for _, fn := range top(awayInner, 10) {
				fmt.Fprintf(os.Stderr, "  lp away in %3d%% %s\n", awayInner[fn]*100/max(heldAway, 1), fn)
			}
			lockCallsReport()
			if ended {
				return
			}
		}
	}()
}

// stackFuncs is the functions of one goroutine's stack in runtime.Stack's form, innermost
// first, and what the goroutine was doing (its header's status, such as running or select).
func stackFuncs(g string) (fns []string, status string) {
	for i, l := range strings.Split(g, "\n") {
		if i == 0 {
			if _, after, ok := strings.Cut(l, "["); ok {
				status, _, _ = strings.Cut(after, "]")
				status, _, _ = strings.Cut(status, ",")
			}
			continue
		}
		if l == "" || l[0] == '\t' || strings.HasPrefix(l, "created by ") {
			continue // a source line, or where the goroutine was made, which is not on its stack
		}
		if j := strings.LastIndex(l, "("); j > 0 {
			l = l[:j]
		}
		fns = append(fns, l)
	}
	return fns, status
}

const emulatorPkg = "github.com/KishanBagaria/ipswrun/emulator."

// lockState is what a goroutine is doing as far as the machine's lock goes: "held", "guest",
// "wait", or "" for a goroutine that is no processor's and not the coordinator. A parked
// goroutine's stack starts at the function that parked it, the runtime's own left out.
func lockState(fns []string, status string) string {
	worker, coordinator := false, false
	for _, fn := range fns {
		switch fn {
		case emulatorPkg + "(*Machine).vcpuWorker":
			worker = true
		case emulatorPkg + "(*Machine).mcCoordinator":
			coordinator = true
		}
	}
	if !worker && !coordinator {
		return ""
	}
	// first is the innermost function that is not the runtime's, sync's or time's.
	first := ""
	for _, fn := range fns {
		if !strings.HasPrefix(fn, "runtime.") && !strings.HasPrefix(fn, "sync.") && !strings.HasPrefix(fn, "time.") && !strings.HasPrefix(fn, "internal/") {
			first = fn
			break
		}
	}
	// A goroutine waiting on a mutex or a condition may be runnable (handed the lock but not
	// running yet) as well as parked, so its stack is what tells.
	for i, fn := range fns {
		if strings.HasPrefix(first, emulatorPkg+"(*Machine).") && strings.HasPrefix(fn, "sync.") {
			if fn == "sync.(*Cond).Wait" {
				return "wait" // every condition of the machine's is on its lock
			}
			if fn == "sync.(*Mutex).Lock" && i+1 < len(fns) {
				for _, f := range []string{"(*Machine).vcpuWorker", "(*Machine).mcRunThreadLocked", "(*Machine).mcCoordinator"} {
					if strings.HasPrefix(first, emulatorPkg+f) {
						return "wait"
					}
				}
			}
		}
	}
	switch status {
	case "select", "sleep":
		if first == emulatorPkg+"(*Machine).mcCoordinator" {
			return "wait"
		}
	}
	for i, fn := range fns {
		switch {
		case strings.HasSuffix(fn, "VCPU).run") && i+1 < len(fns) && fns[i+1] == emulatorPkg+"(*Machine).mcRunThreadLocked":
			return "guest"
		case fn == emulatorPkg+"(*Machine).mcAnswerClock":
			return "guest"
		}
	}
	return "held"
}

// lockProfName is fn shortened, and whether it is ipswrun's or its APFS and LZFSE readers'.
func lockProfName(fn string) (string, bool) {
	if s, ok := strings.CutPrefix(fn, emulatorPkg); ok {
		return s, true
	}
	for _, p := range []string{"github.com/KishanBagaria/ipswrun/", "github.com/blacktop/"} {
		if s, ok := strings.CutPrefix(fn, p); ok {
			return s, true
		}
	}
	return fn, false
}

// lockCalls is the host time each system call and Mach trap took, for lockProfile.
var lockCalls struct {
	on atomic.Bool
	sync.Mutex
	by map[string]*lockCall
}

type lockCall struct {
	n          int
	took, away time.Duration // away: how long the clock stood meanwhile (see away)
}

func lockCallUntimed() {}

// timeCall times a system call or a Mach trap for lockProfile; what it returns is called once
// the call is done.
func (p *Process) timeCall(kind string, n int64, names map[int64]string) func() {
	if !lockCalls.on.Load() {
		return lockCallUntimed
	}
	began, lost := time.Now(), p.m.clock.lostSoFar()
	return func() {
		took, away := time.Since(began), p.m.clock.lostSoFar()-lost
		key := fmt.Sprintf("%s %d", kind, n)
		if name, ok := names[n]; ok {
			key = kind + " " + name
		}
		lockCalls.Lock()
		defer lockCalls.Unlock()
		if lockCalls.by == nil {
			lockCalls.by = map[string]*lockCall{}
		}
		c := lockCalls.by[key]
		if c == nil {
			c = &lockCall{}
			lockCalls.by[key] = c
		}
		c.n++
		c.took += took
		c.away += away
	}
}

func lockCallsReport() {
	lockCalls.Lock()
	defer lockCalls.Unlock()
	going := func(c *lockCall) time.Duration { return c.took - c.away }
	keys := slices.SortedFunc(maps.Keys(lockCalls.by), func(a, b string) int {
		return cmp.Compare(going(lockCalls.by[b]), going(lockCalls.by[a]))
	})
	for _, k := range keys[:min(len(keys), 25)] {
		c := lockCalls.by[k]
		fmt.Fprintf(os.Stderr, "  lp call %s: %d, %.2fs with the clock going, %.2fs stood\n", k, c.n, going(c).Seconds(), c.away.Seconds())
	}
}
