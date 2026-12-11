package emulator

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// spent is where a run's time went, for profile: in the guests, in looking at what every
// process waits for (sweep), and in waiting for a timer or the host with nothing to run.
var spent struct{ guest, sweep, sweeps, idle atomic.Int64 }

// profile says where a run's time goes, for IPSWRUN_PROFILE=<seconds>: for each such stretch,
// on the standard error, the share of it each process had the turn for (a look at what is
// running that takes no lock, and counts a machine that waits as its last process's), the
// time spent in the guests, in sweeps and with nothing to run, and the functions of the
// emulator that were on the stack of the thread the machine runs on, by how often. The Go
// profiler is no use for that: the thread is the virtual CPU's, and what it reports of it is
// the call into the hypervisor.
func (m *Machine) profile() {
	every, err := strconv.ParseFloat(os.Getenv("IPSWRUN_PROFILE"), 64)
	if err != nil || every <= 0 {
		return
	}
	const prefix = "github.com/KishanBagaria/ipswrun/emulator."
	go func() {
		began := time.Now()
		buf := make([]byte, 4<<20)
		for {
			turns, stacks, looks, stacked := map[string]int{}, map[string]int{}, 0, 0
			for until := time.Now().Add(time.Duration(every * float64(time.Second))); time.Now().Before(until); {
				time.Sleep(2 * time.Millisecond)
				if p := m.running; p != nil {
					turns[p.name]++
				}
				if looks++; looks%4 != 0 {
					continue
				}
				for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
					if !strings.Contains(g, prefix+"(*Machine).run(") {
						continue
					}
					stacked++
					on := map[string]bool{}
					for _, l := range strings.Split(g, "\n") {
						fn, ok := strings.CutPrefix(l, prefix)
						if i := strings.LastIndex(fn, "("); ok && i > 0 && !on[fn[:i]] {
							on[fn[:i]] = true
							stacks[fn[:i]]++
						}
					}
				}
			}
			line := fmt.Sprintf("profile to %.0fs: guest %.1fs, %d sweeps %.1fs, idle %.1fs;", time.Since(began).Seconds(),
				float64(spent.guest.Swap(0))/1e9, spent.sweeps.Swap(0), float64(spent.sweep.Swap(0))/1e9, float64(spent.idle.Swap(0))/1e9)
			for _, name := range top(turns, 7) {
				line += fmt.Sprintf(" %s %d%%", name, turns[name]*100/looks)
			}
			fmt.Fprintln(os.Stderr, line)
			for _, fn := range top(stacks, 60) {
				fmt.Fprintf(os.Stderr, "  %3d%% %s\n", stacks[fn]*100/max(stacked, 1), fn)
			}
		}
	}()
}

// top is the n keys of counts with the most, most first.
func top(counts map[string]int, n int) []string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int { return counts[b] - counts[a] })
	return keys[:min(len(keys), n)]
}
