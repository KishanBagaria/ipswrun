package emulator

import (
	"testing"
	"time"
)

func TestLaunchCPUAttribution(t *testing.T) {
	for _, cpus := range []int{1, 2} {
		c := &clock{stopped: time.Now()}
		m := &Machine{clock: c, cpus: cpus}
		p := &Process{m: m, current: &thread{}}
		since := &p.usage.since
		if m.multiCore() {
			since = &p.current.since
		}
		*since = c.now()
		c.warped = time.Millisecond
		done := m.beginLaunchd(p)
		c.warped += 3 * time.Millisecond
		done()
		c.warped += time.Millisecond
		if m.launchdCPU != 3*time.Millisecond || c.now().Sub(*since) != 2*time.Millisecond {
			t.Errorf("%d CPUs: launchd %v caller %v", cpus, m.launchdCPU, c.now().Sub(*since))
		}
	}
}
