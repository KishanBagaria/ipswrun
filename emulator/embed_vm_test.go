//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Two runs have a virtual CPU each: with one between them, neither would see the other come.
func TestRunsHaveTheirOwnVCPU(t *testing.T) {
	if !NativeAvailable() {
		t.Skip("no native backend")
	}
	var met, done sync.WaitGroup
	met.Add(2)
	both := make(chan struct{})
	go func() { met.Wait(); close(both) }()
	for range 2 {
		done.Go(func() {
			if err := vmDoRun(t.Context(), func() {
				met.Done()
				select {
				case <-both:
				case <-time.After(10 * time.Second):
					t.Error("the other run waits for this one's virtual CPU")
				}
			}); err != nil {
				t.Error(err)
			}
		})
	}
	done.Wait()
	if _, err := vmLease(t.Context(), vm.host.maxVCPUs()+1, 0); err == nil {
		t.Error("more virtual CPUs were given than the host has")
	}
	// With all of them at work, a run waits for one no longer than its context.
	all, err := vmLease(t.Context(), 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range vm.vcpus[:vm.vcpuCount.Load()] {
		c.leased = true
	}
	most := int(vm.vcpuCount.Load())
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = vmLease(ctx, vm.host.maxVCPUs(), 0)
	var stopped *StopError
	if !errors.As(err, &stopped) || stopped.Kind != StopCanceled {
		t.Errorf("a canceled wait for a virtual CPU: %v", err)
	}
	vmGiveBack(all)
	vmGiveBack(vm.vcpus[:most])
	for _, c := range vm.vcpus[:vm.vcpuCount.Load()] {
		if c.leased {
			t.Errorf("virtual CPU %d was not given back", c.index)
		}
	}
}
