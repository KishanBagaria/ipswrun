package emulator

import (
	"testing"
	"time"
)

// TestSoundRequests goes through the states of a stream as Virtualization's device was measured
// to.
func TestSoundRequests(t *testing.T) {
	m := &Machine{clock: &clock{boot: time.Now()}}
	d := &virtioSound{v: &virtioPCI{queues: make([]virtqueue, 4), f: &pciFunction{h: &pcieHost{k: &kextHost{m: m}}}}}
	params := func(period uint32, channels, format, rate byte) []byte {
		return append(le32(soundSetParams, 0, 2*period, period, 0), channels, format, rate, 0)
	}
	for i, c := range []struct {
		req  []byte
		want uint32
	}{
		{le32(soundPrepare, 0), soundBad},
		{params(4096, 2, 19, 8), soundBad},
		{params(4096, 3, 19, 7), soundBad},
		{params(0, 2, 19, 7), soundBad},
		{params(4096, 2, 19, 7), soundOK},
		{le32(soundStart, 0), soundBad},
		{le32(soundPrepare, 0), soundOK},
		{le32(soundPrepare, 0), soundOK},
		{le32(soundStop, 0), soundBad},
		{le32(soundStart, 0), soundOK},
		{params(4096, 2, 19, 7), soundBad},
		{le32(soundRelease, 0), soundBad},
		{le32(soundStop, 0), soundOK},
		{params(4096, 2, 19, 7), soundBad},
		{le32(soundStart, 0), soundOK},
		{le32(soundStop, 0), soundOK},
		{le32(soundRelease, 0), soundOK},
		{le32(soundPrepare, 2), soundBad},
		{le32(soundJackRemap, 0, 0, 0), soundNotSupport},
		{le32(soundPCMInfo, 0, 2, 32), soundOK},
		{le32(soundPCMInfo, 1, 2, 32), soundBad},
		{le32(soundPCMInfo, 0, 2, 24), soundBad},
		{le32(0x300, 0), soundBad},
	} {
		if got, _, _ := d.answer(c.req, 64); got != c.want {
			t.Errorf("request %d: %#x, want %#x", i, got, c.want)
		}
	}
	if got, info, _ := d.answer(le32(soundPCMInfo, 0, 2, 32), 63); got != soundBad || info != nil {
		t.Errorf("an answer with no room: %#x and %d bytes", got, len(info))
	}
}

// TestSoundTiming: a stream's buffers end at the ends of its periods from its start, and one
// given late as the period then running does.
func TestSoundTiming(t *testing.T) {
	start := time.Now()
	s := soundStream{state: soundRunning, period: 3840, second: 384000, started: start} // 10 ms
	if !s.due().IsZero() {
		t.Error("a stream with no buffers is due")
	}
	s.catchUp(start.Add(5 * time.Millisecond))
	s.queue = make([]soundBuffer, 2)
	if got := s.due().Sub(start); got != 10*time.Millisecond {
		t.Errorf("the first buffer ends after %v", got)
	}
	s.queue, s.ticks = nil, 2
	s.catchUp(start.Add(3600*time.Second + 25*time.Millisecond))
	s.queue = make([]soundBuffer, 1)
	if got := s.due().Sub(start); got != 3600*time.Second+30*time.Millisecond {
		t.Errorf("a late buffer ends after %v", got)
	}
}
