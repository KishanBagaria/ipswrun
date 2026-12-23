package emulator

import (
	"encoding/binary"
	"time"
)

// A virtual Mac's sound device (Virtualization's VZVirtioSoundDeviceConfiguration): a virtio
// sound device at 0:11:0 (pci1af4,1059, subsystem 1af4:0059, revision 1, class 040100, as
// measured in a VM on macOS 27.3), which AppleVirtIOSound drives and coreaudiod's
// AppleVirtIOSound.driver makes a Core Audio device of. It has two jacks and two streams, the
// speakers' (0) and the microphone's (1), a channel map for each, and four queues: the driver's
// requests, the device's events (it has none to tell), what is played and what is recorded.
//
// This one is a machine's with no speaker and no microphone, which Virtualization makes of
// streams given no sink and no source: what is played is taken at the rate it would be heard
// and goes nowhere, and what is recorded is silence, at the rate it would be. What the device
// says of itself, the requests it takes in each state of a stream and what becomes of the
// buffers were measured of such a device with a driver of our own in a virtual machine
// (Virtualization of macOS 27.3): each buffer lasts a period (however much it holds, for one
// played), the first ends a period after the stream starts, and one given to a stream with none
// ends as the period then running does. A buffer refused, or given back as the stream is
// released, has its status where what the device writes begins, before a recorded buffer's end.
const (
	virtioSoundType = 25

	soundControl = 0 // the queues
	soundEvents  = 1
	soundPlay    = 2
	soundRecord  = 3

	soundJackInfo   = 0x001 // the requests
	soundJackRemap  = 0x002
	soundPCMInfo    = 0x100
	soundSetParams  = 0x101
	soundPrepare    = 0x102
	soundRelease    = 0x103
	soundStart      = 0x104
	soundStop       = 0x105
	soundChmapInfo  = 0x200
	soundOK         = 0x8000 // the answers
	soundBad        = 0x8001
	soundNotSupport = 0x8002

	soundStreams   = 2
	soundStatusLen = 8
)

// soundVendorCap is the device's capability of Apple's own (its type 9, vendor 106b).
var soundVendorCap = []byte{9, 0, 0xb, 9, 0x6b, 0x10, 1, 0, 0, 0, 0}

// soundInfo is what the device says of its jacks, streams and channel maps, by the request.
var soundInfo = map[uint32][soundStreams][]byte{
	// The function group, features, the default configuration, capabilities, and that it is connected.
	soundJackInfo: {
		le32(0, 0, 0x1000, 0, 1, 0),
		le32(1, 0, 0xa000, 0, 1, 0),
	},
	// The function group, features, the formats (S16, S32, FLOAT), the rates (48000, 96000), the
	// direction, and the fewest and most channels.
	soundPCMInfo: {
		append(append(le32(0, 0), le64(1<<5|1<<17|1<<19, 1<<7|1<<10)...), 0, 1, 2, 0, 0, 0, 0, 0),
		append(append(le32(1, 0), le64(1<<5|1<<17|1<<19, 1<<7|1<<10)...), 1, 1, 2, 0, 0, 0, 0, 0),
	},
	// The function group, the direction, one channel, and its position (mono).
	soundChmapInfo: {
		append(le32(0), append([]byte{0, 1, 2}, make([]byte, 17)...)...),
		append(le32(1), append([]byte{1, 1, 2}, make([]byte, 17)...)...),
	},
}

var (
	soundFormats = map[byte]uint64{5: 2, 17: 4, 19: 4}  // the bytes of a sample
	soundRates   = map[byte]uint64{7: 48000, 10: 96000} // by the second
)

// The states of a stream.
const (
	soundNone     = iota // no parameters given
	soundSet             // given, or released
	soundPrepared        // ready to start: it takes buffers from here on
	soundRunning
	soundStopped
)

type soundBuffer struct {
	head uint16
	bufs []vringBuf
}

type soundStream struct {
	state   int
	period  uint32 // the bytes of a period
	second  uint64 // the bytes of a second
	started time.Time
	ticks   uint64 // the periods that have ended since
	queue   []soundBuffer
}

// due is when the period now running ends, if a buffer waits for that.
func (s *soundStream) due() time.Time {
	if s.state != soundRunning || len(s.queue) == 0 {
		return time.Time{}
	}
	return s.end(s.ticks + 1)
}

// end is when the stream's nth period ends.
func (s *soundStream) end(n uint64) time.Time {
	bytes := n * uint64(s.period)
	return s.started.Add(time.Duration(bytes/s.second)*time.Second + time.Duration(bytes%s.second*uint64(time.Second)/s.second))
}

// catchUp passes over the periods that had ended by now with no buffer to play or fill.
func (s *soundStream) catchUp(now time.Time) {
	if s.state != soundRunning || len(s.queue) != 0 || !now.After(s.started) {
		return
	}
	past := now.Sub(s.started)
	bytes := uint64(past/time.Second)*s.second + uint64(past%time.Second)*s.second/uint64(time.Second)
	s.ticks = max(s.ticks, bytes/uint64(s.period))
}

type virtioSound struct {
	v       *virtioPCI
	streams [soundStreams]soundStream
}

// newSoundDevice is the sound device on the bus.
func (h *pcieHost) newSoundDevice() *virtioSound {
	v := h.newVirtioPCI("sound device", h.layout.soundDevice, virtioSoundType, 0x040100, 4, 0x10000, soundVendorCap)
	v.deviceFeatures = virtioFeatIndirect | virtioFeatEventIdx | virtioFeatVersion1 | virtioRingPacked
	v.setConfig(le32(soundStreams, soundStreams, soundStreams))
	d := &virtioSound{v: v}
	v.sound = d
	return d
}

// reset is the device's reset: its streams have no parameters and no buffers.
func (d *virtioSound) reset() { d.streams = [soundStreams]soundStream{} }

// nextTimer is when the device next ends a buffer.
func (d *virtioSound) nextTimer() (next time.Time) {
	for i := range d.streams {
		next = earlier(next, d.streams[i].due())
	}
	return next
}

// run ends the buffers whose periods have ended by now.
func (d *virtioSound) run(now time.Time) {
	for i := range d.streams {
		s := &d.streams[i]
		qi := soundPlay + i
		old := d.v.queues[qi].usedIdx
		for due := s.due(); !due.IsZero() && !due.After(now); due = s.due() {
			s.ticks++
			b := s.queue[0]
			s.queue = s.queue[1:]
			filled := uint32(0)
			if qi == soundRecord {
				filled = s.period
			}
			if !d.give(qi, b, soundOK, s.period, filled) {
				return
			}
		}
		d.v.signal(qi, old)
	}
}

// give gives a buffer back to the driver: that much silence, then the buffer's status and the
// device's latency, in bytes.
func (d *virtioSound) give(qi int, b soundBuffer, status, latency, silence uint32) bool {
	out := append(make([]byte, silence), le32(status, latency)...)
	if !d.fill(b.bufs, out) || !d.v.put(&d.v.queues[qi], b.head, uint32(len(out))) {
		d.v.needsReset()
		return false
	}
	return true
}

// fill writes to the buffers the device may write, in order.
func (d *virtioSound) fill(bufs []vringBuf, data []byte) bool {
	for _, b := range bufs {
		n := min(len(data), int(b.len))
		if !b.write || n == 0 {
			continue
		}
		if d.v.f.h.k.dmaWrite(b.addr, data[:n]) != nil {
			return false
		}
		data = data[n:]
	}
	return len(data) == 0
}

// lengths are how much of a request the driver wrote, and how much the device may.
func (d *virtioSound) lengths(bufs []vringBuf) (in, out uint64) {
	for _, b := range bufs {
		if b.write {
			out += uint64(b.len)
		} else {
			in += uint64(b.len)
		}
	}
	return in, out
}

// head is the first bytes of what the driver wrote, at most most of them.
func (d *virtioSound) head(bufs []vringBuf, most int) ([]byte, bool) {
	var in []byte
	for _, b := range bufs {
		n := min(most-len(in), int(b.len))
		if b.write || n <= 0 {
			continue
		}
		raw, err := d.v.f.h.k.dmaRead(b.addr, uint64(n))
		if err != nil {
			return nil, false
		}
		in = append(in, raw...)
	}
	return in, true
}

// notified is the driver's notification of a queue: requests, buffers for events, which wait
// for one, or buffers to play or fill.
func (d *virtioSound) notified(qi int) {
	if qi == soundEvents {
		return
	}
	v := d.v
	q := &v.queues[qi]
	old := q.usedIdx
	for {
		head, bufs, ok := v.take(q)
		if !ok {
			break
		}
		if bufs == nil {
			v.needsReset()
			return
		}
		b := soundBuffer{head, bufs}
		if qi == soundControl {
			ok = d.request(b)
		} else {
			ok = d.buffer(qi, b)
		}
		if !ok {
			return
		}
	}
	v.signal(qi, old)
	if k := v.f.h.k; k.m.multiCore() {
		k.m.mcUpdateWakeLocked(d.nextTimer())
	}
}

// buffer takes a buffer to play or fill, which waits for its period, or is refused.
//
// limit(unmeasured): a buffer larger than the stream's period, one with no room for its status, and a request with none for its answer stop the run: what Virtualization's sound device does with one was not measured
func (d *virtioSound) buffer(qi int, b soundBuffer) bool {
	in, out := d.lengths(b.bufs)
	raw, ok := d.head(b.bufs, 4)
	if !ok {
		d.v.needsReset()
		return false
	}
	if len(raw) < 4 || out < soundStatusLen {
		d.v.stop("a buffer of %d bytes the driver wrote and %d the device may write", in, out)
	}
	size := in - 4
	if qi == soundRecord {
		size = out - soundStatusLen
	}
	if id := binary.LittleEndian.Uint32(raw); id != uint32(qi-soundPlay) {
		return d.give(qi, b, soundBad, 0, 0)
	}
	s := &d.streams[qi-soundPlay]
	if s.state != soundPrepared && s.state != soundRunning || qi == soundRecord && size < uint64(s.period) {
		return d.give(qi, b, soundBad, 0, 0)
	}
	if size > uint64(s.period) {
		d.v.stop("a buffer of %d bytes for a stream whose period is %d", size, s.period)
	}
	s.catchUp(d.v.f.h.k.m.clock.now())
	s.queue = append(s.queue, b)
	return true
}

// request carries out a request of the driver's: its answer is a status, and then what was
// asked for.
func (d *virtioSound) request(b soundBuffer) bool {
	in, out := d.lengths(b.bufs)
	raw, ok := d.head(b.bufs, 24)
	if !ok {
		d.v.needsReset()
		return false
	}
	if len(raw) < 4 || out < 4 {
		d.v.stop("a request of %d bytes with room for an answer of %d", in, out)
	}
	status, info, ok := d.answer(raw, out-4)
	if !ok {
		return false
	}
	answer := append(le32(status), info...)
	if !d.fill(b.bufs, answer) || !d.v.put(&d.v.queues[soundControl], b.head, uint32(len(answer))) {
		d.v.needsReset()
		return false
	}
	return true
}

// answer is a request's status and what it asks for, where there is room for that much, and
// false if the device needs its reset instead.
func (d *virtioSound) answer(req []byte, room uint64) (uint32, []byte, bool) {
	word := func(i int) uint32 {
		if len(req) < 4*i+4 {
			return 0
		}
		return binary.LittleEndian.Uint32(req[4*i:])
	}
	code := word(0)
	switch code {
	case soundJackInfo, soundPCMInfo, soundChmapInfo:
		first, count, size := uint64(word(1)), uint64(word(2)), uint64(word(3))
		items := soundInfo[code]
		if len(req) < 16 || count == 0 || first+count > soundStreams || size != uint64(len(items[0])) || count*size > room {
			return soundBad, nil, true
		}
		var info []byte
		for _, item := range items[first : first+count] {
			info = append(info, item...)
		}
		return soundOK, info, true
	case soundJackRemap:
		return soundNotSupport, nil, true // as its jacks' features say
	case soundSetParams, soundPrepare, soundRelease, soundStart, soundStop:
	default:
		return soundBad, nil, true
	}
	id := word(1)
	if len(req) < 8 || id >= soundStreams {
		return soundBad, nil, true
	}
	s := &d.streams[id]
	switch code {
	case soundSetParams:
		if s.state == soundRunning || s.state == soundStopped || len(req) < 24 {
			return soundBad, nil, true
		}
		bytes, period, features := word(2), word(3), word(4)
		channels, sample, rate := uint64(req[20]), soundFormats[req[21]], soundRates[req[22]]
		if period == 0 || bytes == 0 || bytes%period != 0 || features != 0 || channels < 1 || channels > 2 || sample == 0 || rate == 0 {
			return soundBad, nil, true
		}
		if len(s.queue) != 0 {
			d.v.stop("stream %d is given parameters again while it has buffers, which was not measured", id)
		}
		s.state, s.period, s.second = soundSet, period, channels*sample*rate
	case soundPrepare:
		if s.state != soundSet && s.state != soundPrepared {
			return soundBad, nil, true
		}
		s.state = soundPrepared
	case soundRelease:
		if s.state != soundPrepared && s.state != soundStopped {
			return soundBad, nil, true
		}
		s.state = soundSet
		qi := soundPlay + int(id)
		old := d.v.queues[qi].usedIdx
		left := s.queue
		s.queue = nil
		for _, b := range left {
			if !d.give(qi, b, soundOK, s.period, 0) {
				return 0, nil, false
			}
		}
		d.v.signal(qi, old)
	case soundStart:
		if s.state != soundPrepared && s.state != soundStopped {
			return soundBad, nil, true
		}
		s.state, s.started, s.ticks = soundRunning, d.v.f.h.k.m.clock.now(), 0
	case soundStop:
		if s.state != soundRunning {
			return soundBad, nil, true
		}
		s.state = soundStopped
	}
	return soundOK, nil, true
}
