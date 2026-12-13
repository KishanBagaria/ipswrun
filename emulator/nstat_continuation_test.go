package emulator

import (
	"bytes"
	"slices"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// The synthetic watch has only guest UDP sources. Keep source references
// distinct from socket IDs so that a sequence keyed by the wrong one fails.
func continuationClient(platform dyldcache.Platform, n int) (*Process, *socket, *kernControl) {
	m := &Machine{nstatSources: map[uint64]nstatSource{}}
	c := &kernControl{holds: 65536, nstat: nstatWatch{Refs: map[uint64]uint64{}}}
	for ref := uint64(1); ref <= uint64(n); ref++ {
		m.nstatSources[ref+200] = nstatSource{provider: nstatUDP}
		c.nstat.Refs[ref+200] = ref
	}
	return &Process{m: m, cache: &dyldcache.Cache{Platform: platform}}, &socket{proto: c}, c
}

func expectCountPage(t *testing.T, c *kernControl, context uint64, flags uint16, refs ...uint64) {
	t.Helper()
	if len(c.answers) == 0 {
		t.Fatal("missing count query reply")
	}
	last := len(c.answers) - 1
	header := append(le64(context), le32(0)...)
	if !bytes.Equal(c.answers[last], append(header, le16(16, flags)...)) {
		t.Fatalf("success for %d with flags %d: %x", context, flags, c.answers[last])
	}
	var got []uint64
	for _, datagram := range c.answers[:last] {
		if len(datagram) == 0 || len(datagram)%144 != 0 || len(datagram) > 4096 {
			t.Fatalf("bad count datagram length %d", len(datagram))
		}
		for msg := range slices.Chunk(datagram, 144) {
			if le.Uint64(msg) != 0 || le.Uint32(msg[8:]) != 10004 || le.Uint32(msg[12:]) != 144 {
				t.Fatalf("bad count header %x", msg[:16])
			}
			got = append(got, le.Uint64(msg[16:]))
		}
	}
	if !slices.Equal(got, refs) {
		t.Fatalf("got sources %v, want %v", got, refs)
	}
	c.answers = nil
}

func TestNstatCountContinuation(t *testing.T) {
	const all = ^uint64(0)
	for platform, limit := range map[dyldcache.Platform]int{dyldcache.MacOS: 100, dyldcache.IOS: 50} {
		p, s, c := continuationClient(platform, limit+1)
		poll := func(tag uint64, flags uint16) {
			t.Helper()
			if code := p.nstatCounts(s, all, tag, flags); code != 0 {
				t.Fatalf("poll %d: %d", tag, code)
			}
		}
		// A zero context leaves the initial sequence at zero, the
		// sequence of every new source. All are skipped.
		poll(0, nstatContinuation)
		expectCountPage(t, c, 0, 0)
		refs := make([]uint64, limit)
		for i := range refs {
			refs[i] = uint64(limit + 1 - i)
		}
		poll(9, nstatContinuation)
		expectCountPage(t, c, 9, nstatContinuation, refs...)
		snap := c.nstat.clone()
		// New sources are visible mid-query, even ahead of sources
		// already reported. A snapshot keeps the old sequence marks.
		p.m.nstatSources[500] = nstatSource{provider: nstatUDP}
		c.nstat.Refs[500] = 300
		poll(9, nstatContinuation)
		expectCountPage(t, c, 9, 0, 300, 1)
		if snap.Context != 9 || snap.Seen[1] != 0 || snap.Seen[2] != snap.Sequence || snap.Sequence == 0 {
			t.Fatal("snapshot lost independent query state")
		}
		c.nstat = snap
		poll(9, nstatContinuation)
		expectCountPage(t, c, 9, 0, 1)
		// Reusing a completed tag starts a new query. Changing the
		// tag mid-query cancels the old one before sending counts.
		poll(9, nstatContinuation)
		expectCountPage(t, c, 9, nstatContinuation, refs...)
		poll(10, nstatContinuation)
		if len(c.answers) == 0 || !bytes.Equal(c.answers[0], append(le64(9), le32(1, 24, eAGAIN, 0)...)) {
			t.Fatal("missing cancellation error for context 9")
		}
		c.answers = c.answers[1:]
		expectCountPage(t, c, 10, nstatContinuation, refs...)
		poll(11, 0)
		expectCountPage(t, c, 11, 0, append(refs, 1)...)
		if c.nstat.Context != 0 {
			t.Fatal("nonpartial query left a context")
		}
	}
}

func TestNstatCountContinuationFiltered(t *testing.T) {
	const all = ^uint64(0)
	p, s, c := continuationClient(dyldcache.IOS, 50)
	c.nstat.Nonzero = 1 << nstatUDP
	// The last source fills a page exactly. Even though no report
	// has bytes to send, the next poll is needed to end the query.
	for _, flags := range []uint16{nstatContinuation, 0} {
		if code := p.nstatCounts(s, all, 7, nstatContinuation); code != 0 {
			t.Fatalf("poll: %d", code)
		}
		expectCountPage(t, c, 7, flags)
	}
	if code := p.nstatCounts(s, 1, 8, nstatContinuation); code != eAGAIN || c.nstat.Context != 8 {
		t.Fatalf("single-source filter error %d, context %d", code, c.nstat.Context)
	}
	// An individual partial poll marks its source even on EAGAIN.
	c.nstat.Nonzero = 0
	p.m.udpCounts = map[uint64]udpCounters{201: {TxBytes: 1}}
	c.nstat.Refs = map[uint64]uint64{201: 1, 202: 2}
	if code := p.nstatCounts(s, all, 8, nstatContinuation); code != 0 {
		t.Fatalf("poll: %d", code)
	}
	expectCountPage(t, c, 8, 0, 2)
}
