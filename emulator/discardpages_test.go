package emulator

import (
	"math/rand"
	"reflect"
	"testing"
	"time"
)

// unmapRecorder is an engine that records what it is told to unmap.
type unmapRecorder struct {
	engine
	unmapped [][2]uint64
}

func (u *unmapRecorder) memUnmap(addr, size uint64) {
	u.unmapped = append(u.unmapped, [2]uint64{addr, size})
}

// discardPagesByPage is discardPages's walk of the pages of a range one by one, which it does
// as before for a range of fewer pages than are resident.
func (p *Process) discardPagesByPage(start, end uint64) {
	for a := start; a < end; {
		if !p.isMapped(a) {
			a += pageSize
			continue
		}
		b := a
		p.usage.peak = max(p.usage.peak, len(p.mapped))
		for ; b < end && p.isMapped(b); b += pageSize {
			p.removePage(b / pageSize)
		}
		p.uc.memUnmap(a, b-a)
		a = b
	}
}

func discardLayout(seed int64) (*Process, *Process) {
	r := rand.New(rand.NewSource(seed))
	sources := []pageSource{untrackedPage, anonymousPage, reusablePage, ioKitPage, purgeablePage, volatilePage, ownedPage, namedPage}
	mk := func() *Process {
		return &Process{mapped: map[uint64]pageSource{}, along: map[uint64]struct{}{}, uc: &unmapRecorder{}}
	}
	a, b := mk(), mk()
	page := uint64(r.Intn(64))
	for range r.Intn(200) {
		page += uint64(1 + r.Intn(4))
		if r.Intn(8) == 0 {
			page += uint64(r.Intn(1 << 20)) // far apart, as in a reservation
		}
		s := sources[r.Intn(len(sources))]
		for _, p := range []*Process{a, b} {
			p.enterPage(page, s)
		}
	}
	return a, b
}

// TestDiscardPagesAsByPage holds discardPages to the page-by-page walk over random layouts and
// ranges, aligned and not, wider and narrower than what is resident: the same runs unmapped,
// the same pages left, and the same ledgers and peak.
func TestDiscardPagesAsByPage(t *testing.T) {
	for seed := range int64(400) {
		r := rand.New(rand.NewSource(seed + 1<<20))
		got, want := discardLayout(seed)
		for range 6 {
			start := uint64(r.Intn(300)) * pageSize
			if r.Intn(4) == 0 {
				start += uint64(r.Intn(int(pageSize)))
			}
			n := uint64(r.Intn(400)) * pageSize
			if r.Intn(3) == 0 {
				n = uint64(r.Intn(1<<21)) * pageSize
			}
			end := start + n
			if n != 0 && r.Intn(5) == 0 {
				end -= uint64(r.Intn(int(pageSize)))
			}
			got.discardPages(start, end)
			want.discardPagesByPage(start, end)
		}
		gu, wu := got.uc.(*unmapRecorder).unmapped, want.uc.(*unmapRecorder).unmapped
		if !reflect.DeepEqual(gu, wu) || !reflect.DeepEqual(got.mapped, want.mapped) ||
			got.footprint != want.footprint || got.usage.peak != want.usage.peak {
			t.Fatalf("seed %d: unmapped %x, want %x; %d pages left, want %d; footprint %+v, want %+v; peak %d, want %d",
				seed, gu, wu, len(got.mapped), len(want.mapped), got.footprint, want.footprint, got.usage.peak, want.usage.peak)
		}
	}
}

// TestDiscardPagesReservation is the reservation malloc makes at a process's start, 24 GiB with
// a few pages resident in and around it: those in it go, in one unmapping a run. A range of
// the whole address space goes by what is resident in it too, not by its pages.
func TestDiscardPagesReservation(t *testing.T) {
	const start, end = 0x7180000000, 0x7780000000
	p := &Process{mapped: map[uint64]pageSource{}, along: map[uint64]struct{}{}, uc: &unmapRecorder{}}
	for _, a := range []uint64{start - pageSize, start, start + pageSize, start + 5*pageSize, end - pageSize, end} {
		p.enterPage(a/pageSize, anonymousPage)
	}
	p.discardPages(start, end)
	want := [][2]uint64{{start, 2 * pageSize}, {start + 5*pageSize, pageSize}, {end - pageSize, pageSize}}
	if got := p.uc.(*unmapRecorder).unmapped; !reflect.DeepEqual(got, want) {
		t.Errorf("unmapped %x, want %x", got, want)
	}
	if len(p.mapped) != 2 || !p.isMapped(start-pageSize) || !p.isMapped(end) {
		t.Errorf("left %v, want the pages either side", p.mapped)
	}
	// The whole of the address space is 8.6 billion pages: a walk of each would take minutes.
	began := time.Now()
	p.discardPages(0, 1<<47)
	if d := time.Since(began); d > 10*time.Second || len(p.mapped) != 0 {
		t.Errorf("discarding the address space took %v and left %d pages", d, len(p.mapped))
	}
}
