package emulator

import (
	"maps"
	"testing"
)

// A region made volatile and back changes its purgeable pages, and only those, the same
// whether the region has fewer pages than the process has mapped or more.
func TestChangeVolatilityPagesOfTheRegion(t *testing.T) {
	const first = 100
	for _, c := range []struct {
		pages, volatile uint64
	}{{4, 3}, {1 << 20, 5}} {
		p := &Process{mapped: map[uint64]pageSource{}}
		for page := uint64(first - 2); page < first+6; page++ {
			src := purgeablePage
			if page == first+1 {
				src = anonymousPage
			}
			p.mapped[page] = src
			p.footprint.enter(src)
		}
		r := &region{start: first * pageSize, end: (first + c.pages) * pageSize}
		before := maps.Clone(p.mapped)
		p.changeVolatility(r, true)
		for page, src := range p.mapped {
			want := before[page]
			if page >= first && page < first+c.pages && want == purgeablePage {
				want = volatilePage
			}
			if src != want {
				t.Errorf("%d pages: page %d is %v, want %v", c.pages, page, src, want)
			}
		}
		if got, want := p.footprint.Volatile, c.volatile*pageSize; got != want {
			t.Errorf("%d pages: volatile %d, want %d", c.pages, got, want)
		}
		p.changeVolatility(r, false)
		if !maps.Equal(p.mapped, before) || p.footprint.Volatile != 0 {
			t.Errorf("%d pages: made nonvolatile again, pages %v, volatile %d", c.pages, p.mapped, p.footprint.Volatile)
		}
	}
}
