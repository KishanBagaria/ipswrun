package emulator

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// A macOS 27.2.1 Aqua agent ran at the next minute for {}, Minute alone,
// or Minute with today's Weekday (0 and 7 both matched Sunday). Weekday
// took precedence over Day in both directions. Second=45 fired within
// eight seconds of the minute, alongside Second=9 and the plain schedule.
// limit(unmeasured): Calendar agents on iOS and daemons follow macOS Aqua. Midnight for Day without Hour, the first day for Month without Day, and skipped/repeated DST minutes have not been measured at the boundary.
type calendarRule struct {
	month, day, weekday, hour, minute int // -1 matches any
}

func calendarRules(raw any) ([]calendarRule, error) {
	items, ok := raw.([]any)
	if !ok {
		items = []any{raw}
	}
	var rules []calendarRule
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected a dictionary, got %T", item)
		}
		r := calendarRule{-1, -1, -1, -1, -1}
		for name, value := range fields {
			var dst *int
			lo, hi := 0, 0
			switch name {
			case "Month":
				dst, lo, hi = &r.month, 1, 12
			case "Day":
				dst, lo, hi = &r.day, 1, 31
			case "Weekday":
				dst, hi = &r.weekday, 7
			case "Hour":
				dst, hi = &r.hour, 23
			case "Minute":
				dst, hi = &r.minute, 59
			case "Second":
				continue
			default:
				return nil, fmt.Errorf("unknown field %q", name)
			}
			n, ok := plistInt(value)
			if !ok || n < int64(lo) || n > int64(hi) {
				return nil, fmt.Errorf("invalid %s %v", name, value)
			}
			*dst = int(n)
		}
		if r.weekday >= 0 {
			r.weekday %= 7
			r.day = -1
		} else if r.month >= 0 && r.day < 0 {
			r.day = 1
		}
		if r.day >= 0 && r.hour < 0 {
			r.hour = 0
		}
		if (r.hour >= 0 || r.weekday >= 0) && r.minute < 0 {
			r.minute = 0
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, errors.New("empty schedule")
	}
	return rules, nil
}

func (r calendarRule) next(now time.Time) time.Time {
	// Advance in elapsed time. Local midnight may be skipped or repeated.
	// Eight years spans the longest gap between leap days.
	end := now.AddDate(8, 0, 1)
	for t := now.Truncate(time.Minute).Add(time.Minute); t.Before(end); {
		if r.month >= 0 && int(t.Month()) != r.month ||
			r.day >= 0 && t.Day() != r.day ||
			r.weekday >= 0 && int(t.Weekday()) != r.weekday {
			// Skip the rest of this date, stopping at any offset change.
			next := t.Add(time.Duration(1440-t.Hour()*60-t.Minute()) * time.Minute)
			if _, change := t.ZoneBounds(); change.After(t) && change.Before(next) {
				next = change
			}
			t = next
			continue
		}
		if (r.hour < 0 || t.Hour() == r.hour) && (r.minute < 0 || t.Minute() == r.minute) {
			return t
		}
		t = t.Add(time.Minute)
	}
	return time.Time{}
}

// Use the guest's zoneinfo bytes, including its DST transitions. On the
// iOS 27.2.1 restore /etc/localtime is absent and localtime_r reports UTC.
func (p *Process) calendarZone() (zone *time.Location, err error) {
	// Snapshot restoration needs a returned error if image access stops.
	defer guard(&err)
	saved := p.pathWalk
	defer func() { p.pathWalk = saved }()
	p.pathWalk.reset()
	t, ok := p.followed(p.resolve("/etc/localtime"))
	if !ok && (p.blocked == 0 || p.blocked == eNOENT) {
		return time.UTC, nil
	}
	var data []byte
	switch {
	case ok && t.root != nil:
		var st syscall.Stat_t
		err = t.statRaw(true, &st)
		if err == nil {
			if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
				return nil, errors.New("guest /etc/localtime is not a regular file")
			}
			data, err = t.readFile()
		}
		if errors.Is(err, os.ErrNotExist) {
			return time.UTC, nil
		}
	case ok && t.kind == cacheFD:
		data, err = away(p.m.clock, func() ([]byte, error) { return t.cache.Pread(0, t.cache.Size()) })
	case ok && t.kind == dataFD:
		data = t.data
	default:
		return nil, errors.New("cannot resolve guest /etc/localtime")
	}
	if err != nil {
		return nil, err
	}
	return time.LoadLocationFromTZData("/etc/localtime", data)
}

type calendarJob struct {
	LoadedJob
	rules     []calendarRule
	due       time.Time
	throttled bool
}

// arm sets the job to be due next after the machine's time now, by its rules of the time of day
// in zone: due is the machine's time at which the time of day is the rules' next (see fromWall).
func (j *calendarJob) arm(c *clock, now time.Time, zone *time.Location) {
	wall := c.toWall(now).In(zone)
	j.due, j.throttled = time.Time{}, false
	for _, r := range j.rules {
		j.due = earlier(j.due, r.next(wall))
	}
	if !j.due.IsZero() {
		j.due = c.fromWall(j.due)
	}
}

func (m *Machine) addCalendarJob(job LoadedJob, pending time.Time) error {
	rules, err := calendarRules(job.calendar)
	if err != nil {
		return fmt.Errorf("StartCalendarInterval for %s: %w", job.Label, err)
	}
	if m.calendarZone == nil {
		if len(m.procs) == 0 {
			return errors.New("no guest filesystem for calendar jobs")
		}
		m.calendarZone, err = m.procs[0].calendarZone()
		if err != nil {
			return err
		}
	}
	j := calendarJob{LoadedJob: job, rules: rules}
	j.arm(m.clock, m.clock.now(), m.calendarZone)
	if j.due.IsZero() {
		return fmt.Errorf("StartCalendarInterval for %s has no matching date", job.Label)
	}
	if !pending.IsZero() {
		j.due, j.throttled = pending, true
	}
	m.calendarJobs = append(m.calendarJobs, j)
	return nil
}

func (m *Machine) startCalendarJobs(now time.Time) (until time.Time) {
	if main := m.Main(); len(m.calendarJobs) == 0 || !m.warming && (main == nil || main.exited) {
		return
	}
	for i := range m.calendarJobs {
		j := &m.calendarJobs[i]
		if !now.Before(j.due) {
			key := jobKey(j.Label, j.Agent)
			j.arm(m.clock, now, m.calendarZone)
			if !m.jobRunningOrStarting(key) {
				if last := m.lastJob(key, nil); last != nil && last.nextJobStart().After(now) {
					j.due, j.throttled = last.nextJobStart(), true
				} else {
					m.launchLoaded(j.LoadedJob)
				}
			}
		}
		until = earlier(until, j.due)
	}
	return
}
