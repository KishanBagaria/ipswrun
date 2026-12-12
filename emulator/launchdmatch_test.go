package emulator

import "testing"

func TestLaunchdResourceMatch(t *testing.T) {
	m := &Machine{clock: newClock()}
	started := map[string]int{}
	makeJob := func(property string) MatchJob {
		return MatchJob{Label: property, Matching: []map[string]any{{
			"IOProviderClass": resourcesClass, "IOPropertyExistsMatch": property,
			"IOMatchLaunchStream": true, "IOMatchAll": true,
		}}, Start: func() (*Guest, error) {
			started[property]++
			return &Guest{Executable: "/test"}, nil
		}}
	}
	m.cfg.MatchJobs = func() ([]MatchJob, error) {
		return []MatchJob{makeJob("IOKit"), makeJob("later"), makeJob("absent")}, nil
	}
	m.loadMatchJobs()
	if started["IOKit"] != 1 || len(started) != 1 {
		t.Fatalf("startup matches %v", started)
	}
	p := &Process{m: m}
	m.publishResource(p, "later", false)
	m.publishResource(p, "later", true)
	if started["IOKit"] != 1 || started["later"] != 1 || len(started) != 2 {
		t.Errorf("after publication %v", started)
	}
}
