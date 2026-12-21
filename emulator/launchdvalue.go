package emulator

import (
	"strconv"
	"strings"
	"time"
)

// Routine 301, measured on macOS 27.2.1 from a shell, a submitted job and
// temporary Aqua and Background agents. Keys 9 and 13 return constants in
// launchd's getter, even when the caller has no job.
// limit(ios-unmeasured): Routine 301 uses macOS replies on iOS. The guest fixtures exercise the same libxpc interface on both restores.
// limit(unmeasured): System plist jobs use the agent measurements for numeric settings.
func (p *Process) jobValue(request, reply *xpcDictionary) bool {
	key := request.uint("outgsk")
	if !request.bool("get") {
		reply.set("error", int64(noSuchService))
		return true
	}
	if key < 1 || key > 26 || request.values["ingsk"] != nil {
		return false
	}
	if !request.bool("self") {
		// Only an untargeted get: get and outgsk, optionally type 7 and handle 0.
		if len(request.keys) != 2 && !(len(request.keys) == 4 && request.uint("type") == 7 && request.values["handle"] == uint64(0)) {
			return false
		}
		reply.set("error", int64(eINVAL))
		return true
	}
	job := p.plist
	switch key {
	case jobManagerName:
		switch {
		case p.loginPrompt:
			// limit(unmeasured): LoginWindow follows launchd.plist(5) and TN2083 before login.
			reply.set("out", "LoginWindow")
		case job != nil && job.inLaunchDomain(2), p.domain != nil:
			// limit(unmeasured): a process of another user's domain that is no job of it (an agent's child) is told Background, its domain's session
			reply.set("out", "Background")
		case !p.inUserDomain():
			// The domain's, whoever the process has become since: a job of the system's that
			// runs a program as a user (sudo -u) is told System and uid 0 (macOS 27.2, measured).
			reply.set("out", "System")
		default:
			reply.set("out", "Aqua")
		}
	case jobManagerUID:
		// The domain's too: root in the user's domain (sudo, launchctl asuser) is told the
		// user's uid (macOS 27.2, measured).
		var uid uint32
		if p.inUserDomain() {
			uid = p.m.user.uid
		}
		if p.domain != nil {
			uid = p.domain.uid
		}
		reply.set("out", int64(uid))
	case jobManagerPID:
		reply.set("out", int64(launchdPID))
	case 2, 5, 17, 19, 20, 21, 22, 23, 25:
		reply.set("error", int64(eNOTSUP))
	case 12, 24, 26:
		reply.set("error", int64(126))
	case jobOther:
		reply.set("out", int64(0))
	case 13:
		reply.set("out", int64(32))
	default:
		if job == nil {
			if p.m.job(p) {
				return false
			}
			reply.set("error", int64(135))
			return true
		}
		if key == jobLastExit {
			last, ok := p.jobWaitStatus()
			if !ok {
				return false
			}
			reply.set("out", last)
			return true
		}
		return job.plistValue(key, reply)
	}
	return true
}

func (j *Job) plistValue(key uint64, reply *xpcDictionary) bool {
	if key == 11 {
		entries := j.environment
		if j.legacy && j.Agent {
			entries = j.legacyEnvironment(false)
		}
		if entries == nil {
			return false
		}
		env := &xpcDictionary{}
		for _, entry := range entries {
			// Measured with CHECK=alpha=beta: the returned key is CHECK=alpha.
			at := strings.LastIndexByte(entry, '=')
			if at < 0 {
				return false
			}
			env.set(entry[:at], entry[at+1:])
		}
		reply.set("out", env)
		return true
	}
	pl := j.plist
	if pl == nil || pl.xpcService || pl.ext != nil || pl.submitted != nil {
		return false
	}
	raw := pl.raw
	switch key {
	case 7:
		// A conditional KeepAlive is not an unconditional restart.
		reply.set("out", int64(truth(j.KeepAlive || raw["OnDemand"] == false)))
	case 8:
		var interval int64
		if v, present := raw["StartInterval"]; present {
			n, ok := plistInt(v)
			if !ok {
				return false
			}
			interval = int64(uint32(n))
		}
		reply.set("out", interval)
	case 10:
		timeout, ok := j.exitTimeout()
		if !ok {
			return false
		}
		reply.set("out", int64(timeout/time.Second))
	case 14:
		mask, present := raw["Umask"]
		if !present {
			reply.set("error", int64(eSRCH))
		} else if text, ok := mask.(string); ok {
			n, err := strconv.ParseUint(text, 0, 64)
			if err != nil {
				return false
			}
			reply.set("out", int64(uint16(n)))
		} else if n, ok := plistInt(mask); ok {
			reply.set("out", int64(uint16(n)))
		} else {
			return false
		}
	case 15:
		reply.set("out", int64(truth(raw["AbandonProcessGroup"] == true)))
	case 16:
		reply.set("out", int64(truth(j.Transactions || raw["EnablePressuredExit"] == true)))
	case 18:
		reply.set("out", int64(truth(raw["WaitForDebugger"] == true)))
	default:
		return false
	}
	return true
}

// Routine 301 and the StopJob and RemoveJob deadlines agree on macOS
// 27.2.1. Jobs ignoring SIGTERM were killed immediately for zero, after
// one or two seconds as requested, and after five for -1 and 2^31.
// A request for 120 seconds returned 60 in routine 301.
func (j *Job) exitTimeout() (time.Duration, bool) {
	if j.plist != nil {
		if v, present := j.plist.raw["ExitTimeOut"]; present {
			n, ok := plistInt(v)
			if !ok {
				return 0, false
			}
			if n >= 0 && n <= 1<<31-1 {
				return time.Duration(min(n, 60)) * time.Second, true
			}
		}
	}
	return 5 * time.Second, true
}
