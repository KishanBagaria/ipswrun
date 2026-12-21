package emulator

import (
	"errors"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blacktop/go-plist"
)

// account is a user as the machine's local directory has them (dslocal): what launchd sets in
// the environment of a job that runs as that user.
type account struct {
	name, home, shell, uuid string
	gid                     uint32 // the user's group
	hasGID                  bool
}

const dslocalUsers = "/private/var/db/dslocal/nodes/Default/users"

// accounts is what was read of the local directory's users: each by number, with the time its
// record was last changed, read again when the directory or the record has changed since.
type accounts struct {
	dir  time.Time // when the directory of the records was last changed, as it was read
	byID map[uint32]accountRecord
}

type accountRecord struct {
	account
	file    string
	changed time.Time
}

// accountOf is the local directory's user of a number, read from the data volume's records as
// opendirectoryd keeps them. ok is false if there is no data volume or no such user there.
// Reading them all costs some milliseconds, so a user found is kept while neither the
// directory nor the user's record has changed.
func (m *Machine) accountOf(uid uint32) (a account, ok bool, err error) {
	defer guard(&err) // materializing the data template can stop the run
	for i := range m.mounts {
		mt := &m.mounts[i]
		if !under(dslocalUsers, mt.guest) {
			continue
		}
		rel := mt.rel(dslocalUsers)
		m.populate(mt, rel, true)
		dir, err := mt.lstat(rel)
		if errors.Is(err, os.ErrNotExist) {
			return account{}, false, nil
		}
		if err != nil {
			return account{}, false, err
		}
		// A user not found is looked for again: a record can be written in place, after
		// the directory last changed.
		if r, ok := m.accounts.byID[uid]; ok && m.accounts.dir.Equal(dir.ModTime()) {
			if st, err := mt.lstat(rel + "/" + r.file); err == nil && st.ModTime().Equal(r.changed) {
				return r.account, true, nil
			}
		}
		names, _, err := mt.readDir(rel, nil)
		if err != nil {
			return account{}, false, err
		}
		read := accounts{dir: dir.ModTime(), byID: map[uint32]accountRecord{}}
		for _, name := range names {
			if !strings.HasSuffix(name, ".plist") {
				continue
			}
			m.populate(mt, rel+"/"+name, true)
			st, err := mt.lstat(rel + "/" + name)
			if err != nil {
				continue
			}
			data, err := mt.readFile(rel + "/" + name)
			if err != nil {
				continue
			}
			var record map[string]any // of arrays: of strings, and of data (a password's hash, a picture)
			if _, err := plist.Unmarshal(data, &record); err != nil {
				continue
			}
			first := func(key string) string {
				if v, ok := record[key].([]any); ok && len(v) > 0 {
					s, _ := v[0].(string)
					return s
				}
				return ""
			}
			// A number is written signed where it is one above 2^31 (nobody's is -2).
			n, err := strconv.ParseInt(first("uid"), 10, 64)
			if err != nil || n < -1<<31 || n >= 1<<32 {
				continue
			}
			if _, twice := read.byID[uint32(n)]; twice {
				continue // the first in the directory's order, as before
			}
			a := account{name: first("name"), home: first("home"), shell: first("shell"), uuid: first("generateduid")}
			if g, err := strconv.ParseInt(first("gid"), 10, 64); err == nil && g >= -1<<31 && g < 1<<32 {
				a.gid, a.hasGID = uint32(g), true
			}
			read.byID[uint32(n)] = accountRecord{a, name, st.ModTime()}
		}
		m.accounts = read
		r, ok := read.byID[uid]
		return r.account, ok, nil
	}
	return account{}, false, nil
}

// userFolder is a user's folder in /var/folders (the part after it), as confstr's
// _CS_DARWIN_USER_DIR names it: the user's UUID and number, 160 bits, written five at a time from
// the highest in 0-9, _ and the consonants, the first two a folder of their own. As measured of
// a user with a UUID of its own and of _nsurlsessiond, whose UUID is made of its number (macOS
// 27.2).
func userFolder(uuid string, uid uint32) (string, bool) {
	hex := strings.ReplaceAll(uuid, "-", "")
	n, ok := new(big.Int).SetString(hex, 16)
	if len(hex) != 32 || !ok {
		return "", false
	}
	n.Lsh(n, 32).Or(n, big.NewInt(int64(uid)))
	const digits = "0123456789_bcdfghjklmnpqrstvwxyz"
	out := make([]byte, 32)
	five := big.NewInt(31)
	for i := 31; i >= 0; i-- {
		out[i] = digits[new(big.Int).And(n, five).Int64()]
		n.Rsh(n, 5)
	}
	return string(out[:2]) + "/" + string(out[2:]), true
}

// userVariables are the variables launchd gives a job of the user it runs as, and takes out of
// those it would have otherwise.
var userVariables = []string{"HOME", "TMPDIR", "SHELL", "USER", "LOGNAME"}

// jobUserEnv is a job's environment with the user it runs as: as measured of an agent of a
// logged-in user, an application's XPC service and a daemon with a UserName (macOS 27.2), that
// user's name (USER, LOGNAME), home, shell and folder of temporary files in /var/folders; of a
// daemon of root's without a UserName, none of them. A variable the job's own plist sets in its
// EnvironmentVariables keeps the plist's value (measured of an agent's HOME, TMPDIR and USER). A user the local directory has no record of
// is the run's own (see user), whose home and temporary folder are BaseEnv's.
func (p *Process) jobUserEnv(env []string, job *Job) ([]string, error) {
	if job == nil {
		return env, nil // a program run by hand has the run's environment
	}
	var named bool
	var own map[string]string
	if job.plist != nil {
		named, own = job.plist.UserName != "", job.plist.EnvironmentVariables
	}
	return p.m.userEnv(env, p.uid, named, own, p.cache.Platform.Embedded())
}

func (m *Machine) userEnv(env []string, uid uint32, named bool, own map[string]string, embedded bool) ([]string, error) {
	if embedded {
		// limit(unmeasured): an iPhone's jobs are given the run's home and temporary folder whoever they run as; what launchd gives them was not measured.
		return env, nil
	}
	// The job's environment without the user's variables but those its own plist sets, which
	// are put back as it set them (the run's own are in env before them, and go).
	without := func() []string {
		out := slices.DeleteFunc(slices.Clone(env), func(e string) bool {
			name, _, _ := strings.Cut(e, "=")
			return slices.Contains(userVariables, name)
		})
		for _, name := range userVariables {
			if value, ok := own[name]; ok {
				out = append(out, name+"="+value)
			}
		}
		return out
	}
	if uid == 0 && !named {
		return without(), nil
	}
	a, ok, err := m.accountOf(uid)
	if err != nil {
		return nil, err
	}
	folder, known := userFolder(a.uuid, uid)
	if !ok || !known {
		// limit(unmeasured): a job of a user the local directory has no record of (the run's own, when there is no data volume) is given the run's home and temporary folder.
		return env, nil
	}
	out := without()
	for _, v := range []string{"LOGNAME=" + a.name, "USER=" + a.name, "HOME=" + a.home, "SHELL=" + a.shell, "TMPDIR=/var/folders/" + folder + "/T/"} {
		if name, _, _ := strings.Cut(v, "="); !hasKey(own, name) {
			out = append(out, v)
		}
	}
	return out, nil
}

func hasKey(m map[string]string, key string) bool {
	_, ok := m[key]
	return ok
}
