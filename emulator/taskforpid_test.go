package emulator

import (
	"strings"
	"testing"
)

// task_read_for_pid and task_inspect_for_pid of another process, by the kernel's rules for who
// may have whose (task_for_pid_posix_check) as measured on macOS 27.3: the kernel's is refused
// first, by root that may read every task too; a user that may read its user's tasks is given
// one of a process whose real group is among its own and none of one whose is not; whether such
// a user may look at them as well is not known, and stops.
func TestTaskForPIDRules(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		const port = dataAddr
		self := uint64(machTaskSelf(p, nil))
		ask := func(call string, task, pid uint64) (int64, string) {
			t.Helper()
			p.write(port, le32(77))
			x0, carry, stopped := p.trap(number(t, call), task, pid, port)
			r := int64(x0)
			if carry {
				r = -r
			}
			return r, stopped
		}
		p.uid, p.entitlements = 0, "<plist><dict><key>com.apple.system-task-ports.read</key><true/></dict></plist>"
		for _, task := range []uint64{self, 0} {
			if r, stopped := ask("task_read_for_pid", task, 0); r != -ePERM || stopped != "" || p.u32(port) != 0 {
				t.Errorf("task_read_for_pid(%d, 0) by root that may read every task = %d, stopped %q, port %d", task, r, stopped, p.u32(port))
			}
		}

		p.uid, p.gid, p.groups = 501, 20, []uint32{20, 12}
		q.uid, q.gid, q.groups = 501, 20, []uint32{20, 12}
		q.setIDs(501, 20, otherIDs{501, 501, 1, 20}) // a real group the caller is not in
		if r, _ := ask("task_read_for_pid", self, uint64(q.pid)); r != -ePERM {
			t.Errorf("of a process whose real group is not the caller's = %d", r)
		}
		q.setIDs(501, 20, otherIDs{501, 501, 12, 20})
		if r, _ := ask("task_read_for_pid", self, uint64(q.pid)); r != 0 || p.u32(port) == 0 {
			t.Errorf("of a process whose groups are all the caller's = %d, port %d", r, p.u32(port))
		}
		if _, stopped := ask("task_inspect_for_pid", self, uint64(q.pid)); !strings.Contains(stopped, "no entitlement to look") {
			t.Errorf("task_inspect_for_pid by one that may only read: stopped %q", stopped)
		}
	})
}
