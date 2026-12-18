// Guest only. A lookup reserves the service. Its first message should be
// processed by the release's fseventsd, even though it names no routine.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
// The iOS SDK omits libproc.h and sys/proc_info.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_pidinfo(int, int, uint64_t, void *, int);

// short_name is a process's name as its short record has it (PROC_PIDT_SHORTBSDINFO, struct
// proc_bsdshortinfo), which anyone may ask, of root's daemons too: proc_name asks for the full
// record, which is refused (EPERM) of another user's process.
static int short_name(int pid, char *name, size_t size) {
	struct {
		uint32_t pid, ppid, pgid, status;
		char comm[16];
		uint32_t flags, uid, gid, ruid, rgid, svuid, svgid, rfu;
	} info;
	if (proc_pidinfo(pid, 13, 0, &info, sizeof info) != (int)sizeof info) return 0;
	return snprintf(name, size, "%.*s", (int)sizeof info.comm, info.comm);
}

static int provider(void) {
	pid_t pids[1024];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	if (bytes <= 0 || bytes >= sizeof pids) return -1;
	for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
		char name[64] = "";
		if (pids[i] > 0 && short_name(pids[i], name, sizeof name) > 0 && !strcmp(name, "fseventsd")) return pids[i];
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 1;
	if (provider() != 0) return 2;
	mach_port_t dest, reply;
	if (bootstrap_look_up(bootstrap_port, "com.apple.FSEvents", &dest)) return 3;
	usleep(100000);
	if (provider() != 0) return 4;
	if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply)) return 5;

	// fseventsd drops the unused reply right for message zero. Waiting
	// for its destruction distinguishes processing from merely queueing.
	union {
		mach_msg_header_t h;
		unsigned char room[256];
	} msg = {0};
	msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	msg.h.msgh_remote_port = dest;
	msg.h.msgh_local_port = reply;
	msg.h.msgh_size = sizeof msg.h;
	int kr = mach_msg(&msg.h, MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT,
	                  sizeof msg.h, sizeof msg, reply, 5000, MACH_PORT_NULL);
	if (kr || msg.h.msgh_id != MACH_NOTIFY_SEND_ONCE) return 6;
	if (provider() <= 1) return 7;
	puts("lookup stayed idle, fseventsd started and dropped the unused reply right");
	return 0;
}
