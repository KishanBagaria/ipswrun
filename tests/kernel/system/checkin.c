// bootstrap_check_in by a program launchd did not start, and a lookup of a name nobody has: an
// agent's name is refused, a daemon's is answered with a port of nobody else's, a new one each
// time, and a name of no job becomes the program's own until it gives the port up. (launchd's
// answer for every name of a Mac's launchd plists was measured, and is in emulator/launchd.go.)
// It prints the same natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static const char *said(kern_return_t kr) {
	return kr == 0 ? "taken" : kr == 1100 ? "refused (1100)" : kr == 1102 ? "unknown (1102)" : kr == 1103 ? "active already (1103)" : "something else";
}

static void status(mach_port_t port) {
	mach_port_status_t s = {0};
	mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
	mach_port_type_t type = 0;
	if (mach_port_type(mach_task_self(), port, &type) || mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&s, &count)) {
		printf("  its port is not one to receive on\n");
		return;
	}
	printf("  its port: type %#x, a queue of %u, %u made to send, others %s send\n", type, s.mps_qlimit, s.mps_mscount, s.mps_srights ? "can" : "cannot");
}

static void checkin(const char *name, int own) {
	mach_port_t port = MACH_PORT_NULL, again = MACH_PORT_NULL, found = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_check_in(bootstrap_port, name, &port);
	printf("%s: %s\n", name, said(kr));
	if (port) status(port);
	if (own) {
		kr = bootstrap_look_up(bootstrap_port, name, &found);
		printf("  it looks the name up: %s, %s\n", said(kr), found == port ? "its own port" : "another");
	}
	pid_t child = fork();
	if (child == 0) {
		mach_port_t theirs = MACH_PORT_NULL, sought = MACH_PORT_NULL;
		kr = bootstrap_check_in(bootstrap_port, name, &theirs);
		printf("  a child checks in: %s\n", said(kr));
		if (own && (kr = bootstrap_look_up(bootstrap_port, name, &sought)) == 0) {
			mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof h, sought, MACH_PORT_NULL, 0, 4242};
			printf("  a child looks it up and sends: %#x\n", mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof h, 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL));
		} else if (own) {
			printf("  a child looks it up: %s\n", said(kr));
		}
		_exit(0);
	}
	waitpid(child, NULL, 0);
	if (port) {
		struct {
			mach_msg_header_t h;
			char rest[64];
		} m;
		memset(&m, 0, sizeof m);
		kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 200, MACH_PORT_NULL);
		if (kr == 0)
			printf("  it receives the message %d\n", m.h.msgh_id);
		else
			printf("  it receives nothing (%#x)\n", kr);
	}
	kr = bootstrap_check_in(bootstrap_port, name, &again);
	printf("  again: %s%s\n", said(kr), !again ? "" : again == port ? ", the same port" : ", another port");
	if (!port) return;
	mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
	if (own) {
		found = MACH_PORT_NULL;
		printf("  with the port given up, it looks the name up: %s\n", said(bootstrap_look_up(bootstrap_port, name, &found)));
	}
	again = MACH_PORT_NULL;
	printf("  and checks in: %s\n", said(bootstrap_check_in(bootstrap_port, name, &again)));
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	mach_port_t none = MACH_PORT_NULL;
	printf("a lookup of a name nobody has: %s\n", said(bootstrap_look_up(bootstrap_port, "info.ipswrun.nobody", &none)));
	checkin("com.apple.cfprefsd.agent", 0);              // an agent's
	checkin("com.apple.system.notification_center", 0); // a daemon's
	checkin("info.ipswrun.checkin", 1);                  // no job's
	return 0;
}
