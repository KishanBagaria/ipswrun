// A child's pending name request is cancelled as its IPC space goes away.
// The parent still owns the receive right, so the port itself stays alive.
#include <mach/mach.h>
#include <stddef.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

union packet {
	mach_msg_header_t h;
	struct {
		mach_msg_header_t h;
		mach_port_name_t watched;
	} request;
	mach_port_deleted_notification_t deleted;
	unsigned char room[256];
};

static int receive(mach_port_t port, union packet *msg) {
	return mach_msg(&msg->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *msg, port, 5000, MACH_PORT_NULL);
}

static int watch(int id) {
	mach_port_array_t ports;
	mach_port_t task = mach_task_self(), reply, previous;
	mach_msg_type_number_t count;
	if (mach_ports_lookup(task, &ports, &count) || !count || !ports[0]) return 1;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &reply)) return 2;
	union packet msg = {0};
	msg.request.watched = ports[0];
	msg.h.msgh_size = sizeof msg.request;
	msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	msg.h.msgh_remote_port = ports[0];
	msg.h.msgh_local_port = reply;
	if (mach_msg_send(&msg.h) || receive(reply, &msg)) return 3;
	// Use the send-once right the parent sent back for our notification.
	if (mach_port_request_notification(task, ports[0], id, 0, msg.h.msgh_remote_port,
	                                   MACH_MSG_TYPE_MOVE_SEND_ONCE, &previous) || previous) return 4;
	return 0;
}

static int check(char *path, char *mode, mach_port_t port) {
	pid_t child;
	char *args[] = {path, mode, NULL};
	if (posix_spawn(&child, path, NULL, NULL, args, environ)) return 5;
	union packet msg;
	if (receive(port, &msg) || msg.h.msgh_size != sizeof msg.request) return 6;
	mach_port_name_t watched = msg.request.watched;
	mach_msg_header_t reply = {
		.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_TYPE_MAKE_SEND_ONCE),
		.msgh_size = sizeof reply, .msgh_remote_port = msg.h.msgh_remote_port, .msgh_local_port = port,
	};
	if (mach_msg_send(&reply)) return 7;
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 8;
	if (WEXITSTATUS(status)) return WEXITSTATUS(status);
	if (receive(port, &msg)) return 9;
	if (msg.h.msgh_id != MACH_NOTIFY_PORT_DELETED ||
	    msg.h.msgh_size != offsetof(mach_port_deleted_notification_t, trailer) ||
	    msg.deleted.not_port != watched) return 10;
	printf("%s on exit: port deleted, child name matched\n", mode);
	return 0;
}

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "dead-name")) return watch(MACH_NOTIFY_DEAD_NAME);
	if (argc == 2 && !strcmp(argv[1], "send-possible")) return watch(MACH_NOTIFY_SEND_POSSIBLE);
	mach_port_t task = mach_task_self(), port;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
	    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND) ||
	    mach_ports_register(task, &port, 1)) return 11;
	int rc = check(argv[0], "dead-name", port);
	return rc ? rc : check(argv[0], "send-possible", port);
}
