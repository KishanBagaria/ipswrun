// A port whose holder asked to be told of its destruction is not destroyed when its receive right
// goes: the right comes back in a port-destroyed notification, with what was queued on it. So it
// does when the receive right is given up, and when a process that was given it exits. The right
// to be told with may be a right to send once moved in, and the port comes back with no context.
#include <mach/mach.h>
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
		mach_msg_body_t body;
		mach_msg_port_descriptor_t port;
	} carry;
	mach_port_destroyed_notification_t destroyed;
	unsigned char room[256];
};

static int receive(mach_port_t port, union packet *msg) {
	return mach_msg(&msg->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *msg, port, 5000, MACH_PORT_NULL);
}

static int ping(mach_port_t port, int id) {
	mach_msg_header_t m = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = sizeof m,
	                       .msgh_remote_port = port, .msgh_id = id};
	return mach_msg(&m, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof m, 0, MACH_PORT_NULL, 5000, MACH_PORT_NULL);
}

// back waits for the notification on notify, and checks that it brings port's receive right back
// under the name the process still has for it, with the message queued before.
static int back(mach_port_t notify, mach_port_t port, int base) {
	mach_port_t task = mach_task_self();
	union packet msg;
	if (receive(notify, &msg)) return base + 1;
	if (msg.h.msgh_id != MACH_NOTIFY_PORT_DESTROYED || !(msg.h.msgh_bits & MACH_MSGH_BITS_COMPLEX) ||
	    msg.destroyed.not_body.msgh_descriptor_count != 1 ||
	    msg.destroyed.not_port.disposition != MACH_MSG_TYPE_PORT_RECEIVE) return base + 2;
	if (msg.destroyed.not_port.name != port) return base + 3;
	mach_port_type_t type;
	if (mach_port_type(task, port, &type) || type != (MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_SEND)) return base + 4;
	if (receive(port, &msg) || msg.h.msgh_id != 1234) return base + 5;
	printf("port destroyed: receive right back under its name (type %#x), queued message kept\n", type);
	return 0;
}

static int pair(mach_port_t *port, mach_port_t *notify) {
	mach_port_t task = mach_task_self(), previous = 1;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, port) ||
	    mach_port_insert_right(task, *port, *port, MACH_MSG_TYPE_MAKE_SEND) ||
	    mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, notify)) return 1;
	if (mach_port_request_notification(task, *port, MACH_NOTIFY_PORT_DESTROYED, 0, *notify,
	                                   MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous) || previous) return 2;
	return 0;
}

// child asks the parent for the port's receive right, and exits holding it.
static int child(void) {
	mach_port_array_t ports;
	mach_port_t task = mach_task_self(), reply;
	mach_msg_type_number_t count;
	if (mach_ports_lookup(task, &ports, &count) || !count || !ports[0]) return 30;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &reply)) return 31;
	union packet msg = {0};
	msg.h.msgh_size = sizeof msg.h;
	msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	msg.h.msgh_remote_port = ports[0];
	msg.h.msgh_local_port = reply;
	if (mach_msg_send(&msg.h) || receive(reply, &msg)) return 32;
	if (msg.carry.port.disposition != MACH_MSG_TYPE_PORT_RECEIVE) return 33;
	return 0;
}

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "child")) return child();
	mach_port_t task = mach_task_self(), port, notify, server;

	// The receive right given up.
	if (pair(&port, &notify) || ping(port, 1234)) return 1;
	if (mach_port_mod_refs(task, port, MACH_PORT_RIGHT_RECEIVE, -1)) return 2;
	int rc = back(notify, port, 10);
	if (rc) return rc;

	// Told with a right to send once moved in; the context set on the port is gone with it.
	mach_port_t once, previous = 1;
	mach_msg_type_name_t made;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
	    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND) ||
	    mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &notify) ||
	    mach_port_extract_right(task, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &made)) return 50;
	if (mach_port_request_notification(task, port, MACH_NOTIFY_PORT_DESTROYED, 0, once,
	                                   MACH_MSG_TYPE_MOVE_SEND_ONCE, &previous) || previous) return 51;
	mach_port_type_t type;
	if (mach_port_type(task, once, &type) != KERN_INVALID_NAME) return 52;
	if (mach_port_set_context(task, port, 0x1234) || ping(port, 1234)) return 53;
	if (mach_port_mod_refs(task, port, MACH_PORT_RIGHT_RECEIVE, -1)) return 54;
	if ((rc = back(notify, port, 60))) return rc;
	mach_port_context_t context = 1;
	if (mach_port_get_context(task, port, &context)) return 55;
	printf("told with a right to send once moved in; context after: %#llx\n", (unsigned long long)context);

	// The receive right moved to a process that exits.
	if (pair(&port, &notify) || ping(port, 1234)) return 20;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &server) ||
	    mach_port_insert_right(task, server, server, MACH_MSG_TYPE_MAKE_SEND) ||
	    mach_ports_register(task, &server, 1)) return 21;
	pid_t pid;
	char *args[] = {argv[0], "child", NULL};
	if (posix_spawn(&pid, argv[0], NULL, NULL, args, environ)) return 22;
	union packet msg;
	if (receive(server, &msg)) return 23;
	mach_port_t to = msg.h.msgh_remote_port;
	memset(&msg, 0, sizeof msg);
	msg.carry.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX;
	msg.carry.h.msgh_size = sizeof msg.carry;
	msg.carry.h.msgh_remote_port = to;
	msg.carry.body.msgh_descriptor_count = 1;
	msg.carry.port.name = port;
	msg.carry.port.disposition = MACH_MSG_TYPE_MOVE_RECEIVE;
	msg.carry.port.type = MACH_MSG_PORT_DESCRIPTOR;
	if (mach_msg_send(&msg.h)) return 24;
	int status;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 25;
	if (WEXITSTATUS(status)) return WEXITSTATUS(status);
	return back(notify, port, 40);
}
