// Wait until the sender has exited before reading its message. The
// trailer must still describe the task that sent it, including its session.
#include <mach/mach.h>
#include <stdio.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

struct packet {
	mach_msg_header_t header;
	audit_token_t original;
};

static int send_child(void) {
	mach_port_array_t ports;
	mach_msg_type_number_t n = 0;
	if (mach_ports_lookup(mach_task_self(), &ports, &n) || n < 1) return 3;
	struct packet msg = {0};
	n = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&msg.original, &n)) return 4;
	msg.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	msg.header.msgh_remote_port = ports[0];
	msg.header.msgh_size = sizeof msg;
	kern_return_t kr = mach_msg_send(&msg.header);
	if (kr) fprintf(stderr, "send %#x port %#x\n", kr, ports[0]);
	return kr ? 5 : 0;
}

static int receive(mach_port_t port, struct packet *msg, mach_msg_audit_trailer_t *trailer) {
	union {
		mach_msg_header_t header;
		unsigned char data[256];
	} buf;
	mach_msg_option_t opts = MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
	if (mach_msg(&buf.header, opts, 0, sizeof buf, port, 1000, MACH_PORT_NULL)) return 1;
	if (msg) {
		if (buf.header.msgh_size != sizeof *msg) return 2;
		memcpy(msg, buf.data, sizeof *msg);
	} else if (buf.header.msgh_id != MACH_NOTIFY_NO_SENDERS) return 3;
	memcpy(trailer, buf.data + buf.header.msgh_size, sizeof *trailer);
	return trailer->msgh_trailer_size != sizeof *trailer;
}

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "--child")) return send_child();
	mach_port_t task = mach_task_self(), port, watched, previous;
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &port) ||
	    mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND)) return 1;
	if (mach_ports_register(task, &port, 1)) return 2;
	pid_t child;
	char *args[] = {argv[0], "--child", NULL};
	if (posix_spawn(&child, argv[0], NULL, NULL, args, environ)) return 6;
	int status;
	if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 6;
	if (WEXITSTATUS(status)) return WEXITSTATUS(status);
	struct packet msg;
	mach_msg_audit_trailer_t t;
	if (receive(port, &msg, &t)) return 7;
	printf("exited sender pid %d audit %d security %d\n", t.msgh_audit.val[5] == (unsigned)child,
	       !memcmp(&msg.original, &t.msgh_audit, sizeof msg.original),
	       t.msgh_sender.val[0] == msg.original.val[1] && t.msgh_sender.val[1] == msg.original.val[2]);
	if (mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &watched) ||
	    mach_port_request_notification(task, watched, MACH_NOTIFY_NO_SENDERS, 0, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous)) return 8;
	if (receive(port, NULL, &t)) return 9;
	const audit_token_t kernel = KERNEL_AUDIT_TOKEN_VALUE;
	const security_token_t security = KERNEL_SECURITY_TOKEN_VALUE;
	printf("kernel notification audit %d security %d\n", !memcmp(&kernel, &t.msgh_audit, sizeof kernel),
	       !memcmp(&security, &t.msgh_sender, sizeof security));
	return 0;
}
