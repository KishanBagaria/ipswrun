// Whom a process acts as and whom it really is, in its audit token: the token says the user and
// group it acts as (the effective IDs) and those it really is apart, of the task and in each
// message it sends, and the message's sender's security token is whom it acts as. Run as root,
// which acts as a user and then as root again. It prints the same on a Mac (by sudo) as under
// ipswrun.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void show(const char *who) {
	audit_token_t token;
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	mach_port_t port;
	struct {
		mach_msg_header_t header;
		mach_msg_audit_trailer_t trailer;
	} msg = {0};
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count) ||
	    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port)) {
		printf("%s: not asked\n", who);
		return;
	}
	msg.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
	msg.header.msgh_size = sizeof msg.header;
	msg.header.msgh_remote_port = port;
	mach_msg_option_t opts = MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
	kern_return_t kr = mach_msg(&msg.header, opts, sizeof msg.header, sizeof msg, port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
	if (kr) {
		printf("%s: no message\n", who);
		return;
	}
	printf("%s: acts as user %u group %u, really user %u group %u; a message's the same %d, its sender user %u group %u\n", who,
	       token.val[1], token.val[2], token.val[3], token.val[4], !memcmp(&token, &msg.trailer.msgh_audit, sizeof token),
	       msg.trailer.msgh_sender.val[0], msg.trailer.msgh_sender.val[1]);
}

int main(void) {
	show("root");
	if (setegid(20) || seteuid(501)) {
		printf("cannot act as a user\n");
		return 1;
	}
	show("root acting as a user");
	if (seteuid(0) || setegid(0)) {
		printf("cannot act as root again\n");
		return 1;
	}
	show("root again");
	return 0;
}
