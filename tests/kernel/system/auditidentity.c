// The task and its Mach messages carry the session's audit identity.
// Neither the login's numeric user nor the kernel-assigned session is fixed.
#include <bsm/audit.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>

int main(void) {
	auditinfo_addr_t info;
	audit_token_t token;
	mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
	if (getaudit_addr(&info, sizeof info) ||
	    task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &count)) return 1;
	mach_port_t port;
	if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port)) return 2;
	struct {
		mach_msg_header_t header;
		mach_msg_audit_trailer_t trailer;
	} msg = {0};
	msg.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
	msg.header.msgh_size = sizeof msg.header;
	msg.header.msgh_remote_port = port;
	mach_msg_option_t opts = MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
	if (mach_msg(&msg.header, opts, sizeof msg.header, sizeof msg, port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL)) return 3;
	printf("task matches audit user %d session %d, message matches task %d\n",
	       token.val[0] == info.ai_auid, token.val[6] == (unsigned)info.ai_asid,
	       !memcmp(&token, &msg.trailer.msgh_audit, sizeof token));
	return 0;
}
