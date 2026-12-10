// The order a port set gives its members' messages in: by which port had one first, each going
// to the back of the line when it is received from, and not by the ports' names. It prints the
// same natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
static mach_port_t self, set, port[4];
static void send(int to, int id) { mach_msg_header_t m = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0), .msgh_size = sizeof m, .msgh_remote_port = port[to], .msgh_id = id}; mach_msg(&m, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0); }
static void rcv(mach_port_t from) { struct { mach_msg_header_t h; char pad[64]; } m; memset(&m, 0, sizeof m);
	kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, from, 0, 0);
	if (kr) { printf(" nothing(%#x)", kr); return; }
	for (int i = 0; i < 4; i++) if (m.h.msgh_local_port == port[i]) printf(" %c%d", 'a' + i, m.h.msgh_id); }
static void drain(const char *what, int n) { printf("%s:", what); for (int i = 0; i < n; i++) rcv(set); printf("\n"); }
int main(void) { self = mach_task_self(); mach_port_allocate(self, MACH_PORT_RIGHT_PORT_SET, &set);
	for (int i = 0; i < 4; i++) mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port[i]);
	for (int i = 0; i < 3; i++) mach_port_insert_member(self, port[i], set);
	send(0, 1); send(0, 2); send(0, 3); send(1, 4); send(2, 5); drain("three to the first, then one to each other", 6);
	send(2, 1); send(0, 2); send(1, 3); drain("one each, the last port first", 3);
	send(0, 1); send(0, 2); send(1, 3); send(1, 4); drain("two each", 4);
	send(0, 1); send(1, 2); rcv(set); send(0, 3); send(2, 4); printf("one more to a port that was received from, and one to another:"); for (int i = 0; i < 3; i++) rcv(set); printf("\n");
	send(0, 1); send(0, 2); send(1, 3); printf("received from the port itself between:"); rcv(port[0]); rcv(set); rcv(set); printf("\n");
	send(1, 1); send(0, 2); send(0, 3); printf("the second emptied by itself, then filled again:"); rcv(port[1]); send(1, 4); rcv(set); rcv(set); rcv(set); printf("\n");
	send(3, 1); send(3, 2); send(0, 3); mach_port_insert_member(self, port[3], set); drain("a port put in the set with messages already, after another had one", 3);
	send(0, 1); send(1, 2); mach_port_extract_member(self, port[0], set); mach_port_insert_member(self, port[0], set); drain("the first taken out and put back", 2);
	return 0; }
