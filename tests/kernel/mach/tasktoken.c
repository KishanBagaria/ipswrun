// A token of a task's identity (task_create_identity_token): a port that stands for a
// process, which may be handed on and later asked for one of the task's ports
// (task_identity_token_get_task_port). It says what each call answers and what kind of right
// comes back, and never a port's name. It prints the same natively on a Mac as under ipswrun.
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern int pid_for_task(mach_port_name_t task, int *pid);

static const char *rights(mach_port_t port) {
	static char text[4][48];
	static int next;
	char *t = text[next++ % 4];
	mach_port_type_t type = 0;
	kern_return_t r = mach_port_type(mach_task_self(), port, &type);
	if (r)
		snprintf(t, 48, "no right (%d)", r);
	else
		snprintf(t, 48, "rights %#x", type);
	return t;
}

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
} carrying;

static pid_t whose;

static void ports(const char *what, mach_port_t token) {
	static const char *names[] = {"to control it", "to read it", "to look at it", "to name it", "of a kind there is not (4)"};
	printf("%s:", what);
	for (int flavor = 0; flavor <= 4; flavor++) {
		mach_port_t port = MACH_PORT_NULL, again = MACH_PORT_NULL;
		kern_return_t r = task_identity_token_get_task_port(token, flavor, &port);
		printf("%s the port %s: %d", flavor ? ";" : "", names[flavor], r);
		if (r)
			continue;
		int pid = -1;
		kern_return_t named = pid_for_task(port, &pid);
		task_identity_token_get_task_port(token, flavor, &again);
		printf(", %s, the task's own port %d, the process by it: %d %s %d, asked again the same name %d", rights(port), port == mach_task_self(), named, whose ? "the other's" : "its own", pid == (whose ? whose : getpid()), again == port);
	}
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	mach_port_t token = MACH_PORT_NULL, second = MACH_PORT_NULL, none = MACH_PORT_NULL, received = MACH_PORT_NULL;
	kern_return_t r = task_create_identity_token(mach_task_self(), &token);
	printf("a token of the task: %d, %s", r, rights(token));
	r = task_create_identity_token(mach_task_self(), &second);
	printf("; another: %d, %s, another name %d\n", r, rights(second), second != token);
	ports("by the token", token);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &received);
	printf("a token asked of the host's port: %d; of a port of the task's own making: %#x; of the token: %d; of no port: %#x\n", task_create_identity_token(mach_host_self(), &none), task_create_identity_token(received, &none),
	       task_create_identity_token(token, &none), task_create_identity_token(MACH_PORT_NULL, &none));
	printf("a port asked for by the task's port: %d; by the host's: %d\n", task_identity_token_get_task_port(mach_task_self(), 0, &none), task_identity_token_get_task_port(mach_host_self(), 0, &none));
	printf("the second let go of: %d, then %s; a port asked for by it: %#x\n", mach_port_deallocate(mach_task_self(), second), rights(second), task_identity_token_get_task_port(second, 0, &none));
	mach_port_urefs_t refs = 0;
	mach_port_get_refs(mach_task_self(), token, MACH_PORT_RIGHT_SEND, &refs);
	printf("rights to send to the first: %u\n", refs);
	pid_t child = fork();
	if (!child) {
		printf("in a copy of the process, the token: %s\n", rights(token));
		mach_port_t own = MACH_PORT_NULL;
		r = task_create_identity_token(mach_task_self(), &own);
		printf("a token of its own: %d\n", r);
		ports("by its token", own);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	ports("by the first token still", token);

	// The token of another process: a copy of this one sends its own, by a port it is left as
	// the one it would look services up by.
	mach_port_t mine = MACH_PORT_NULL, lookups = MACH_PORT_NULL;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
	mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND);
	task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &lookups);
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, mine);
	child = fork();
	if (!child) {
		mach_port_t to = MACH_PORT_NULL, own = MACH_PORT_NULL;
		task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &to);
		task_create_identity_token(mach_task_self(), &own);
		carrying m = {{MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof m, to, 0, 0, 77}, {1}, {own, 0, 0, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_PORT_DESCRIPTOR}};
		mach_msg(&m.header, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0);
		pause();
		_exit(0);
	}
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, lookups);
	struct {
		carrying m;
		mach_msg_trailer_t trailer;
	} in;
	r = mach_msg(&in.m.header, MACH_RCV_MSG, 0, sizeof in, mine, 0, 0);
	printf("another process's token, as it sent it: %d, %s\n", r, rights(in.m.port.name));
	whose = child;
	if (getuid())
		ports("by it, as a user", in.m.port.name);
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	ports("by it once that process has ended", in.m.port.name);
	return 0;
}
