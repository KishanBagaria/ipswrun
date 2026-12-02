// A descriptor as a Mach send right (fileport_makeport) and a descriptor again from one
// (fileport_makefd), which XPC sends descriptors by: of which kinds of descriptor a right is made,
// that the right is a send right of a port of its own, that the descriptor it makes shares the
// open file and its place, closes on exec and is the lowest free, that the right outlives the
// descriptor it was made of and travels in a message, and how proc_pidinfo lists the rights a
// process has (PROC_PIDLISTFILEPORTS). It prints the same natively on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

extern int fileport_makeport(int fd, mach_port_t *port);
extern int fileport_makefd(mach_port_t port);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int size);

struct listed {
	uint32_t port, kind;
};

static void made(const char *what, int fd) {
	mach_port_t port = MACH_PORT_NULL;
	errno = 0;
	int r = fileport_makeport(fd, &port);
	printf("a right made of %s: %d (%s), a name given %d\n", what, r, r ? strerror(errno) : "ok", port != MACH_PORT_NULL);
	if (port != MACH_PORT_NULL)
		mach_port_deallocate(mach_task_self(), port);
}

static void fd_made(const char *what, mach_port_t port) {
	errno = 0;
	int fd = fileport_makefd(port);
	printf("a descriptor made of %s: %s\n", what, fd < 0 ? strerror(errno) : "made");
	if (fd >= 0)
		close(fd);
}

// listing prints what proc_pidinfo lists of the process's rights, by their place among the names
// given (or, given none, without saying which): in the order of those places, since which name
// the kernel gives a right is its own to say and the kernel lists them in the order of their names. libproc's proc_pidinfo says 0 for an error.
static void listing(const char *what, mach_port_t *names, int count, int room) {
	struct listed l[16];
	memset(l, 0x55, sizeof l);
	errno = 0;
	int got = proc_pidinfo(getpid(), 14, 0, room < 0 ? NULL : l, room < 0 ? 0 : room);
	printf("%s: %d bytes", what, got);
	if (got <= 0 && errno)
		printf(" (%s)", strerror(errno));
	for (int j = 0; j < count; j++)
		for (int i = 0; room >= 0 && i * (int)sizeof *l < got; i++)
			if (names[j] == l[i].port)
				printf(", the right %d, of kind %u", j, l[i].kind);
	for (int i = 0; room >= 0 && i * (int)sizeof *l < got; i++) {
		int known = 0;
		for (int j = 0; j < count; j++)
			known |= names[j] == l[i].port;
		if (!known)
			printf(", a right of kind %u", l[i].kind);
	}
	printf("\n");
}

int main(void) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	const char *tmp = getenv("TMPDIR");
	char path[1024];
	snprintf(path, sizeof path, "%s/ipswrun.fileport.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	int file = mkstemp(path);
	unlink(path);
	write(file, "abcdefgh", 8);
	lseek(file, 2, SEEK_SET);

	int ends[2], pair[2], queue = kqueue(), dir = open("/", O_RDONLY), null = open("/dev/null", O_RDWR);
	pipe(ends);
	socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
	int shared = shm_open("/ipswrun.fileport", O_CREAT | O_RDWR, 0600);
	shm_unlink("/ipswrun.fileport");
	made("a file", file);
	made("a directory", dir);
	made("/dev/null", null);
	made("an end of a pipe", ends[0]);
	made("a socket", pair[0]);
	made("shared memory", shared);
	made("a kqueue", queue);
	made("no descriptor", 200);
	made("-1", -1);
	errno = 0;
	int r = fileport_makeport(file, (mach_port_t *)8);
	printf("a right made to be written where nothing is: %d (%s)\n", r, r ? strerror(errno) : "ok");

	mach_port_t port = MACH_PORT_NULL, again = MACH_PORT_NULL;
	fileport_makeport(file, &port);
	fileport_makeport(file, &again);
	mach_port_type_t type = 0;
	mach_port_urefs_t refs = 0;
	mach_port_type(mach_task_self(), port, &type);
	mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &refs);
	printf("the right: of type %#x, with %u send rights; another of the same descriptor has a name of its own %d\n", type, refs, again != port);

	int lowest = fcntl(0, F_DUPFD, 0);
	close(lowest);
	int fd = fileport_makefd(port);
	printf("a descriptor of it: the lowest free %d, closed on exec %d\n", fd == lowest, fcntl(fd, F_GETFD) & FD_CLOEXEC);
	char got[4] = {0};
	read(fd, got, 3);
	printf("it reads from where the descriptor it was made of was: %s; and moved that to %lld\n", got, (long long)lseek(file, 0, SEEK_CUR));
	mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &refs);
	printf("the right is kept: %u send rights\n", refs);
	close(fd);

	close(file);
	fd = fileport_makefd(port);
	lseek(fd, 0, SEEK_SET);
	memset(got, 0, sizeof got);
	read(fd, got, 3);
	printf("with that descriptor closed, a descriptor made of the right reads %s\n", got);
	close(fd);

	mach_port_t names[4] = {port, again};
	listing("listed, two rights", names, 2, sizeof(struct listed) * 16);
	listing("asked how much room", names, 2, -1);
	listing("into room for one", names, 0, sizeof(struct listed));
	listing("into room for less than one", names, 2, 4);

	// Carried in a message to a port of the process's own, and received under a name.
	mach_port_t box;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &box);
	struct {
		mach_msg_header_t header;
		mach_msg_body_t body;
		mach_msg_port_descriptor_t right;
		mach_msg_trailer_t trailer;
	} m = {0};
	m.header.msgh_bits = MACH_MSGH_BITS_SET(MACH_MSG_TYPE_MAKE_SEND, 0, 0, MACH_MSGH_BITS_COMPLEX);
	m.header.msgh_size = sizeof m - sizeof m.trailer;
	m.header.msgh_remote_port = box;
	m.body.msgh_descriptor_count = 1;
	m.right.name = again;
	m.right.disposition = MACH_MSG_TYPE_MOVE_SEND;
	m.right.type = MACH_MSG_PORT_DESCRIPTOR;
	kern_return_t kr = mach_msg(&m.header, MACH_SEND_MSG, m.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	printf("sent in a message: %#x; the name it had now %s\n", kr, mach_port_type(mach_task_self(), again, &type) ? "names nothing" : "names something");
	listing("listed while it is in the message", names, 2, sizeof(struct listed) * 16);
	memset(&m, 0, sizeof m);
	kr = mach_msg(&m.header, MACH_RCV_MSG, 0, sizeof m, box, 0, MACH_PORT_NULL);
	names[2] = m.right.name;
	fd = fileport_makefd(m.right.name);
	lseek(fd, 4, SEEK_SET);
	memset(got, 0, sizeof got);
	read(fd, got, 3);
	printf("received: %#x; a descriptor made of it reads %s\n", kr, got);
	close(fd);
	listing("listed once received", names, 3, sizeof(struct listed) * 16);
	mach_port_deallocate(mach_task_self(), m.right.name);

	fd_made("a right to a port of the process's own", box);
	mach_port_insert_right(mach_task_self(), box, box, MACH_MSG_TYPE_MAKE_SEND);
	fd_made("a send right to a port of the process's own", box);
	fd_made("the task's port", mach_task_self());
	fd_made("no name", MACH_PORT_NULL);
	fd_made("a name that is nothing", 0x12345603);

	struct rlimit lim;
	getrlimit(RLIMIT_NOFILE, &lim);
	struct rlimit low = {lowest + 1, lim.rlim_max};
	setrlimit(RLIMIT_NOFILE, &low);
	int filler = dup(0);
	fd_made("the right, with no descriptor free", port);
	close(filler);
	setrlimit(RLIMIT_NOFILE, &lim);

	mach_port_deallocate(mach_task_self(), port);
	fd_made("the right, given up", port);
	listing("listed, none left", names, 3, sizeof(struct listed) * 16);
	listing("asked how much room, none left", names, 3, -1);
	return 0;
}
