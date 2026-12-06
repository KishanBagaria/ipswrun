// A descriptor of the network's policy (necp_open) as a Mach send right and a descriptor again
// from one, as nehelper sends its session to who asks: a right is made of it, and the descriptor
// from the right is the same client, which outlives the first.
#pragma clang diagnostic ignored "-Wdeprecated-declarations" // syscall, for necp_open and necp_client_action
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern int fileport_makeport(int fd, mach_port_t *port);
extern int fileport_makefd(mach_port_t port);

static void asked(const char *what, int fd) {
	unsigned char id[16] = {1}, room[512];
	errno = 0;
	long r = syscall(502, fd, 8, id, 16, room, sizeof room);
	printf("%s: an agent there is not, read: %ld (errno %d)\n", what, r, r < 0 ? errno : 0);
}

int main(void) {
	errno = 0;
	int fd = (int)syscall(501, 0);
	printf("necp_open: %s (errno %d)\n", fd >= 0 ? "a descriptor" : "none", fd < 0 ? errno : 0);
	mach_port_t port = 0;
	errno = 0;
	int r = fileport_makeport(fd, &port);
	printf("a right made of it: %d (errno %d)\n", r, r < 0 ? errno : 0);
	errno = 0;
	int got = fileport_makefd(port);
	printf("a descriptor from the right: %s (errno %d)\n", got >= 0 ? "one" : "none", got < 0 ? errno : 0);
	struct stat st;
	errno = 0;
	r = fstat(got, &st);
	printf("fstat of it: %d (errno %d)\n", r, r < 0 ? errno : 0);
	asked("the first", fd);
	asked("the second", got);
	close(fd);
	asked("the first, closed", fd);
	asked("the second, the first closed", got);
	close(got);
	errno = 0;
	int again = fileport_makefd(port);
	printf("another from the right, both closed: %s (errno %d)\n", again >= 0 ? "one" : "none", again < 0 ? errno : 0);
	asked("that one", again);
	return 0;
}
