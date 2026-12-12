// FG_CONFINED belongs to the open file. FD_CLOFORK and FD_CLOEXEC
// belong to each descriptor, including duplicates of a confined file.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern int fileport_makeport(int, mach_port_t *);
enum { setConfined = 95, getConfined = 96 };
#ifndef FD_CLOFORK
#define FD_CLOFORK 2
#endif

static int ask(int fd, int cmd, int value) {
	int r = fcntl(fd, cmd, value);
	return r < 0 ? -errno : r;
}

static int sendfd(int socket, int fd) {
	int control[] = {CMSG_LEN(sizeof(int)), SOL_SOCKET, SCM_RIGHTS, fd};
	struct iovec io = {(void *)"x", 1};
	struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control};
	int n = sendmsg(socket, &m, 0);
	return n < 0 ? -errno : n;
}

static int receivefd(int socket) {
	int control[4] = {0};
	char byte;
	struct iovec io = {&byte, 1};
	struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1,
	    .msg_control = control, .msg_controllen = sizeof control};
	if (recvmsg(socket, &m, 0) != 1 || m.msg_controllen != sizeof control ||
	    control[2] != SCM_RIGHTS || byte != 'x') exit(2);
	return control[3];
}

static int plain(void) {
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0) exit(3);
	return fd;
}

static void retained(void) {
	int fd = plain();
	mach_port_t port = MACH_PORT_NULL;
	if (ask(fd, F_SETFD, FD_CLOFORK) || fileport_makeport(fd, &port)) exit(4);
	printf("fileport held %d", ask(fd, setConfined, 1));
	if (mach_port_deallocate(mach_task_self(), port)) exit(5);
	printf(" released %d\n", ask(fd, setConfined, 1));
	close(fd);

	int pair[2];
	fd = plain();
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) || ask(fd, F_SETFD, FD_CLOFORK) ||
	    sendfd(pair[0], fd) != 1) exit(6);
	printf("rights queued %d", ask(fd, setConfined, 1));
	int other = receivefd(pair[1]);
	printf(" received %d", ask(fd, setConfined, 1));
	close(other);
	printf(" closed %d\n", ask(fd, setConfined, 1));
	close(fd);
	close(pair[0]);
	close(pair[1]);
}

// A listener also owns the rights queued on not-yet-accepted sockets.
static void pending(void) {
	int listener = socket(AF_UNIX, SOCK_STREAM, 0);
	int client = socket(AF_UNIX, SOCK_STREAM, 0);
	int fd = plain();
	struct sockaddr_un a = {.sun_len = sizeof a, .sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "%s/conf.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int temp = mkstemp(a.sun_path);
	if (temp < 0 || close(temp) || unlink(a.sun_path)) exit(16);
	if (bind(listener, (struct sockaddr *)&a, sizeof a) || listen(listener, 1) ||
	    connect(client, (struct sockaddr *)&a, sizeof a) || unlink(a.sun_path)) exit(17);
	if (ask(fd, F_SETFD, FD_CLOFORK) || sendfd(client, fd) != 1) exit(18);
	printf("unaccepted queued %d", ask(fd, setConfined, 1));
	close(listener);
	printf(" listener closed %d\n", ask(fd, setConfined, 1));
	close(client);
	close(fd);
}

static void lockat(int fd, int offset) {
	struct flock l = {.l_start = offset, .l_len = 1, .l_type = F_WRLCK};
	if (fcntl(fd, F_OFD_SETLK, &l)) exit(19);
}

static void holder(int fd, int offset) {
	struct flock l = {.l_start = offset, .l_len = 1, .l_type = F_WRLCK};
	if (fcntl(fd, F_OFD_GETLK, &l) || l.l_type != F_WRLCK) exit(20);
	printf(" %s/%lld", l.l_pid == getpid() ? "self" : l.l_pid == -1 ? "none" : "other", l.l_len);
}

static void lockpid(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/lock.XXXXXX", getenv("TMPDIR") ?: "/tmp");
	int file = mkstemp(path), other = open(path, O_RDWR);
	if (file < 0 || other < 0 || unlink(path)) exit(21);
	lockat(file, 0);
	printf("lock before");
	holder(other, 0);
	if (ask(file, F_SETFD, FD_CLOFORK) || ask(file, setConfined, 1)) exit(22);
	printf(" after");
	holder(other, 0);
	lockat(file, 2);
	holder(other, 2);
	lockat(file, 1);
	printf(" merged");
	holder(other, 1);
	puts("");
	close(file);
	close(other);
}

static void state(int fd) {
	printf(" %d/%d", ask(fd, F_GETFD, 0), ask(fd, getConfined, 0));
}

static int probe(const char *name, int fd) {
	if (fd < 0) exit(7);
	printf("%s initial", name);
	state(fd);
	printf(" set %d", ask(fd, setConfined, 1));
	if (ask(fd, F_SETFD, FD_CLOFORK)) exit(8);
	int copy = dup(fd);
	if (copy < 0) exit(9);
	printf(" duplicate %d", ask(fd, setConfined, 1));
	close(copy);
	printf(" alone %d", ask(fd, setConfined, 1));
	printf(" clear %d\n", ask(fd, setConfined, 0));
	printf("%s setfd", name);
	for (int i = 0; i <= 3; i++) {
		printf(" %d:", ask(fd, F_SETFD, i));
		state(fd);
	}
	printf("\n%s dup dup2 F_DUPFD CLOEXEC", name);
	int target = plain();
	int copies[] = {dup(fd), dup2(fd, target), fcntl(fd, F_DUPFD, 40), fcntl(fd, F_DUPFD_CLOEXEC, 40)};
	for (int i = 0; i < 4; i++) {
		if (copies[i] < 0) exit(10);
		state(copies[i]);
	}
	printf(" repeat %d\n", ask(copies[0], setConfined, 1));
	mach_port_t port = MACH_PORT_NULL;
	int err = fileport_makeport(copies[0], &port) ? -errno : 0;
	if (port != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), port);
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(11);
	printf("%s fileport %d send %d\n", name, err, sendfd(pair[0], copies[1]));
	close(pair[0]);
	close(pair[1]);
	close(fd);
	close(copies[0]);
	close(copies[1]);
	close(copies[3]);
	return copies[2];
}

static void report(const char *label, int *fds) {
	printf("%s file pipe queue marked plain", label);
	for (int i = 0; i < 5; i++) state(fds[i]);
	puts("");
}

static void joined(pid_t pid) {
	int status;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) exit(12);
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	int fds[5];
	if (argc == 7) {
		for (int i = 0; i < 5; i++) fds[i] = atoi(argv[i + 2]);
		report(argv[1], fds);
		return 0;
	}
	retained();
	pending();
	lockpid();
	char path[1024];
	snprintf(path, sizeof path, "%s/confined.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int file = mkstemp(path), ends[2];
	if (file < 0 || unlink(path) || pipe(ends)) return 1;
	fds[0] = probe("file", file);
	fds[1] = probe("pipe", ends[0]);
	close(ends[1]);
	fds[2] = probe("queue", kqueue());
	fds[3] = fcntl(fds[4] = plain(), F_DUPFD, 40);
	if (fds[3] < 0 || ask(fds[3], F_SETFD, FD_CLOFORK)) return 13;
	report("parent", fds);
	pid_t child = fork();
	if (child == 0) {
		report("fork", fds);
		_exit(0);
	}
	joined(child);
	char text[5][16];
	char *args[8] = {argv[0], "spawn"};
	for (int i = 0; i < 5; i++) {
		snprintf(text[i], sizeof text[i], "%d", fds[i]);
		args[i + 2] = text[i];
	}
	if (posix_spawn(&child, argv[0], NULL, NULL, args, environ)) return 14;
	joined(child);
	args[1] = "exec";
	execv(argv[0], args);
	return 15;
}
