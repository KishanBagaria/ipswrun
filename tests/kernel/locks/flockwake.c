// A timed-out byte-range waiter can change which whole-file waiters
// wake on release. Check whether both readers enter before either leaves.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(int ok) {
	if (!ok) exit(1);
}

static void readers(int holder, int close_last, const char *path) {
	int events[2];
	check(pipe(events) == 0);
	for (int i = 0; i < 2; i++) {
		pid_t pid = fork();
		check(pid >= 0);
		if (pid == 0) {
			close(holder);
			close(events[0]);
			int fd = open(path, O_RDWR);
			alarm(5);
			if (fd < 0 || write(events[1], "r", 1) != 1 || flock(fd, LOCK_SH)) _exit(2);
			if (write(events[1], "+", 1) != 1) _exit(3);
			usleep(150000);
			if (write(events[1], "-", 1) != 1 || flock(fd, LOCK_UN)) _exit(4);
			_exit(0);
		}
		char ready;
		check(read(events[0], &ready, 1) == 1 && ready == 'r');
		usleep(50000);
	}
	close(events[1]);
	check((close_last ? close(holder) : flock(holder, LOCK_UN)) == 0);
	char order[5] = {0};
	for (int i = 0; i < 4; i++) check(read(events[0], order + i, 1) == 1);
	close(events[0]);
	for (int i = 0; i < 2; i++) {
		int status;
		check(wait(&status) > 0 && WIFEXITED(status) && !WEXITSTATUS(status));
	}
	printf("%s\n", order);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/flockwake.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path), other = open(path, O_RDWR);
	check(fd >= 0 && other >= 0);
	struct flocktimeout req = {.fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1}, .timeout = {0, 5000000}};
	check(flock(fd, LOCK_EX) == 0);
	check(fcntl(other, F_SETLK, &req.fl) == -1 && errno == EAGAIN);
	printf("nonblocking: ");
	readers(fd, 0, path);
	check(flock(fd, LOCK_EX) == 0);
	check(fcntl(other, F_SETLKWTIMEOUT, &req) == -1 && errno == ETIMEDOUT);
	check(flock(fd, LOCK_EX) == 0);
	printf("process timeout, repeated exclusive: ");
	readers(fd, 0, path);
	check(flock(fd, LOCK_EX) == 0);
	printf("fresh lock: ");
	readers(fd, 0, path);
	check(flock(fd, LOCK_EX) == 0);
	check(fcntl(other, F_OFD_SETLKWTIMEOUT, &req) == -1 && errno == ETIMEDOUT);
	printf("open-file timeout, last close: ");
	readers(fd, 1, path);
	close(other);
	unlink(path);
	return 0;
}
