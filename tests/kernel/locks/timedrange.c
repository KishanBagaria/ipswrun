// The process and open-file timed locks share the same timespec conversion.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>

static void interrupt(int sig) { (void)sig; }

static void attempt(int fd, int cmd, long sec, long ns) {
	struct flocktimeout request = {.fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1}, .timeout = {sec, ns}};
	struct itimerval timer = {.it_value = {.tv_usec = 80000}}, off = {0};
	setitimer(ITIMER_REAL, &timer, NULL);
	int r = fcntl(fd, cmd, &request);
	int error = r < 0 ? errno : 0;
	setitimer(ITIMER_REAL, &off, NULL);
	printf("%d (%ld,%ld): %d\n", cmd, sec, ns, error);
}

int main(void) {
	struct sigaction action = {.sa_handler = interrupt};
	sigaction(SIGALRM, &action, NULL);
	char path[1024];
	snprintf(path, sizeof path, "%s/timedrange.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0)
		return 1;
	int other = open(path, O_RDWR);
	unlink(path);
	struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1};
	if (other < 0 || fcntl(fd, F_OFD_SETLK, &lock))
		return 1;
	attempt(other, F_SETLKWTIMEOUT, 0, 2000000);
	attempt(other, F_OFD_SETLKWTIMEOUT, 1, -998000000);
	attempt(other, F_OFD_SETLKWTIMEOUT, -1, 1002000000);
	attempt(other, F_OFD_SETLKWTIMEOUT, 1, -1000000000);
	attempt(other, F_OFD_SETLKWTIMEOUT, -1, -1);
	attempt(other, F_OFD_SETLKWTIMEOUT, 4294967297L, 1);
	attempt(other, F_OFD_SETLKWTIMEOUT, 18446744074L, -288448384);
	lock.l_type = F_UNLCK;
	if (fcntl(fd, F_OFD_SETLK, &lock))
		return 1;
	attempt(other, F_SETLKWTIMEOUT, 0, 2000000);
	lock.l_type = F_WRLCK;
	if (fcntl(fd, F_OFD_GETLK, &lock))
		return 1;
	printf("process owns lock: %d\n", lock.l_type == F_WRLCK && lock.l_pid == getpid());
	close(other);
	lock.l_type = F_WRLCK;
	if (fcntl(fd, F_OFD_GETLK, &lock))
		return 1;
	printf("released on close: %d\n", lock.l_type == F_UNLCK);
	int q = kqueue();
	attempt(q, F_SETLKWTIMEOUT, 0, 1);
	attempt(q, F_OFD_SETLKWTIMEOUT, 0, 1);
	close(q);
	close(fd);
	return 0;
}
