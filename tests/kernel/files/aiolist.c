// Which requests survive a failed lio_listio, and whose signal arrives?
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static volatile sig_atomic_t blockSignal, listSignal;
static void told(int sig) {
	if (sig == SIGUSR1)
		blockSignal = 1;
	else
		listSignal = 1;
}

static int submit(int mode, struct aiocb **list, int count, struct sigevent *event) {
	return lio_listio(mode, list, count, event) == 0 ? 0 : errno;
}

static long take(struct aiocb *c) {
	while (aio_error(c) == EINPROGRESS)
		usleep(1000);
	return aio_return(c);
}

static void nop(const char *label, struct aiocb c) {
	struct aiocb *one = &c;
	int error = submit(LIO_WAIT, &one, 1, NULL);
	printf("%s: errno %d, return %ld\n", label, error, take(one));
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/aiolist.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	unlink(path);
	if (write(fd, "AB", 2) != 2)
		return 1;
	char buf[2];
	struct aiocb a = {.aio_fildes = fd, .aio_lio_opcode = LIO_NOP};
	nop("null buffer", a);
	a.aio_buf = buf;
	a.aio_offset = -1;
	nop("negative offset", a);
	a.aio_offset = 0;
	a.aio_nbytes = (size_t)INT_MAX + 1;
	nop("too large", a);
	a.aio_nbytes = 1;
	a.aio_lio_opcode = LIO_READ;
	struct aiocb b = a;
	b.aio_buf = buf + 1;
	b.aio_offset = 1;
	struct aiocb *list[] = {&a, (void *)1, &b};
	int error = submit(LIO_WAIT, list, 3, NULL);
	printf("unreadable: errno %d, returns %ld %ld\n", error, take(&a), take(&b));
	list[1] = &a;
	error = submit(LIO_WAIT, list, 3, NULL);
	printf("duplicate: errno %d, returns %ld %ld\n", error, take(&a), take(&b));
	if (submit(LIO_WAIT, list, 1, NULL))
		return 1;
	error = submit(LIO_NOWAIT, list + 1, 2, NULL);
	printf("outstanding: errno %d, returns %ld %ld\n", error, take(&a), take(&b));

	signal(SIGUSR1, told);
	signal(SIGUSR2, told);
	struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2};
	a.aio_sigevent.sigev_notify = SIGEV_SIGNAL;
	a.aio_sigevent.sigev_signo = SIGUSR1;
	for (int i = 0; i < 4; i++) {
		int mode = i < 2 ? LIO_WAIT : LIO_NOWAIT;
		blockSignal = listSignal = 0;
		error = submit(mode, list, 1, i % 2 ? &event : NULL);
		long result = take(&a);
		usleep(20000);
		printf("%s %s list signal: errno %d, return %ld, block %d list %d\n",
		       i < 2 ? "wait" : "nowait", i % 2 ? "with" : "without", error, result, blockSignal, listSignal);
	}
	sigset_t mask, pending;
	sigemptyset(&mask);
	sigaddset(&mask, SIGUSR1);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	error = submit(LIO_WAIT, list, 1, NULL);
	sigpending(&pending);
	printf("blocked: errno %d, return %ld, pending %d\n", error, take(&a), !!sigismember(&pending, SIGUSR1));
	sigprocmask(SIG_UNBLOCK, &mask, NULL);
	signal(SIGUSR1, SIG_IGN);
	error = submit(LIO_WAIT, list, 1, NULL);
	printf("ignored: errno %d, return %ld\n", error, take(&a));
	listSignal = 0;
	error = submit(LIO_NOWAIT, list, 2, &event);
	long result = take(&a);
	usleep(20000);
	printf("partial: errno %d, return %ld, list %d\n", error, result, listSignal);
	a.aio_sigevent.sigev_signo = SIGKILL;
	printf("invalid block signal: errno %d\n", submit(LIO_NOWAIT, list, 1, &event));
	a.aio_sigevent.sigev_notify = SIGEV_NONE;
	struct aiocb held[255];
	for (int i = 0; i < 255; i++) {
		held[i] = a;
		struct aiocb *one = &held[i];
		if (submit(LIO_WAIT, &one, 1, NULL))
			return 1;
	}
	error = submit(LIO_WAIT, list + 1, 2, NULL);
	printf("one slot: errno %d, returns %ld %ld\n", error, take(&a), take(&b));
	for (int i = 0; i < 255; i++)
		take(&held[i]);
	close(fd);
	return 0;
}
