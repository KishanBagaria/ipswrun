// Which queue receives each asynchronous completion, and what remains to reap?
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

static void check(int fd, const char *label, int mode, int block, int group, int fault) {
	int kq = kqueue();
	char buf[4];
	static struct aiocb requests[16];
	static int count;
	struct aiocb *cb = &requests[count++];
	*cb = (struct aiocb){.aio_fildes = fd, .aio_buf = fault ? (void *)1 : buf, .aio_nbytes = sizeof buf, .aio_lio_opcode = LIO_READ};
	struct sigevent tell = {.sigev_notify = SIGEV_KEVENT, .sigev_signo = kq, .sigev_value.sival_ptr = (void *)42};
	if (block) {
		cb->aio_sigevent = tell;
		cb->aio_sigevent.sigev_value.sival_ptr = (void *)17;
	}
	struct aiocb *one = cb;
	int r = mode ? lio_listio(mode, &one, 1, group ? &tell : NULL) : aio_read(cb);
	if (r) {
		printf("%s: refused %d\n", label, errno);
		close(kq);
		return;
	}
	struct kevent64_s ev = {0};
	struct timespec timeout = {.tv_nsec = 100000000};
	int n = kevent64(kq, NULL, 0, &ev, 1, 0, &timeout);
	printf("%s: events %d", label, n);
	if (n == 1)
		printf(", ident %d filter %d flags %#x fflags %#x data %lld udata %llu ext %llu %llu",
		       ev.ident == (uintptr_t)cb, ev.filter, ev.flags, ev.fflags, ev.data, ev.udata, ev.ext[0], ev.ext[1]);
	else if (n < 0)
		printf(", errno %d", errno);
	errno = 0;
	int error = aio_error(cb);
	printf(", aio_error %d errno %d\n", error, errno);
	if (error >= 0 && error != EINPROGRESS) {
		errno = 0;
		long ret = aio_return(cb);
		printf("aio_return %ld errno %d\n", ret, errno);
	}
	close(kq);
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/aiokq.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0)
		return 1;
	unlink(path);
	if (write(fd, "abc", 3) != 3)
		return 1;
	check(fd, "read", 0, 1, 0, 0);
	check(fd, "bad buffer", 0, 1, 0, 1);
	check(fd, "nowait block", LIO_NOWAIT, 1, 0, 0);
	check(fd, "nowait list", LIO_NOWAIT, 0, 1, 0);
	check(fd, "nowait both", LIO_NOWAIT, 1, 1, 0);
	check(fd, "wait block", LIO_WAIT, 1, 0, 0);
	check(fd, "wait list", LIO_WAIT, 0, 1, 0);
	close(fd);
	return 0;
}
