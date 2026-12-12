// Can an aiocb be reused after a notification that nobody collected?
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

static void readback(struct aiocb *cb) {
	for (int i = 0; i < 100 && aio_error(cb) == EINPROGRESS; i++)
		usleep(1000);
	errno = 0;
	int e = aio_error(cb);
	printf(" error %d/%d", e, errno);
	errno = 0;
	long r = aio_return(cb);
	printf(" return %ld/%d", r, errno);
}

enum {EMPTY = -1, NONE, QUEUE, FILE_FD, CLOSED_FD};
enum {KEEP, CLOSE, DELETE, PLAIN_DELETE, WRONG_UDATA};

static int target(int which, int kq, int fd, int bad) {
	return which == QUEUE ? kq : which == FILE_FD ? fd : bad;
}

static void probe(int fd, const char *label, int mode, int block, int group, int action) {
	static struct aiocb requests[20];
	static char bytes[20];
	static int count;
	int kq = kqueue();
	int bad = dup(fd);
	close(bad);
	struct aiocb *cb = &requests[count];
	*cb = (struct aiocb){.aio_fildes = fd, .aio_buf = &bytes[count++], .aio_nbytes = 1, .aio_lio_opcode = LIO_READ};
	struct sigevent tell = {.sigev_notify = SIGEV_KEVENT, .sigev_signo = kq, .sigev_value.sival_ptr = (void *)17};
	if (block > 0) {
		tell.sigev_signo = target(block, kq, fd, bad);
		cb->aio_sigevent = tell;
	}
	if (group) tell.sigev_signo = target(group, kq, fd, bad);
	struct aiocb *one = block == EMPTY ? NULL : cb;
	errno = 0;
	int r = mode ? lio_listio(mode, &one, 1, group ? &tell : NULL) : aio_read(cb);
	printf("%s %d/%d", label, r, errno);
	if (!r && one) {
		if (action != KEEP) {
			for (int i = 0; i < 100 && aio_error(cb) == EINPROGRESS; i++)
				usleep(1000);
			if (action == CLOSE) {
				close(kq);
				kq = -1;
			} else {
				struct kevent64_s del = {.ident = (uintptr_t)cb, .filter = group ? EVFILT_LIO : EVFILT_AIO,
				    .flags = EV_DELETE | (action == PLAIN_DELETE ? 0 : 0x100), .udata = action == WRONG_UDATA ? 18 : 17};
				errno = 0;
				int d = kevent64(kq, &del, 1, NULL, 0, 0, NULL);
				printf(" delete %d/%d", d, errno);
			}
		}
		readback(cb);
		if (kq >= 0) close(kq);
		kq = -1;
		cb->aio_sigevent = (struct sigevent){0};
		errno = 0;
		r = aio_read(cb);
		printf(" reuse %d/%d", r, errno);
		if (!r) readback(cb);
	}
	if (kq >= 0) close(kq);
	puts("");
}

int main(void) {
	char path[1024];
	snprintf(path, sizeof path, "%s/aioreap.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0) return 1;
	unlink(path);
	if (write(fd, "a", 1) != 1) return 2;
	probe(fd, "close", 0, QUEUE, NONE, CLOSE);
	probe(fd, "delete", 0, QUEUE, NONE, DELETE);
	probe(fd, "wrong udata", 0, QUEUE, NONE, WRONG_UDATA);
	probe(fd, "delete list", LIO_NOWAIT, NONE, QUEUE, DELETE);
	probe(fd, "plain delete list", LIO_NOWAIT, NONE, QUEUE, PLAIN_DELETE);
	probe(fd, "plain delete", 0, QUEUE, NONE, PLAIN_DELETE);
	probe(fd, "wait queue", LIO_WAIT, QUEUE, NONE, KEEP);
	probe(fd, "wait block file", LIO_WAIT, FILE_FD, NONE, KEEP);
	probe(fd, "wait block closed", LIO_WAIT, CLOSED_FD, NONE, KEEP);
	probe(fd, "wait list file", LIO_WAIT, NONE, FILE_FD, KEEP);
	probe(fd, "wait list closed", LIO_WAIT, NONE, CLOSED_FD, KEEP);
	probe(fd, "empty wait", LIO_WAIT, EMPTY, FILE_FD, KEEP);
	probe(fd, "empty nowait", LIO_NOWAIT, EMPTY, CLOSED_FD, KEEP);
	probe(fd, "nowait block file", LIO_NOWAIT, FILE_FD, NONE, KEEP);
	probe(fd, "nowait list closed", LIO_NOWAIT, NONE, CLOSED_FD, KEEP);
	close(fd);
	return 0;
}
