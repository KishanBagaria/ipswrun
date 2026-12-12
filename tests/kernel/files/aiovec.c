// Vectored asynchronous transfers, both individually and in a list.
#include <aio.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <unistd.h>

static int (*reading)(struct aiocb *), (*writing)(struct aiocb *);

static void run(const char *name, int fd, int op, off_t off, struct iovec *iov, size_t count, int list) {
	struct aiocb cb = {.aio_fildes = fd, .aio_iov = iov, .aio_iovcnt = count, .aio_offset = off, .aio_lio_opcode = op};
	struct aiocb *one = &cb;
	int r = list ? lio_listio(LIO_WAIT, &one, 1, NULL) : (op == LIO_READV ? reading : writing)(&cb);
	if (r) {
		printf("%s: refused %d\n", name, errno);
		return;
	}
	int error;
	while ((error = aio_error(&cb)) == EINPROGRESS)
		usleep(1000);
	printf("%s: error %d, returned %zd\n", name, error, aio_return(&cb));
}

int main(void) {
	reading = dlsym(RTLD_DEFAULT, "aio_readv");
	writing = dlsym(RTLD_DEFAULT, "aio_writev");
	if (!reading || !writing) {
		puts("vectored aio unavailable");
		return 0;
	}
	char path[1024];
	snprintf(path, sizeof path, "%s/aiovec.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0)
		return 1;
	int append = open(path, O_WRONLY | O_APPEND), ro = open(path, O_RDONLY);
	unlink(path);
	if (append < 0 || ro < 0 || write(fd, "01234567", 8) != 8)
		return 1;
	char x[4] = "abc", y[5] = "defg", data[32] = {0};
	struct iovec v[] = {{x, 3}, {y, 4}};
	run("write", fd, LIO_WRITEV, 1, v, 2, 0);
	run("read", fd, LIO_READV, 0, v, 2, 0);
	printf("buffers %s %s, position %lld\n", x, y, lseek(fd, 0, SEEK_CUR));
	run("list write", fd, LIO_WRITEV, 0, v, 2, 1);
	run("list short read", fd, LIO_READV, 6, v, 2, 1);
	run("append", append, LIO_WRITEV, 1, v, 2, 0);
	pread(fd, data, sizeof data, 0);
	printf("buffers %s %s, file %s, append position %lld\n", x, y, data, lseek(append, 0, SEEK_CUR));
	run("unopened", -1, LIO_READV, 0, v, 2, 0);
	run("read only", ro, LIO_WRITEV, 0, v, 2, 0);
	run("write only", append, LIO_READV, 0, v, 2, 0);
	run("negative offset", fd, LIO_READV, -1, v, 2, 0);
	run("no vectors", fd, LIO_READV, 0, v, 0, 0);
	run("null vector", fd, LIO_READV, 0, NULL, 1, 0);
	run("unreadable vector", fd, LIO_READV, 0, (void *)1, 1, 0);
	run("unreadable list vector", fd, LIO_READV, 0, (void *)1, 1, 1);
	struct iovec many[1025] = {0};
	many[0] = v[0];
	run("1024", fd, LIO_READV, 0, many, 1024, 0);
	run("1025", fd, LIO_READV, 0, many, 1025, 0);
	run("large count", fd, LIO_READV, 0, many, (1ULL << 32) + 1, 0);
	v[1] = (struct iovec){NULL, 1};
	run("bad second buffer", fd, LIO_READV, 0, v, 2, 0);
	run("bad second write buffer", fd, LIO_WRITEV, 0, v, 2, 0);
	v[1].iov_len = INT_MAX;
	run("oversized sum", fd, LIO_READV, 0, v, 2, 0);
	v[0] = (struct iovec){NULL, 1};
	run("bad buffer", fd, LIO_READV, 0, v, 1, 0);
	run("bad write buffer", fd, LIO_WRITEV, 0, v, 1, 1);
	v[0].iov_len = 0;
	run("empty buffer", fd, LIO_READV, 0, v, 1, 0);
	v[0].iov_len = (size_t)INT_MAX + 1;
	run("oversized buffer", fd, LIO_READV, 0, v, 1, 0);
	close(append);
	close(ro);
	close(fd);
	return 0;
}
