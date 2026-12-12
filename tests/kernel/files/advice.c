// File advice and allocation check the descriptor before the argument.
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int ask(int fd, int cmd, void *arg) {
	return fcntl(fd, cmd, arg) == -1 ? errno : 0;
}

static void advice(const char *what, int fd) {
	struct radvisory zero = {0}, first = {0, 1}, second = {1, 1}, bad = {-1, 1};
	printf("%s: empty %d first %d second %d negative %d null %d\n", what,
	       ask(fd, F_RDADVISE, &zero), ask(fd, F_RDADVISE, &first), ask(fd, F_RDADVISE, &second),
	       ask(fd, F_RDADVISE, &bad), ask(fd, F_RDADVISE, NULL));
}

static void nonfile(const char *what, int fd) {
	printf("%s: get class %d set class %d single writer %d\n", what,
	       ask(fd, 63, NULL), ask(fd, 64, (void *)3), ask(fd, 76, (void *)1));
}

static void options(const char *what, int fd) {
	fstore_t room = {.fst_posmode = F_PEOFPOSMODE, .fst_length = 4096};
	printf("%s: ahead %d nocache %d full %d barrier %d allocate %d null %d\n", what,
	       ask(fd, F_RDAHEAD, NULL), ask(fd, F_NOCACHE, (void *)1), ask(fd, F_FULLFSYNC, NULL),
	       ask(fd, F_BARRIERFSYNC, NULL), ask(fd, F_PREALLOCATE, &room), ask(fd, F_PREALLOCATE, NULL));
}

int main(void) {
	char path[1024], name[32];
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	snprintf(path, sizeof path, "%s/advice.XXXXXX", tmp);
	int fd = mkstemp(path);
	if (fd < 0)
		return 1;
	int ro = open(path, O_RDONLY), dir = open(tmp, O_RDONLY), q = kqueue(), ends[2];
	if (pipe(ends) || ro < 0 || dir < 0 || q < 0)
		return 1;
	unlink(path);
	int dev = open("/dev/null", O_RDWR);
	advice("null device", dev);
	options("null device", dev);
	close(dev);
	advice("empty", fd);
	if (write(fd, "x", 1) != 1)
		return 1;
	advice("one byte", fd);
	advice("directory", dir);
	advice("pipe", ends[0]);
	advice("queue", q);
	options("read only", ro);
	options("pipe", ends[1]);
	options("queue", q);
	nonfile("queue", q);
	snprintf(name, sizeof name, "/advice.%d", getpid());
	int shm = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
	if (shm < 0)
		return 1;
	shm_unlink(name);
	advice("shared memory", shm);
	options("shared memory", shm);
	nonfile("shared memory", shm);
	char byte;
	struct aiocb c = {.aio_fildes = shm, .aio_buf = &byte, .aio_nbytes = 1};
	int r = aio_read(&c);
	printf("shared memory: read %d", r < 0 ? errno : 0);
	r = aio_write(&c);
	printf(" write %d", r < 0 ? errno : 0);
	r = aio_fsync(O_SYNC, &c);
	printf(" sync %d", r < 0 ? errno : 0);
	r = aio_cancel(shm, NULL);
	printf(" cancel %d\n", r < 0 ? errno : 0);
	close(shm);
	close(ends[0]);
	close(ends[1]);
	close(q);
	close(dir);
	close(ro);
	close(fd);
	return 0;
}
