// FIFO open establishes the endpoint before trying O_SHLOCK/O_EXLOCK.
// A failed lock must release both its descriptor and its end of the pipe.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int attempt(int flags) {
	int fd = open("fifo", flags, 0600);
	if (fd < 0) return errno;
	close(fd);
	return 0;
}

static int nextfd(void) {
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0) exit(2);
	close(fd);
	return fd;
}

static void paired(int reader) {
	pid_t child = fork();
	if (child < 0) exit(3);
	if (!child) {
		int first = nextfd();
		int err = attempt(reader ? O_RDONLY | O_SHLOCK : O_WRONLY | O_EXLOCK);
		_exit(first == nextfd() ? err : 255);
	}
	usleep(50000);
	int status;
	if (waitpid(child, &status, WNOHANG) != 0) exit(4);
	int peer = -1;
	for (int i = 0; i < 100 && peer < 0; i++) {
		peer = open("fifo", O_NONBLOCK | (reader ? O_WRONLY : O_RDONLY));
		if (peer < 0) usleep(1000);
	}
	if (peer < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) exit(5);
	close(peer);
	printf("waiting %s %d no reader %d\n", reader ? "reader" : "writer", WEXITSTATUS(status),
	       attempt(O_WRONLY | O_NONBLOCK));
}

int main(void) {
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/fifolock.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600)) return 1;
	int first = nextfd();
	printf("alone writer %d reader %d\n", attempt(O_WRONLY | O_NONBLOCK | O_EXLOCK),
	       attempt(O_RDONLY | O_NONBLOCK | O_SHLOCK));
	printf("both ends shared %d exclusive %d both locks %d truncate %d create %d\n",
	       attempt(O_RDWR | O_SHLOCK), attempt(O_RDWR | O_EXLOCK),
	       attempt(O_RDWR | O_SHLOCK | O_EXLOCK), attempt(O_RDWR | O_EXLOCK | O_TRUNC),
	       attempt(O_RDWR | O_CREAT | O_EXCL | O_EXLOCK));
	int fd = open("fifo", O_RDWR);
	if (fd < 0) return 2;
	printf("connected writer %d reader %d flock %d\n", attempt(O_WRONLY | O_SHLOCK),
	       attempt(O_RDONLY | O_EXLOCK), flock(fd, LOCK_EX | LOCK_NB) ? errno : 0);
	close(fd);
	printf("slot reusable %d no reader %d\n", first == nextfd(), attempt(O_WRONLY | O_NONBLOCK));
	paired(1);
	paired(0);
	return unlink("fifo") || chdir("/") || rmdir(dir);
}
