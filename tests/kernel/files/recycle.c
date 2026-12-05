// What fcntl says to a request that a file's place in the kernel's memory be given up (F_RECYCLE,
// 84), which is for programs that handle dataless files: not permitted, whatever is open and
// whatever is asked. It prints the same natively on a Mac, as a user and as root, as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void ask(const char *what, int fd, long arg) {
	errno = 0; int r = fcntl(fd, 84, arg); printf("%s, argument %ld: %d (errno %d)\n", what, arg, r, r < 0 ? errno : 0);
}
int main(void) {
	char path[1024]; snprintf(path, sizeof path, "%s/f84.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp"); int f = mkstemp(path);
	write(f, "abc", 3);
	ask("a file open to write", f, 0); ask("a file open to write", f, 1); ask("a file open to write", f, -1);
	int r = open(path, O_RDONLY); ask("a file open to read", r, 0);
	int d = open("/tmp", O_RDONLY); ask("a directory", d, 0);
	int sys = open("/usr/lib/dyld", O_RDONLY); ask("a file of the system's", sys, 0);
	int p[2]; pipe(p); ask("a pipe", p[0], 0);
	int s = socket(AF_UNIX, SOCK_STREAM, 0); ask("a socket", s, 0);
	int n = open("/dev/null", O_RDWR); ask("the null device", n, 0);
	ask("no descriptor", 99, 0);
	char b[4] = ""; lseek(f, 0, SEEK_SET); printf("the file then reads %zd\n", read(f, b, 3));
	unlink(path);
	return 0;
}
