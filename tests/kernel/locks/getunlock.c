// What stands against an unlock (F_GETLK and F_OFD_GETLK asked with F_UNLCK), and against an
// open file's lock of a kind the file was not opened for.
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef F_OFD_GETLK
#define F_OFD_GETLK 92
#endif
static const char *against(int fd, int cmd, short kind, off_t start, off_t len) {
	static char out[8][96]; static int i;
	char *s = out[i++ % 8];
	struct flock l = {.l_type = kind, .l_whence = SEEK_SET, .l_start = start, .l_len = len, .l_pid = 77};
	if (fcntl(fd, cmd, &l) < 0) { snprintf(s, 96, "errno %d", errno); return s; }
	if (l.l_type == F_UNLCK) snprintf(s, 96, "nothing (start %lld, length %lld, pid %d)", l.l_start, l.l_len, l.l_pid == 77 ? 77 : l.l_pid == -1 ? -1 : 1);
	else snprintf(s, 96, "a %s lock of %lld on for %lld of %s", l.l_type == F_WRLCK ? "write" : "read", l.l_start, l.l_len, l.l_pid == -1 ? "no process" : l.l_pid == getpid() ? "its own" : "another");
	return s;
}
int main(void) {
	char path[512];
	const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	snprintf(path, sizeof path, "%s/getunlock.%d", tmp, getpid());
	int fd = open(path, O_CREAT | O_RDWR, 0644), ready[2], done[2];
	ftruncate(fd, 100);
	pipe(ready); pipe(done);
	pid_t child = fork();
	if (child == 0) {
		int mine = open(path, O_RDWR);
		struct flock r = {.l_type = F_RDLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10}, w = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 20, .l_len = 10};
		fcntl(mine, F_SETLK, &r); fcntl(mine, F_SETLK, &w);
		write(ready[1], "x", 1);
		char c; read(done[0], &c, 1);
		_exit(0);
	}
	char c; read(ready[0], &c, 1);
	int ro = open(path, O_RDONLY), wo = open(path, O_WRONLY);
	for (int i = 0; i < 2; i++) {
		int cmd = i ? F_OFD_GETLK : F_GETLK;
		const char *how = i ? "an open file's" : "a process's";
		printf("%s, against an unlock of another's read lock: %s; of its write lock: %s; of all the file: %s; of where nothing is: %s\n", how,
			against(fd, cmd, F_UNLCK, 0, 10), against(fd, cmd, F_UNLCK, 20, 10), against(fd, cmd, F_UNLCK, 0, 0), against(fd, cmd, F_UNLCK, 50, 10));
		printf("%s, by a file opened to read only: against a write of the read lock %s, of the write lock %s; a read of the write lock %s; an unlock of it %s\n", how,
			against(ro, cmd, F_WRLCK, 0, 10), against(ro, cmd, F_WRLCK, 20, 10), against(ro, cmd, F_RDLCK, 20, 10), against(ro, cmd, F_UNLCK, 20, 10));
		printf("%s, by a file opened to write only: against a read of the read lock %s, of the write lock %s; a write of the read lock %s; an unlock of the write lock %s\n", how,
			against(wo, cmd, F_RDLCK, 0, 10), against(wo, cmd, F_RDLCK, 20, 10), against(wo, cmd, F_WRLCK, 0, 10), against(wo, cmd, F_UNLCK, 20, 10));
	}
	printf("of a kind that is none: %s, %s\n", against(fd, F_GETLK, 7, 0, 10), against(fd, F_OFD_GETLK, 7, 0, 10));
	write(done[1], "x", 1);
	unlink(path);
	return 0;
}
