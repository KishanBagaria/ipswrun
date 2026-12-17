// A thread of root's that has taken another user's place (settid, which libpthread calls
// pthread_setugid_np) starting a program, by posix_spawn, by fork alone and by fork and exec:
// whom the new process is, really, in effect and as saved, in which groups, and whether it is
// said to have changed whom it is; and whom the thread and the process that started it are
// after (not their saved ids and groups: what its own process may be asked of by the thread is
// another matter, and root's groups are whatever started it). Run as root.
#include <errno.h>
#include <libproc.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define NONE (~0u - 100)
extern char **environ;
static void who(const char *what, int whole) {
	gid_t g[32]; uid_t tu = 9999; gid_t tg = 9999;
	errno = 0; int t = syscall(SYS_gettid, &tu, &tg); int te = errno;
	int n = getgroups(32, g);
	struct proc_bsdinfo b; memset(&b, 0, sizeof b);
	int r = whole ? proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &b, sizeof b) : 0;
	printf("%s: uid %d, effective %d, saved %d, gid %d, effective %d, saved %d, issetugid %d, gettid %d errno %d",
		what, getuid(), geteuid(), r == sizeof b ? (int)b.pbi_svuid : -1, getgid(), getegid(), r == sizeof b ? (int)b.pbi_svgid : -1, issetugid(), t, te);
	if (t == 0) printf(" (%d, %d)", (int)tu, (int)tg);
	if (whole) {
		printf(", groups");
		for (int i = 0; i < n; i++) printf(" %d", (int)g[i]);
	}
	printf("\n");
	fflush(stdout);
}
static void child(const char *self, const char *how) {
	char *args[] = {(char *)self, "child", (char *)how, 0};
	pid_t pid = 0;
	int r = posix_spawn(&pid, self, 0, 0, args, environ);
	printf("%s: %d\n", how, r); fflush(stdout);
	int status = 0;
	if (r == 0) waitpid(pid, &status, 0);
}
int main(int argc, char **argv) {
	if (argc == 3 && strcmp(argv[1], "child") == 0) {
		who(argv[2], 1);
		return 0;
	}
	errno = 0; int r = syscall(SYS_settid, 24, 24); printf("taking (24, 24): %d errno %d\n", r, errno);
	child(argv[0], "a program it starts by posix_spawn");
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) { who("the process it forks", 1); _exit(0); }
	printf("fork: %s\n", pid > 0 ? "a child" : strerror(errno)); fflush(stdout);
	int status; if (pid > 0) waitpid(pid, &status, 0);
	pid = fork();
	if (pid == 0) { char *args[] = {argv[0], "child", "a program the process it forks runs", 0}; execve(argv[0], args, environ); _exit(1); }
	if (pid > 0) waitpid(pid, &status, 0);
	who("the thread then", 0);
	errno = 0; r = syscall(SYS_settid, NONE, NONE); printf("back to its own: %d errno %d\n", r, errno);
	who("the process then", 0);
	return 0;
}
