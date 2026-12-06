// The sandbox's query of a process (Sandbox 4) that has ended: it is none, as measured on macOS 27.2.1.
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <signal.h>
#include <sys/wait.h>
int __mac_syscall(const char *, int, void *);
static void q(const char *what, pid_t pid, uint64_t kind, uint64_t how) {
	char c[1024]; c[0] = 0; uint64_t w[5] = {pid, kind, (uint64_t)c, 0x400, how};
	errno = 0; int r = __mac_syscall("Sandbox", 4, w);
	printf("%s, version %llu, exactly %llu: %d errno %d\n", what, kind, how, r, r ? errno : 0);
}
int main(void) {
	pid_t k = fork(); if (k == 0) _exit(0);
	usleep(200000);
	for (int kind = 0; kind < 2; kind++) for (int how = 0; how < 2; how++) q("a child that has ended and was not waited for", k, kind, how);
	waitpid(k, NULL, 0);
	for (int kind = 0; kind < 2; kind++) for (int how = 0; how < 2; how++) q("the same once waited for", k, kind, how);
	k = fork(); if (k == 0) { pause(); _exit(0); }
	usleep(100000);
	q("a child that waits", k, 1, 0); q("a child that waits", k, 1, 1);
	kill(k, SIGKILL); waitpid(k, NULL, 0);
	return 0;
}
