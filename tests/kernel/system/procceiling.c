// Process ceilings from the kernel, and a tighter limit imposed only
// on this probe. Do not create enough processes to exhaust a real limit.
#include <TargetConditionals.h>
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int ceiling(int key, const char *name) {
	int mib[] = {CTL_KERN, key};
	int number = 0, named = 0;
	size_t n = sizeof number;
	int r = sysctl(mib, 2, &number, &n, NULL, 0);
	printf("%s %d size %zu", name, r, n);
	n = sizeof named;
	r = sysctlbyname(name, &named, &n, NULL, 0);
	printf(" by name %d same %d\n", r, number == named && number > 0);
	return number;
}

int main(int argc, char **argv) {
	if (argc > 1) return 0;
	int all = ceiling(KERN_MAXPROC, "kern.maxproc");
	int user = ceiling(KERN_MAXPROCPERUID, "kern.maxprocperuid");
	struct rlimit l;
	if (getrlimit(RLIMIT_NPROC, &l)) return 1;
	printf("limits soft %d hard %d\n", l.rlim_cur == user, l.rlim_max == all);
	l.rlim_cur = l.rlim_max;
	if (setrlimit(RLIMIT_NPROC, &l) || getrlimit(RLIMIT_NPROC, &l)) return 2;
	printf("clamped soft %d hard %d\n", l.rlim_cur == user, l.rlim_max == user);
	l.rlim_cur = 1;
	if (setrlimit(RLIMIT_NPROC, &l)) return 3;
	pid_t child;
	char *args[] = {argv[0], "child", NULL};
	int r = posix_spawn(&child, argv[0], NULL, NULL, args, NULL);
	printf("spawn %d\n", r);
	if (!r) waitpid(child, NULL, 0);
#if TARGET_OS_OSX
	child = fork();
	if (!child) _exit(0);
	printf("fork %d\n", child == -1 ? errno : 0);
	if (child > 0) waitpid(child, NULL, 0);
#endif
	return 0;
}
