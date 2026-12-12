// Descriptor exhaustion after dyld has mapped the shared cache. Launch a
// second copy with a small inherited limit, too.
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char *cache(void) {
	const char *paths[] = {
		"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
		"/System/Volumes/Preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
		"/System/Library/dyld/dyld_shared_cache_arm64e",
		"/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
	};
	for (int i = 0; i < sizeof paths / sizeof paths[0]; i++) {
		int fd = open(paths[i], O_RDONLY);
		if (fd >= 0) {
			close(fd);
			return paths[i];
		}
	}
	return NULL;
}

static int error(int fd) {
	if (fd < 0) return errno;
	close(fd);
	return 0;
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	struct rlimit original;
	if (getrlimit(RLIMIT_NOFILE, &original)) return 1;
	const char *path = cache();
	if (!path) return 2;
	if (argc > 1) {
		printf("child inherited %llu cache open ok\n", original.rlim_cur);
		return 0;
	}
	struct rlimit limit = original;
	int keep = open(path, O_RDONLY);
	if (keep < 0) return 3;
	int cap, byname, mib[] = {CTL_KERN, KERN_MAXFILESPERPROC};
	size_t len = sizeof cap;
	if (sysctl(mib, 2, &cap, &len, NULL, 0) || len != sizeof cap ||
	    sysctlbyname("kern.maxfilesperproc", &byname, &len, NULL, 0)) return 10;
	int fmt[] = {0, 4, CTL_KERN, KERN_MAXFILESPERPROC};
	struct { unsigned kind; char format[16]; } type = {0};
	len = sizeof type;
	if (sysctl(fmt, 4, &type, &len, NULL, 0)) return 11;
	printf("ceiling agrees %d format %x/%s\n", cap == byname, type.kind, type.format);
	limit.rlim_cur = (rlim_t)cap + 1;
	struct rlimit seen;
	if (setrlimit(RLIMIT_NOFILE, &limit) || getrlimit(RLIMIT_NOFILE, &seen)) return 12;
	printf("above ceiling kept %d table capped %d fcntl %d\n",
	       seen.rlim_cur == limit.rlim_cur, getdtablesize() == cap, error(fcntl(keep, F_DUPFD, cap)));
	limit.rlim_cur = 0;
	if (setrlimit(RLIMIT_NOFILE, &limit)) return 4;
	char byte;
	printf("zero table %d existing read %zd\n", getdtablesize(), pread(keep, &byte, 1, 0));
	printf("open cache %d device %d missing %d\n", error(open(path, O_RDONLY)),
	       error(open("/dev/null", O_RDONLY)), error(open("/not-a-file", O_RDONLY)));
	printf("dup %d bad %d fcntl %d dup2 %d\n", error(dup(keep)), error(dup(-1)),
	       error(fcntl(keep, F_DUPFD, 0)), error(dup2(keep, keep)));
	limit.rlim_cur = keep + 1;
	if (setrlimit(RLIMIT_NOFILE, &limit)) return 5;
	printf("full cache %d dup %d\n", error(open(path, O_RDONLY)), error(dup(keep)));
	close(keep);
	int n = open(path, O_RDONLY);
	printf("cache used last slot %d next dup %d\n", n == keep, error(dup(n)));
	close(n);
	limit.rlim_cur = 20;
	if (setrlimit(RLIMIT_NOFILE, &limit)) return 6;
	char self[1024];
	uint32_t size = sizeof self;
	if (_NSGetExecutablePath(self, &size)) return 7;
	pid_t child;
	char *args[] = {self, "child", NULL};
	if (posix_spawn(&child, self, NULL, NULL, args, environ)) return 8;
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 9;
	posix_spawn_file_actions_t actions;
	if (posix_spawn_file_actions_init(&actions) ||
	    posix_spawn_file_actions_addopen(&actions, 0, path, O_RDONLY, 0)) return 13;
	limit.rlim_cur = 3;
	if (setrlimit(RLIMIT_NOFILE, &limit)) return 14;
	int rc = posix_spawn(&child, self, &actions, NULL, args, environ);
	printf("spawn cache open %d\n", rc);
	if (!rc) waitpid(child, NULL, 0);
	posix_spawn_file_actions_destroy(&actions);
	return setrlimit(RLIMIT_NOFILE, &original) != 0;
}
