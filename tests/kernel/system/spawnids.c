// spawnids: a child started to act as who its parent really is (POSIX_SPAWN_RESETIDS), which
// spindump asks, by a parent that acts as itself: the child is who the parent is, with the
// flag and without. With it the child is of its own group alone, which a parent of more groups
// shows: here the parent says how many it is of, and the child whether it is of one.
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
	gid_t groups[64];
	int n = getgroups(64, groups);
	if (argc > 1) {
		printf("%s: the parent's user %d, group %d; acts as its own user %d, group %d; of one group alone %d or of its parent's %d, the first its own %d\n", argv[1], getuid() == (uid_t)atoi(argv[2]), getgid() == (gid_t)atoi(argv[3]), getuid() == geteuid(), getgid() == getegid(), n == 1, n == atoi(argv[4]), n > 0 && groups[0] == getgid());
		return 0;
	}
	char uid[16], gid[16], many[16];
	snprintf(uid, sizeof uid, "%d", getuid()), snprintf(gid, sizeof gid, "%d", getgid()), snprintf(many, sizeof many, "%d", n);
	printf("the parent is of more groups than one: %d\n", n > 1);
	for (int with = 0; with < 2; with++) {
		posix_spawnattr_t attr;
		posix_spawnattr_init(&attr);
		posix_spawnattr_setflags(&attr, with ? POSIX_SPAWN_RESETIDS : 0);
		pid_t pid;
		char *args[] = {argv[0], with ? "with the flag" : "without", uid, gid, many, 0};
		fflush(stdout);
		int r = posix_spawn(&pid, argv[0], 0, &attr, args, environ), status = -1;
		if (r) printf("posix_spawn: %s\n", strerror(r));
		else waitpid(pid, &status, 0);
		printf("ended %d\n", status);
	}
	return 0;
}
