// What the program that manages processes asks and sets of each besides its role, of a user's
// program with no entitlement for any of it: whether a process may use the GPU
// (PRIO_DARWIN_GPU, 5), its game and CarPlay modes (PRIO_DARWIN_GAME_MODE, 7, and
// PRIO_DARWIN_CARPLAY_MODE, 8), by getpriority and setpriority, and whether it may be or is frozen
// (memorystatus_control 18, 19 and 24): of itself by 0 and by its pid, of a copy of itself that
// waits, of launchd and of one that is gone.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t size);

static void result(int r, int failed) {
	printf(" %d", r);
	if (r < 0)
		printf(" %s", strerror(failed));
}

static void kind(const char *what, int which, id_t who) {
	printf("%d %s: get", which, what);
	errno = 0;
	int got = getpriority(which, who);
	result(got == -1 && errno ? -1 : got, errno);
	static const int values[] = {0, 1, 99};
	for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
		errno = 0;
		int r = setpriority(which, who, values[i]);
		printf("; set %d:", values[i]);
		result(r, errno);
	}
	printf("\n");
}

static void kinds(const char *what, id_t who) {
	kind(what, 5, who);
	kind(what, 7, who);
	kind(what, 8, who);
}

static void freezer(const char *what, pid_t pid) {
	static const uint32_t commands[] = {18, 19, 24};
	printf("memorystatus %s:", what);
	for (unsigned i = 0; i < sizeof commands / sizeof *commands; i++) {
		uint64_t buf[4] = {0};
		errno = 0;
		int r = memorystatus_control(commands[i], pid, 1, buf, sizeof buf);
		printf("%s %u", i ? ";" : "", commands[i]);
		result(r, errno);
	}
	printf("\n");
}

int main(void) {
	int go[2];
	pipe(go);
	pid_t other = fork();
	if (other == 0) {
		char byte;
		close(go[1]);
		read(go[0], &byte, 1);
		_exit(0);
	}
	close(go[0]);
	kinds("another", other);
	kinds("itself by 0", 0);
	kinds("itself by its pid", getpid());
	kinds("launchd", 1);
	freezer("another", other);
	freezer("itself", getpid());
	freezer("pid 0", 0);
	freezer("launchd", 1);
	close(go[1]);
	waitpid(other, NULL, 0);
	kinds("one that is gone", other);
	freezer("one that is gone", other);
	return 0;
}
