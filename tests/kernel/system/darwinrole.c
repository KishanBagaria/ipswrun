// The role a process has before the user (getpriority and setpriority of PRIO_DARWIN_ROLE, which
// the program that manages processes sets of each app it takes up): of a process that is no
// app, of one started as an app and of what such a one starts in turn, of every role and of
// what is none, and of processes that are another's or are not there.
//
//   ipswrun latest tests/kernel/system/darwinrole.c
#include <errno.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

// <spawn_private.h>, <sys/resource_private.h>: no SDK has them.
int posix_spawnattr_setprocesstype_np(posix_spawnattr_t *, const int);
#define PRIO_DARWIN_ROLE 6

extern char **environ;
static char self[4096];

static void get(const char *what, int who) {
	errno = 0;
	int r = getpriority(PRIO_DARWIN_ROLE, who);
	if (r == -1 && errno) {
		printf("the role of %s is not said: %s\n", what, strerror(errno));
	} else {
		printf("the role of %s: %d\n", what, r);
	}
}

static void set(const char *what, int who, int role) {
	errno = 0;
	int r = setpriority(PRIO_DARWIN_ROLE, who, role);
	printf("the role of %s to %d: %d, %s\n", what, role, r, r ? strerror(errno) : "set");
}

// started runs this program again as a kind of process (0 is none said) and waits for it.
static void started(const char *as, int kind) {
	fflush(stdout);
	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	int r = kind ? posix_spawnattr_setprocesstype_np(&attr, kind) : 0;
	if (r) {
		printf("the kind %#x is not one to start as: %s\n", kind, strerror(r));
		return;
	}
	pid_t pid;
	char *argv[] = {self, (char *)as, NULL};
	r = posix_spawn(&pid, self, NULL, &attr, argv, environ);
	if (r) {
		printf("not started as %s: %s\n", as, strerror(r));
		return;
	}
	int status;
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		printf("what was started as %s ended %#x\n", as, status);
	}
}

int main(int argc, char **argv) {
	uint32_t size = sizeof self;
	_NSGetExecutablePath(self, &size);
	const char *as = argc > 1 ? argv[1] : "";
	if (!strcmp(as, "")) {
		printf("a process that is no app:\n");
		get("itself", 0);
		get("itself by its number", getpid());
		set("itself", 0, 1);
		set("itself", 0, 99);
		get("itself", 0);
		get("the first process", 1);
		set("the first process", 1, 1);
		get("one there is not", 99999999);
		set("one there is not", 99999999, 1);
		set("one there is not", 99999999, 99);
		started("an app", 0x100);
		started("an app with no face", 0x200);
		started("a daemon", 0x300);
		started("a daemon before the user", 0x400);
		started("a daemon behind", 0x500);
		started("a daemon that adapts", 0x600);
		return 0;
	}
	if (!strcmp(as, "an app's own")) {
		printf("what an app started, saying no kind:\n");
		get("itself", 0);
		set("itself", 0, 2);
		get("itself", 0);
		return 0;
	}
	if (!strcmp(as, "held")) {
		char c;
		read(0, &c, 1);
		get("an app another set the role of, as itself says", 0);
		return 0;
	}
	printf("%s:\n", as);
	get("itself", 0);
	if (strncmp(as, "an app", 6)) {
		set("itself", 0, 99);
		set("itself", 0, 1);
		get("itself", 0);
		return 0;
	}
	static const int roles[] = {1, 2, 3, 4, 5, 6, 7, 8, -1, 0x7fffffff, 0, 3};
	for (size_t i = 0; i < sizeof roles / sizeof *roles; i++) {
		set("itself", 0, roles[i]);
		get("itself", 0);
	}
	if (strcmp(as, "an app")) {
		// What it becomes (execve), its role 3 as it does.
		fflush(stdout);
		char *again[] = {self, "what an app with no face became", NULL};
		execv(self, again);
		return 1;
	}
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		get("its copy, as the copy says", 0);
		set("its copy", 0, 4);
		get("its copy", 0);
		fflush(stdout);
		_exit(0);
	}
	waitpid(child, NULL, 0);
	get("itself, its copy gone", 0);
	started("an app's own", 0);
	get("itself", 0);
	// Another app, held at its input while this one sets its role.
	int held[2];
	pipe(held);
	fflush(stdout);
	posix_spawn_file_actions_t actions;
	posix_spawn_file_actions_init(&actions);
	posix_spawn_file_actions_adddup2(&actions, held[0], 0);
	posix_spawn_file_actions_addclose(&actions, held[1]);
	posix_spawnattr_t attr;
	posix_spawnattr_init(&attr);
	posix_spawnattr_setprocesstype_np(&attr, 0x100);
	char *args[] = {self, "held", NULL};
	pid_t other;
	int r = posix_spawn(&other, self, &actions, &attr, args, environ);
	if (r) {
		printf("no other app: %s\n", strerror(r));
		return 1;
	}
	close(held[0]);
	get("another app of the user's", other);
	set("another app of the user's", other, 7);
	get("another app of the user's", other);
	get("itself", 0);
	fflush(stdout);
	close(held[1]);
	waitpid(other, NULL, 0);
	return 0;
}
