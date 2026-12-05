// setlogin, by which root names the session a process is in, and getlogin, which says the
// name: run as root, in a session of the program's own so that the one it was started in is
// left as it was. A user is refused (see userlogin.c, which is this, run as a user). It
// prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int __getlogin(char *, unsigned);
static const char *is(void) {
	static char b[300];
	memset(b, 'Z', sizeof b);
	if (__getlogin(b, 255)) return strerror(errno);
	static char out[64];
	size_t n = strnlen(b, 255);
	if (n > 20) snprintf(out, sizeof out, "%zu letters, the first %c and the last %c", n, b[0], b[n - 1]);
	else snprintf(out, sizeof out, "\"%.20s\"", b);
	return out;
}
static void set(const char *what, const char *name) {
	errno = 0;
	int r = setlogin(name);
	printf("%s: %s, and it is then %s\n", what, r ? strerror(errno) : "done", is());
}
int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (geteuid()) { // what the name is then is the session's the program was started in, and is not said
		printf("a user sets it: %s", setlogin("other") ? strerror(errno) : "done");
		printf("; to nothing: %s", setlogin("") ? strerror(errno) : "done");
		printf("; from nowhere: %s\n", setlogin((char *)8) ? strerror(errno) : "done");
		return 0;
	}
	pid_t child = fork();
	if (!child) {
		printf("a session of its own: %d\n", setsid() == getpid());
		set("set", "other");
		char many[300];
		memset(many, 'a', sizeof many);
		many[253] = 'y', many[254] = 0;
		set("to 254 letters", many);
		many[253] = 'a', many[254] = 'z', many[255] = 0;
		set("to 255", many);
		set("to a short one again", "short");
		set("from nowhere", (char *)8);
		set("to nothing", "");
		set("and back", "back");
		pid_t grand = fork();
		if (!grand) {
			printf("a copy of the process says %s\n", is());
			set("and sets it", "copy");
			_exit(0);
		}
		waitpid(grand, 0, 0);
		printf("after which its parent says %s\n", is());
		_exit(0);
	}
	waitpid(child, 0, 0);
	return 0;
}
