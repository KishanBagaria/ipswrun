// Check __mac_execve label validation before pathname lookup and a real
// image replacement with explicit arguments and environment.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct label { size_t len; const char *text; };

static void probe(const char *what, void *label) {
	char *empty[] = {NULL};
	errno = 0;
	int rc = syscall(380, "/no-such-mac-exec-file", empty, empty, label);
	printf("%s: %d/%d\n", what, rc, errno);
}

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "again")) {
		printf("exec: %s %s\n", argv[1], getenv("MAC_EXEC_TEST"));
		return 0;
	}
	setbuf(stdout, NULL);
	probe("none", NULL);
	probe("bad pointer", (void *)1);
	probe("zero length", &(struct label){0,""});
	probe("oversize", &(struct label){8193,"*"});
	probe("inaccessible", &(struct label){8,(void *)1});
	probe("unterminated", &(struct label){2,"abc"});
	probe("empty", &(struct label){1,""});
	probe("wildcard", &(struct label){2,"*"});
	probe("unclaimed", &(struct label){32,"missing/value"});
	probe("optional", &(struct label){32,"?missing/value"});
	char *args[] = {argv[0], "again", NULL};
	char *env[] = {"MAC_EXEC_TEST=passed", NULL};
	syscall(380, argv[0], args, env, NULL);
	perror("exec failed");
	return 1;
}
