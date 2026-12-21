// sandboxnote: Sandbox 3 (sandbox_note), what a process notes of itself for what its sandbox
// reports: in no sandbox and in one, of a text, of none, of what cannot be read and of a text too
// long, and as libsandbox calls it.
#include <errno.h>
#include <sandbox.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

int __mac_syscall(const char *policy, int call, void *arg);
int sandbox_note(const char *note);

static void noted(const char *what, void *arg) {
	errno = 0;
	int r = __mac_syscall("Sandbox", 3, arg);
	printf("%s: %d errno %d\n", what, r, r ? errno : 0);
}

static void sized(size_t n, char *buf) {
	memset(buf, 'a', n);
	buf[n] = 0;
	const char *text = buf;
	char what[64];
	snprintf(what, sizeof what, "%zu bytes", n);
	noted(what, &text);
}

int main(void) {
	size_t pg = getpagesize();
	const char *text = "noted", *empty = "", *none = NULL, *bad = (const char *)8;
	char *buf = malloc(5000);
	for (int sandboxed = 0; sandboxed < 2; sandboxed++) {
		// A text that runs into memory there is none of, and one that does not end in a page.
		char *two = mmap(0, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
		munmap(two + pg, pg);
		memset(two, 'b', pg);
		const char *runs = two + pg - 10, *long_ = two;
		printf("%s\n", sandboxed ? "in a sandbox" : "in none");
		noted("a text", &text);
		noted("an empty text", &empty);
		noted("no text", &none);
		noted("nothing given", NULL);
		noted("a text that cannot be read", &bad);
		noted("a text that runs into no memory", &runs);
		noted("a page that does not end", &long_);
		sized(1023, buf);
		sized(1024, buf);
		sized(4096, buf);
		noted("a text again", &text);
		errno = 0;
		int r = sandbox_note("by libsandbox");
		printf("sandbox_note: %d errno %d\n", r, r ? errno : 0);
		if (!sandboxed) {
			char *error = NULL;
			printf("profile put on: %d\n", sandbox_init("(version 1)(allow default)", 0, &error));
		}
	}
	return 0;
}
