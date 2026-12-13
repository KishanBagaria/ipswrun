/*
 * Guest for fileindexer.py. Only the release's notifyd receives the posts.
 * They leave setup preferences and keybag state alone. Both setup checks
 * print 1 on a fresh iOS 27.2.1 volume.
 */
#include <dlfcn.h>
#include <notify.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// Wait for the observer to see registration or cancellation. A blocking
// host read before input is ready would hold up the other guests.
static int step(char expected) {
	struct pollfd fd = {STDIN_FILENO, POLLIN, 0};
	char c;
	return poll(&fd, 1, -1) == 1 && read(fd.fd, &c, 1) == 1 && c == expected;
}

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 2;
	void *lib = dlopen("/System/Library/PrivateFrameworks/SetupAssistant.framework/SetupAssistant", RTLD_NOW);
	if (!lib) return 3;
	_Bool (*needsSetup)(void) = dlsym(lib, "BYSetupAssistantNeedsToRun");
	if (!needsSetup) return 4;

	if (!step('1')) return 5;
	fprintf(stderr, "survey: setup needed before posts %d\n", needsSetup());
	if (notify_post("com.apple.mobile.keybagd.first_unlock") != NOTIFY_STATUS_OK) return 6;
	if (!step('2')) return 7;
	if (notify_post("com.apple.purplebuddy.setupdone") != NOTIFY_STATUS_OK) return 8;
	if (!step('3')) return 9;
	fprintf(stderr, "survey: setup needed after posts %d\n", needsSetup());
	return 0;
}
