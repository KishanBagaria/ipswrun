/*
 * ipswrun --device iPhone15,2 --root --on-demand com.apple.system.notification_center \
 *   --on-demand com.apple.FileIndexer --daemon 'survey.post=tests/survey/fileindexer.c --guest-only' \
 *   --trace-kind launchd,mach,xpc,proc --timeout 30 24B156 tests/survey/lookup.c --guest-only com.apple.FileIndexer
 *
 * Follow each registration's token (last word of message 1026) in the trace.
 * On iOS 27.2.1, notifyd sends that ID, fileindexerd receives it and cancels
 * the token (1016), and notifyd receives the cancellation. The posts leave
 * setup and keybag state alone. Both setup checks print 1 on a fresh volume.
 */
#include <dlfcn.h>
#include <notify.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2 || strcmp(argv[1], "--guest-only")) return 2;
	void *lib = dlopen("/System/Library/PrivateFrameworks/SetupAssistant.framework/SetupAssistant", RTLD_NOW);
	if (!lib) return 3;
	_Bool (*needsSetup)(void) = dlsym(lib, "BYSetupAssistantNeedsToRun");
	if (!needsSetup) return 4;

	// Let the release's daemon register before posting. A post made too
	// early has no receiver, even if notify_post itself reports success.
	sleep(5);
	fprintf(stderr, "survey: setup needed before posts %d\n", needsSetup());
	if (notify_post("com.apple.mobile.keybagd.first_unlock") != NOTIFY_STATUS_OK) return 5;
	sleep(2);
	if (notify_post("com.apple.purplebuddy.setupdone") != NOTIFY_STATUS_OK) return 6;
	sleep(3);
	fprintf(stderr, "survey: setup needed after posts %d\n", needsSetup());
	return 0;
}
