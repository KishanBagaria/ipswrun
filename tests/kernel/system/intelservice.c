// An Application service bundle of a framework's whose program is for another processor alone
// (AudioToolbox's CarbonComponentScannerXPC, which is Intel's), on a Mac without Rosetta: launchd
// cannot start it, loses the message it was to be started for, and keeps what is sent later.
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdio.h>
#include <xpc/xpc.h>

static const char *kind(xpc_object_t said) {
	return said == XPC_ERROR_CONNECTION_INTERRUPTED ? "interrupted" : said == XPC_ERROR_CONNECTION_INVALID ? "invalid" : "a message";
}

int main(void) {
	if (!dlopen("/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox", RTLD_NOW)) {
		printf("no AudioToolbox: %s\n", dlerror());
		return 1;
	}
	dispatch_queue_t queue = dispatch_queue_create("intelservice", NULL);
	xpc_connection_t c = xpc_connection_create("com.apple.audio.CarbonComponentScanner.x86-64", queue);
	xpc_connection_set_event_handler(c, ^(xpc_object_t event) {
	  printf("the connection: %s\n", kind(event));
	});
	xpc_connection_resume(c);
	for (int i = 0; i < 2; i++) {
		dispatch_semaphore_t answered = dispatch_semaphore_create(0);
		xpc_connection_send_message_with_reply(c, xpc_dictionary_create(NULL, NULL, 0), queue, ^(xpc_object_t reply) {
		  printf("message %d: %s\n", i, kind(reply));
		  dispatch_semaphore_signal(answered);
		});
		if (dispatch_semaphore_wait(answered, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)))
			return printf("message %d: no answer in 3 seconds\n", i), 0;
		// launchd loses what is sent in the next millisecond too.
		dispatch_semaphore_wait(dispatch_semaphore_create(0), dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 10));
	}
	return 0;
}
