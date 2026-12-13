// Run as a launchd job. The event name delivered by the publisher must be
// the subscription's name, distinct from the notification posted to notifyd.
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <notify.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

int main(void) {
	// The iOS SDK does not expose the event stream API.
	void (*set)(const char *, const char *, xpc_object_t) = dlsym(RTLD_DEFAULT, "xpc_set_event");
	xpc_object_t (*copy)(const char *, const char *) = dlsym(RTLD_DEFAULT, "xpc_copy_event");
	void (*listen)(const char *, dispatch_queue_t, xpc_handler_t) = dlsym(RTLD_DEFAULT, "xpc_set_event_stream_handler");
	if (!set || !copy || !listen) return 1;
	const char *stream = "com.apple.notifyd.matching";
	const char *event = "com.example.ipswrun.subscription";
	char notification[96];
	snprintf(notification, sizeof notification, "com.example.ipswrun.notify.%d", getpid());
	dispatch_semaphore_t received = dispatch_semaphore_create(0);
	listen(stream, NULL, ^(xpc_object_t message) {
		const char *name = xpc_dictionary_get_string(message, XPC_EVENT_KEY_NAME);
		if (name && !strcmp(name, event)) dispatch_semaphore_signal(received);
	});

	xpc_object_t descriptor = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(descriptor, "Notification", notification);
	set(stream, event, descriptor);
	xpc_release(descriptor);
	xpc_object_t saved = copy(stream, event);
	const char *value = saved ? xpc_dictionary_get_string(saved, "Notification") : NULL;
	int subscribed = value && !strcmp(value, notification);
	if (saved) xpc_release(saved);

	// The publisher learns of the subscription asynchronously.
	int delivered = 0;
	for (int i = 0; subscribed && i < 50; i++) {
		if (notify_post(notification) != NOTIFY_STATUS_OK) break;
		if (!dispatch_semaphore_wait(received, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC))) {
			delivered = 1;
			break;
		}
	}
	set(stream, event, NULL);
	xpc_object_t remaining = copy(stream, event);
	int removed = !remaining;
	if (remaining) xpc_release(remaining);
	printf("subscribed %d event name matched %d removed %d\n", subscribed, delivered, removed);
	return subscribed && delivered && removed ? 0 : 2;
}
