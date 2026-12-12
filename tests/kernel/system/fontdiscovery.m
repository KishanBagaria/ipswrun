// CoreText may find a fallback font without a server. Check the family list,
// the face returned for Helvetica and the presence of the release's daemon.
#import <CoreText/CoreText.h>
#import <TargetConditionals.h>
#include <stdio.h>
#include <string.h>
#if TARGET_OS_IOS
#include <dlfcn.h>
#include <unistd.h>
#include <xpc/xpc.h>
#endif

// The iOS SDK omits libproc.h.
extern int proc_listpids(uint32_t, uint32_t, void *, int);
extern int proc_pidpath(int, void *, uint32_t);

static int font_server(void) {
	pid_t pids[4096];
	int bytes = proc_listpids(1, 0, pids, sizeof pids); // PROC_ALL_PIDS
	for (int i = 0; i < bytes / (int)sizeof(pid_t); i++) {
		char path[4096];
		if (pids[i] <= 0 || proc_pidpath(pids[i], path, sizeof path) <= 0) continue;
		const char *leaf = strrchr(path, '/');
#if TARGET_OS_OSX
		if (leaf && !strcmp(leaf, "/fontd")) return 1;
#else
		if (leaf && !strcmp(leaf, "/fontservicesd")) return 1;
#endif
	}
	return 0;
}

int main(void) {
	@autoreleasepool {
		CFArrayRef families = CTFontManagerCopyAvailableFontFamilyNames();
		int listed = families && CFArrayContainsValue(families, CFRangeMake(0, CFArrayGetCount(families)), CFSTR("Helvetica"));
		if (families) CFRelease(families);
		CTFontRef font = CTFontCreateWithName(CFSTR("Helvetica"), 12, NULL);
		CFStringRef name = font ? CTFontCopyFullName(font) : NULL;
		int matched = name && CFEqual(name, CFSTR("Helvetica"));
		if (name) CFRelease(name);
		if (font) CFRelease(font);
#if TARGET_OS_IOS
		// iOS resolves the built-in face locally. Exercise launch separately:
		// connecting alone looks up the service, sending a message starts it.
		xpc_connection_t (*connect_service)(const char *, dispatch_queue_t, uint64_t) =
		    dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
		if (!connect_service) return 1;
		xpc_connection_t connection = connect_service("com.apple.fontservicesd", NULL, 0);
		xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {});
		xpc_connection_activate(connection);
		xpc_connection_send_message(connection, xpc_dictionary_create_empty());
		for (int i = 0; i < 20 && !font_server(); i++) usleep(50000);
		xpc_connection_cancel(connection);
#endif
		int server = font_server();
		printf("Helvetica listed: %d, face matched: %d, font server running: %d\n", listed, matched, server);
		return !(listed && matched && server);
	}
}
