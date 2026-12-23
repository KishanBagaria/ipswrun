// Whose memory an IOSurface counts as (IOSurfaceSetOwnershipIdentity), given by a token of a
// task's identity, as WebKit's GPU process gives its surfaces to the web page's process: the
// program's own task, a child's, a child's that has ended, and what is no token.
// Prints the same natively on a Mac as under ipswrun.
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t IOSurfaceSetOwnershipIdentity(IOSurfaceRef, task_id_token_t, int tag, uint32_t flags) __attribute__((weak_import));

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
} carrying;

static void add_int(CFMutableDictionaryRef dict, CFStringRef key, int32_t value) {
	CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
	CFDictionarySetValue(dict, key, num);
	CFRelease(num);
}

static IOSurfaceRef surface(void) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	add_int(d, kIOSurfaceWidth, 64);
	add_int(d, kIOSurfaceHeight, 64);
	add_int(d, kIOSurfaceBytesPerElement, 4);
	add_int(d, kIOSurfacePixelFormat, 'BGRA');
	return IOSurfaceCreate(d);
}

static void give(const char *what, mach_port_t token, int tag, uint32_t flags) {
	IOSurfaceRef s = surface();
	printf("%s, tag %d, flags %u: %#x", what, tag, flags, IOSurfaceSetOwnershipIdentity(s, token, tag, flags));
	IOSurfaceLock(s, 0, NULL);
	*(volatile int *)IOSurfaceGetBaseAddress(s) = 7;
	printf(", then written %d\n", *(volatile int *)IOSurfaceGetBaseAddress(s));
	IOSurfaceUnlock(s, 0, NULL);
	CFRelease(s);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (!IOSurfaceSetOwnershipIdentity) {
		printf("no IOSurfaceSetOwnershipIdentity\n");
		return 0;
	}
	mach_port_t mine = MACH_PORT_NULL, plain = MACH_PORT_NULL;
	task_create_identity_token(mach_task_self(), &mine);
	for (int tag = 0; tag <= 6; tag++) give("the task's own token", mine, tag, 0);
	give("the task's own token", mine, 1, 1);
	give("the task's port", mach_task_self(), 1, 0);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &plain);
	give("a port of the program's making", plain, 1, 0);
	give("no port", MACH_PORT_NULL, 1, 0);
	give("a name of nothing", 0x123403, 1, 0);

	// A child sends its token by a port it is left as the one it would look services up by.
	mach_port_t lookups = MACH_PORT_NULL;
	mach_port_insert_right(mach_task_self(), plain, plain, MACH_MSG_TYPE_MAKE_SEND);
	task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &lookups);
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, plain);
	pid_t pid = fork();
	if (!pid) {
		mach_port_t to = MACH_PORT_NULL, own = MACH_PORT_NULL;
		task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &to);
		task_create_identity_token(mach_task_self(), &own);
		carrying m = {{MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof m, to, 0, 0, 77}, {1}, {own, 0, 0, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_PORT_DESCRIPTOR}};
		mach_msg(&m.header, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0);
		pause();
		_exit(0);
	}
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, lookups);
	struct {
		carrying m;
		mach_msg_trailer_t trailer;
	} in = {0};
	printf("a child's token: %d\n", mach_msg(&in.m.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof in, plain, 20000, 0));
	give("by it", in.m.port.name, 1, 0);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	give("by it once the child has ended", in.m.port.name, 1, 0);
	return 0;
}
