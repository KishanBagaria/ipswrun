// Exercises Apple's real IOSurface kext end-to-end: surface creation, dimension/property
// queries, CPU lock/read/write/unlock, custom properties, and cross-process sharing over
// Mach IPC via IOSurfaceCreateMachPort + IOSurfaceLookupFromMachPort.
// Prints the same natively on macOS as under ipswrun (macOS & iOS).
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
} port_msg_t;

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
	mach_msg_trailer_t trailer;
} port_rcv_msg_t;

static void add_int(CFMutableDictionaryRef dict, CFStringRef key, int32_t value) {
	CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &value);
	CFDictionarySetValue(dict, key, num);
	CFRelease(num);
}

static int run_child(void) {
	mach_port_array_t ports = NULL;
	mach_msg_type_number_t count = 0;
	kern_return_t kr = mach_ports_lookup(mach_task_self(), &ports, &count);
	if (kr != KERN_SUCCESS || count < 1 || ports[0] == MACH_PORT_NULL) {
		printf("child: mach_ports_lookup failed: %#x count=%u\n", kr, count);
		return 1;
	}
	mach_port_t parent_port = ports[0];

	// Create a receive port so the parent can send us the IOSurface Mach port.
	mach_port_t reply = MACH_PORT_NULL;
	kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply);
	if (kr != KERN_SUCCESS) {
		printf("child: mach_port_allocate failed: %#x\n", kr);
		return 1;
	}
	mach_port_insert_right(mach_task_self(), reply, reply, MACH_MSG_TYPE_MAKE_SEND);

	// Send our reply port to the parent.
	port_msg_t req = {0};
	req.header.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	req.header.msgh_size = sizeof(req);
	req.header.msgh_remote_port = parent_port;
	req.header.msgh_id = 1001;
	req.body.msgh_descriptor_count = 1;
	req.port.name = reply;
	req.port.disposition = MACH_MSG_TYPE_COPY_SEND;
	req.port.type = MACH_MSG_PORT_DESCRIPTOR;
	kr = mach_msg(&req.header, MACH_SEND_MSG, sizeof(req), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS) {
		printf("child: send reply port failed: %#x\n", kr);
		return 1;
	}

	// Receive the IOSurface Mach port from the parent.
	port_rcv_msg_t rcv = {0};
	kr = mach_msg(&rcv.header, MACH_RCV_MSG, 0, sizeof(rcv), reply, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS) {
		printf("child: receive surface port failed: %#x\n", kr);
		return 1;
	}
	mach_port_t surface_port = rcv.port.name;
	if (surface_port == MACH_PORT_NULL) {
		printf("child: received null surface port\n");
		return 1;
	}

	IOSurfaceRef surface = IOSurfaceLookupFromMachPort(surface_port);
	mach_port_deallocate(mach_task_self(), surface_port);
	if (!surface) {
		printf("child: IOSurfaceLookupFromMachPort returned NULL\n");
		return 1;
	}

	printf("child: lookup ok width=%zu height=%zu bpe=%zu bpr=%zu alloc>=min=%d pixfmt=0x%08x\n",
	       IOSurfaceGetWidth(surface),
	       IOSurfaceGetHeight(surface),
	       IOSurfaceGetBytesPerElement(surface),
	       IOSurfaceGetBytesPerRow(surface),
	       IOSurfaceGetAllocSize(surface) >= IOSurfaceGetHeight(surface) * IOSurfaceGetBytesPerRow(surface),
	       (unsigned)IOSurfaceGetPixelFormat(surface));

	CFTypeRef tag = IOSurfaceCopyValue(surface, CFSTR("ipswrun.tag"));
	int tag_ok = tag && CFGetTypeID(tag) == CFStringGetTypeID() && CFEqual(tag, CFSTR("hello-surface"));
	printf("child: property tag ok=%d\n", tag_ok);
	if (tag)
		CFRelease(tag);

	uint32_t seed = 0;
	kr = IOSurfaceLock(surface, 0, &seed);
	if (kr != KERN_SUCCESS) {
		printf("child: lock failed: %#x\n", kr);
		return 1;
	}
	uint32_t *pixels = (uint32_t *)IOSurfaceGetBaseAddress(surface);
	size_t bpr = IOSurfaceGetBytesPerRow(surface);
	uint32_t p00 = pixels[0];
	uint32_t p31 = *(uint32_t *)((uint8_t *)pixels + 31 * bpr + 31 * 4);
	printf("child: read pixels p00=0x%08x p31=0x%08x\n", p00, p31);

	// Mutate pixels so parent can observe our write across process boundary.
	pixels[1] = 0xCAFEBABEu;
	*(uint32_t *)((uint8_t *)pixels + 15 * bpr + 15 * 4) = 0x12345678u;

	uint32_t unlock_seed = 0;
	kr = IOSurfaceUnlock(surface, 0, &unlock_seed);
	printf("child: unlock kr=%d seed_changed=%d\n", kr, unlock_seed != seed);

	CFRelease(surface);

	// Notify parent we finished mutating pixels.
	mach_msg_header_t done = {0};
	done.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	done.msgh_size = sizeof(done);
	done.msgh_remote_port = parent_port;
	done.msgh_id = 1002;
	mach_msg(&done, MACH_SEND_MSG, sizeof(done), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);

	mach_port_deallocate(mach_task_self(), parent_port);
	mach_port_destroy(mach_task_self(), reply);
	return 0;
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1 && strcmp(argv[1], "--child") == 0)
		return run_child();

	CFMutableDictionaryRef props = CFDictionaryCreateMutable(
	    kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	add_int(props, kIOSurfaceWidth, 64);
	add_int(props, kIOSurfaceHeight, 32);
	add_int(props, kIOSurfaceBytesPerElement, 4);
	add_int(props, kIOSurfaceBytesPerRow, 256);
	add_int(props, kIOSurfacePixelFormat, (int32_t)'BGRA');

	IOSurfaceRef surface = IOSurfaceCreate(props);
	CFRelease(props);
	if (!surface) {
		printf("parent: IOSurfaceCreate failed\n");
		return 1;
	}

	size_t width = IOSurfaceGetWidth(surface);
	size_t height = IOSurfaceGetHeight(surface);
	size_t bpe = IOSurfaceGetBytesPerElement(surface);
	size_t bpr = IOSurfaceGetBytesPerRow(surface);
	size_t alloc = IOSurfaceGetAllocSize(surface);
	OSType pixfmt = IOSurfaceGetPixelFormat(surface);
	IOSurfaceID sid = IOSurfaceGetID(surface);

	printf("parent: create ok width=%zu height=%zu bpe=%zu bpr=%zu alloc>=min=%d pixfmt=0x%08x id_nonzero=%d\n",
	       width, height, bpe, bpr, alloc >= height * bpr, (unsigned)pixfmt, sid != 0);

	IOSurfaceSetValue(surface, CFSTR("ipswrun.tag"), CFSTR("hello-surface"));
	CFTypeRef tag = IOSurfaceCopyValue(surface, CFSTR("ipswrun.tag"));
	int tag_ok = tag && CFGetTypeID(tag) == CFStringGetTypeID() && CFEqual(tag, CFSTR("hello-surface"));
	printf("parent: property tag ok=%d\n", tag_ok);
	if (tag)
		CFRelease(tag);

	uint32_t seed1 = 0, seed2 = 0;
	kern_return_t kr = IOSurfaceLock(surface, 0, &seed1);
	if (kr != KERN_SUCCESS) {
		printf("parent: lock failed: %#x\n", kr);
		return 1;
	}
	uint32_t *pixels = (uint32_t *)IOSurfaceGetBaseAddress(surface);
	if (!pixels) {
		printf("parent: base address is NULL\n");
		return 1;
	}
	pixels[0] = 0xDEADBEEFu;
	*(uint32_t *)((uint8_t *)pixels + 31 * bpr + 31 * 4) = 0xA1B2C3D4u;
	kr = IOSurfaceUnlock(surface, 0, &seed2);
	printf("parent: write+unlock kr=%d seed_changed=%d\n", kr, seed2 != seed1);

	// Read back in parent with read-only lock (seed must NOT change on read-only unlock).
	uint32_t seed3 = 0, seed4 = 0;
	kr = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &seed3);
	uint32_t r00 = pixels[0];
	uint32_t r31 = *(uint32_t *)((uint8_t *)pixels + 31 * bpr + 31 * 4);
	kr |= IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &seed4);
	printf("parent: readonly verify kr=%d p00=0x%08x p31=0x%08x seed_same=%d\n",
	       kr, r00, r31, seed3 == seed4);

	// Share across processes via Mach port.
	mach_port_t surface_port = IOSurfaceCreateMachPort(surface);
	printf("parent: create mach port ok=%d\n", surface_port != MACH_PORT_NULL);
	if (surface_port == MACH_PORT_NULL)
		return 1;

	mach_port_t server = MACH_PORT_NULL;
	kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &server);
	if (kr != KERN_SUCCESS) {
		printf("parent: mach_port_allocate failed: %#x\n", kr);
		return 1;
	}
	mach_port_insert_right(mach_task_self(), server, server, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_t reg[1] = {server};
	kr = mach_ports_register(mach_task_self(), reg, 1);
	if (kr != KERN_SUCCESS) {
		printf("parent: mach_ports_register failed: %#x\n", kr);
		return 1;
	}

	pid_t child = 0;
	char *child_argv[] = {argv[0], "--child", NULL};
	int err = posix_spawn(&child, argv[0], NULL, NULL, child_argv, environ);
	if (err != 0) {
		printf("parent: posix_spawn failed: %d\n", err);
		return 1;
	}

	// Receive child's reply port.
	port_rcv_msg_t req = {0};
	kr = mach_msg(&req.header, MACH_RCV_MSG, 0, sizeof(req), server, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS || req.header.msgh_id != 1001) {
		printf("parent: receive child reply port failed: %#x id=%d\n", kr, req.header.msgh_id);
		return 1;
	}
	mach_port_t child_reply = req.port.name;

	// Send IOSurface Mach port to child.
	port_msg_t send = {0};
	send.header.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	send.header.msgh_size = sizeof(send);
	send.header.msgh_remote_port = child_reply;
	send.header.msgh_id = 2001;
	send.body.msgh_descriptor_count = 1;
	send.port.name = surface_port;
	send.port.disposition = MACH_MSG_TYPE_COPY_SEND;
	send.port.type = MACH_MSG_PORT_DESCRIPTOR;
	kr = mach_msg(&send.header, MACH_SEND_MSG, sizeof(send), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS) {
		printf("parent: send surface port failed: %#x\n", kr);
		return 1;
	}

	// Wait for child completion message.
	struct {
		mach_msg_header_t header;
		mach_msg_trailer_t trailer;
	} done = {0};
	kr = mach_msg(&done.header, MACH_RCV_MSG, 0, sizeof(done), server, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS || done.header.msgh_id != 1002) {
		printf("parent: receive child done failed: %#x id=%d\n", kr, done.header.msgh_id);
		return 1;
	}

	int status = 0;
	waitpid(child, &status, 0);

	// Observe child's pixel writes in parent!
	uint32_t seed5 = 0, seed6 = 0;
	kr = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &seed5);
	uint32_t c01 = pixels[1];
	uint32_t c15 = *(uint32_t *)((uint8_t *)pixels + 15 * bpr + 15 * 4);
	kr |= IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &seed6);
	printf("parent: after child kr=%d p01=0x%08x p15=0x%08x child_exit=%d\n",
	       kr, c01, c15, WIFEXITED(status) ? WEXITSTATUS(status) : -1);

	mach_port_deallocate(mach_task_self(), child_reply);
	mach_port_deallocate(mach_task_self(), surface_port);
	mach_port_destroy(mach_task_self(), server);
	CFRelease(surface);
	return 0;
}
