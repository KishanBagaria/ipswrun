// Reads the I/O Registry: the device's tree, as the kernel shows it in the plane IODeviceTree.
// ipswrun serves it from the restore image's device tree for the --device, so what this prints
// is what the image says of that device, and on that device itself it prints the same.
//
//   ipswrun --device Mac15,9 latest tests/kernel/mach/registry.c
//
// It prints only what a restore image holds. What the boot loader fills in on a device (its
// serial number, what is in its NVRAM) is not in the image, and ipswrun leaves it out.
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// IOKit.framework's, which the iOS SDK has no headers for.
typedef mach_port_t io_object_t;
typedef char io_name_t[128];
io_object_t IORegistryEntryFromPath(mach_port_t main, const char *path);
kern_return_t IORegistryEntryGetName(io_object_t entry, io_name_t name);
kern_return_t IORegistryEntryGetChildIterator(io_object_t entry, const char *plane, io_object_t *iterator);
io_object_t IOIteratorNext(io_object_t iterator);
CFTypeRef IORegistryEntryCreateCFProperty(io_object_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
CFTypeRef IORegistryEntrySearchCFProperty(io_object_t entry, const char *plane, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
kern_return_t IORegistryEntryCreateCFProperties(io_object_t entry, CFMutableDictionaryRef *properties, CFAllocatorRef allocator, uint32_t options);
kern_return_t IOObjectRelease(io_object_t object);
kern_return_t IOObjectGetClass(io_object_t object, io_name_t name);
CFMutableDictionaryRef IOServiceMatching(const char *name);
io_object_t IOServiceGetMatchingService(mach_port_t main, CFDictionaryRef matching);

// strings prints a property that is strings one after another, each ended by a zero.
static void strings(const char *what, CFTypeRef value) {
	printf("%s:", what);
	if (!value || CFGetTypeID(value) != CFDataGetTypeID()) {
		printf(" none\n");
		return;
	}
	const char *bytes = (const char *)CFDataGetBytePtr(value);
	size_t length = CFDataGetLength(value);
	for (size_t at = 0; at < length; at += strnlen(bytes + at, length - at) + 1)
		printf("%s %.*s", at ? "," : "", (int)(length - at), bytes + at);
	printf("\n");
}

static int by_name(const void *a, const void *b) { return strcmp(a, b); }

// children prints the names of the entries under one, sorted: the kernel keeps them in the
// order its drivers attached them, which no image says.
static void children(const char *what, io_object_t entry) {
	static io_name_t names[256];
	io_object_t iterator = 0, child;
	int count = 0;
	printf("%s:", what);
	if (IORegistryEntryGetChildIterator(entry, "IODeviceTree", &iterator) != KERN_SUCCESS || !iterator) {
		printf(" none\n");
		return;
	}
	while (count < 256 && (child = IOIteratorNext(iterator))) {
		IORegistryEntryGetName(child, names[count++]);
		IOObjectRelease(child);
	}
	qsort(names, count, sizeof names[0], by_name);
	for (int i = 0; i < count; i++)
		printf(" %s", names[i]);
	printf("\n");
}

// A request to an object of the kernel's goes by mach_msg2 as such a call, as IOKit's own stubs
// send it (XNU's osfmk/mach/message.h, PRIVATE); by mach_msg the kernel ends the process.
#define MACH64_SEND_KOBJECT_CALL 0x0000000200000000ull
#define PAIR(lo, hi) ((uint64_t)(hi) << 32 | (uint32_t)(lo))
typedef mach_msg_return_t (*msg2_t)(void *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef CFTypeRef (*unserialize_t)(const char *, size_t, CFAllocatorRef, CFOptionFlags, CFStringRef *);

// put lays out a name as MIG does: an offset, a count and the bytes padded to four.
static size_t put(char *at, const char *name) {
	uint32_t none = 0, count = (uint32_t)strlen(name) + 1;
	memcpy(at, &none, 4);
	memcpy(at + 4, &count, 4);
	memset(at + 8, 0, (count + 3) & ~3u);
	memcpy(at + 8, name, count);
	return 8 + ((count + 3) & ~3u);
}

// bin sends the request id that answers with memory of its own, which IOKit.framework has no
// function for (io_registry_entry_get_properties_bin, 2878, and _property_bin, 2879, which the
// simulator's IOKit sends), with body after the header, and gives back what it answered.
static kern_return_t bin(io_object_t entry, mach_msg_id_t id, const void *body, size_t size, CFTypeRef *value) {
	struct {
		mach_msg_header_t head;
		NDR_record_t ndr;
		char rest[2 * (8 + 128) + 4];
	} out = {0};
	size_t length = sizeof out.head;
	if (size > 0) {
		out.ndr = NDR_record;
		memcpy(out.rest, body, size);
		length += sizeof out.ndr + size;
	}
	out.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	out.head.msgh_size = (mach_msg_size_t)length;
	out.head.msgh_remote_port = entry;
	out.head.msgh_local_port = mig_get_reply_port();
	out.head.msgh_id = id;
	union {
		mach_msg_header_t head;
		struct {
			mach_msg_header_t head;
			NDR_record_t ndr;
			kern_return_t code;
		} error;
		struct {
			mach_msg_header_t head;
			mach_msg_body_t body;
			mach_msg_ool_descriptor_t properties;
			NDR_record_t ndr;
			mach_msg_type_number_t count;
			mach_msg_max_trailer_t trailer;
		} answer;
	} in = {0};
	union {
		char out[sizeof out];
		char in[sizeof in];
	} both;
	msg2_t msg2 = (msg2_t)dlsym(RTLD_DEFAULT, "mach_msg2_internal");
	unserialize_t unserialize = (unserialize_t)dlsym(RTLD_DEFAULT, "IOCFUnserializeBinary");
	if (!unserialize)
		return KERN_FAILURE;
	memcpy(both.out, &out, sizeof out);
	kern_return_t r;
	if (msg2) // a release with mach_msg2, whose kernel wants it
		r = msg2(&both, MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL, PAIR(out.head.msgh_bits, out.head.msgh_size),
		         PAIR(out.head.msgh_remote_port, out.head.msgh_local_port), PAIR(0, out.head.msgh_id),
		         PAIR(0, out.head.msgh_local_port), PAIR(sizeof in, 0), 0);
	else
		r = mach_msg((mach_msg_header_t *)&both, MACH_SEND_MSG | MACH_RCV_MSG, out.head.msgh_size, sizeof in,
		             out.head.msgh_local_port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	memcpy(&in, both.in, sizeof in);
	if (r == KERN_SUCCESS && !(in.head.msgh_bits & MACH_MSGH_BITS_COMPLEX))
		r = in.error.code;
	if (r != KERN_SUCCESS)
		return r;
	if (in.answer.count == in.answer.properties.size && in.answer.count)
		*value = unserialize(in.answer.properties.address, in.answer.count, NULL, 0, NULL);
	vm_deallocate(mach_task_self(), (vm_address_t)in.answer.properties.address, in.answer.properties.size);
	return KERN_SUCCESS;
}

// property asks for one property by 2879 and says whether it is what IOKit's search gives.
static void property(const char *what, io_object_t entry, const char *plane, const char *name, uint32_t options) {
	char body[2 * (8 + 128) + 4];
	size_t at = put(body, plane);
	at += put(body + at, name);
	memcpy(body + at, &options, 4);
	CFTypeRef value = NULL;
	kern_return_t r = bin(entry, 2879, body, at + 4, &value);
	printf("%s, by 2879: %#x", what, r);
	if (r == KERN_SUCCESS) {
		CFStringRef key = CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8);
		CFTypeRef searched = IORegistryEntrySearchCFProperty(entry, plane, key, NULL, options);
		printf(", what IOKit gives %d", value && searched && CFEqual(value, searched));
		if (searched)
			CFRelease(searched);
		CFRelease(key);
	}
	printf("\n");
	if (value)
		CFRelease(value);
}

// properties asks for all of an entry's properties by 2878 and says whether they are a
// dictionary with as many as IOKit gives, and whether they are what it gives where they do not
// change from one moment to the next.
static void properties(const char *what, io_object_t entry, int same) {
	CFTypeRef value = NULL;
	kern_return_t r = bin(entry, 2878, NULL, 0, &value);
	printf("%s, by 2878: %#x", what, r);
	if (r == KERN_SUCCESS) {
		CFMutableDictionaryRef given = NULL;
		IORegistryEntryCreateCFProperties(entry, &given, NULL, 0);
		int dictionary = value && CFGetTypeID(value) == CFDictionaryGetTypeID();
		printf(", a dictionary %d, as many as IOKit gives %d", dictionary,
		       dictionary && given && CFDictionaryGetCount(value) == CFDictionaryGetCount(given));
		if (same)
			printf(", what IOKit gives %d", value && given && CFEqual(value, given));
		if (given)
			CFRelease(given);
	}
	printf("\n");
	if (value)
		CFRelease(value);
}

int main(void) {
	io_object_t device = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/");
	io_object_t product = IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/product");
	if (!device || !product) {
		printf("no device tree in the registry\n");
		return 1;
	}
	io_name_t name = "";
	IORegistryEntryGetName(device, name);
	printf("device: %s\n", name);
	strings("model", IORegistryEntryCreateCFProperty(device, CFSTR("model"), NULL, 0));
	strings("compatible", IORegistryEntryCreateCFProperty(device, CFSTR("compatible"), NULL, 0));
	strings("product-name", IORegistryEntryCreateCFProperty(product, CFSTR("product-name"), NULL, 0));
	// Recursively, towards the parents: the product has no model of its own, and the device has.
	strings("model, from the product up", IORegistryEntrySearchCFProperty(product, "IODeviceTree", CFSTR("model"), NULL, 3));
	strings("a property nothing has", IORegistryEntryCreateCFProperty(product, CFSTR("com.example.nonesuch"), NULL, 0));
	children("under the product", product);
	// The device is also a service, the one the kernel makes with no driver.
	io_object_t expert = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOPlatformExpertDevice"));
	io_name_t class = "";
	if (expert)
		IOObjectGetClass(expert, class);
	printf("the service of the class IOPlatformExpertDevice is the device: %d, of the class %s\n", expert == device, class);
	printf("the same entry twice is the same port: %d\n", IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/product") == product);
	printf("an entry that is not there: %d\n", IORegistryEntryFromPath(MACH_PORT_NULL, "IODeviceTree:/com.example.nonesuch") != 0);
	// The requests that answer with memory of their own, of entries of three kinds.
	property("product-name of the product", product, "IODeviceTree", "product-name", 0);
	property("a property nothing has", product, "IODeviceTree", "com.example.nonesuch", 0);
	property("model, from the product up", product, "IODeviceTree", "model", 3);
	properties("the product's", product, 1);
	io_object_t power = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOPMrootDomain"));
	properties("the power domain's", power, 0);
	io_object_t resources = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOResources"));
	properties("IOResources'", resources, 0);
	return 0;
}
