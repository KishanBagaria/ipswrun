// Framework surface probe for ipswrun: exercises core Apple frameworks on macOS and iOS so
// `--missing` and native macOS diffs uncover missing syscalls, MIG routines, drivers, and silent
// divergences beyond CLI binaries.
#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

// open_or_report dlopens path, printing the failure under label when it cannot.
static void *open_or_report(const char *label, const char *path) {
	void *h = dlopen(path, RTLD_LAZY);
	if (!h) printf("%-22s dlopen-failed: %s\n", label, dlerror());
	return h;
}

static void probe_dlopen(const char *label, const char *path, const char *sym) {
	void *h = open_or_report(label, path);
	if (!h) return;
	if (sym && !dlsym(h, sym)) {
		printf("%-22s loaded (missing symbol %s)\n", label, sym);
		return;
	}
	printf("%-22s ok\n", label);
}

int main(void) {
	@autoreleasepool {
		// Foundation basics
		NSProcessInfo *pi = [NSProcessInfo processInfo];
		printf("%-22s os=%s cpus=%lu mem=%llu\n", "Foundation",
			pi.operatingSystemVersionString.UTF8String,
			(unsigned long)pi.processorCount,
			(unsigned long long)pi.physicalMemory);

		NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"a": @1, @"b": @"ok"} options:0 error:nil];
		printf("%-22s json=%lu locale=%s tz=%s\n", "Foundation.data",
			(unsigned long)json.length,
			NSLocale.currentLocale.localeIdentifier.UTF8String,
			NSTimeZone.systemTimeZone.name.UTF8String);

		// NSUserDefaults (exercises cfprefsd when running, fallback otherwise)
		NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
		[ud setObject:@"v" forKey:@"ipswrun_survey_probe"];
		NSString *got = [ud stringForKey:@"ipswrun_survey_probe"];
		printf("%-22s roundtrip=%s\n", "NSUserDefaults", got ? got.UTF8String : "nil");

		// Compression
		probe_dlopen("libcompression", "/usr/lib/libcompression.dylib", "compression_encode_buffer");

		// Accelerate / vDSP
		probe_dlopen("Accelerate", "/System/Library/Frameworks/Accelerate.framework/Accelerate", "vDSP_vadd");

		// Security
		void *sec = open_or_report("Security", "/System/Library/Frameworks/Security.framework/Security");
		if (sec) {
			typedef int (*secRandomFn)(const void *, size_t, void *);
			secRandomFn rnd = (secRandomFn)dlsym(sec, "SecRandomCopyBytes");
			unsigned char buf[16] = {0};
			int rc = rnd ? rnd(NULL, sizeof(buf), buf) : -1;
			printf("%-22s SecRandomCopyBytes=%d\n", "Security", rc);
		}

		// Network / CFNetwork
		probe_dlopen("Network", "/System/Library/Frameworks/Network.framework/Network", "nw_parameters_create");
		probe_dlopen("CFNetwork", "/System/Library/Frameworks/CFNetwork.framework/CFNetwork", "CFHTTPMessageCreateRequest");

		// IOKit
		void *iokit = open_or_report("IOKit", "/System/Library/Frameworks/IOKit.framework/IOKit");
		if (iokit) {
			typedef unsigned int (*entryFromPathFn)(unsigned int, const char *);
			typedef int (*objReleaseFn)(unsigned int);
			entryFromPathFn fromPath = (entryFromPathFn)dlsym(iokit, "IORegistryEntryFromPath");
			objReleaseFn rel = (objReleaseFn)dlsym(iokit, "IOObjectRelease");
			unsigned int dt = fromPath ? fromPath(0, "IODeviceTree:/") : 0;
			printf("%-22s IODeviceTree=%s\n", "IOKit", dt ? "ok" : "missing");
			if (dt && rel) rel(dt);
		}

		// Metal / CoreImage / CoreML / LocalAuthentication
		void *metal = open_or_report("Metal", "/System/Library/Frameworks/Metal.framework/Metal");
		if (metal) {
			typedef id (*createDevFn)(void);
			createDevFn fn = (createDevFn)dlsym(metal, "MTLCreateSystemDefaultDevice");
			id dev = fn ? fn() : nil;
			printf("%-22s defaultDevice=%s\n", "Metal", dev ? "present" : "nil");
		}
		probe_dlopen("CoreImage", "/System/Library/Frameworks/CoreImage.framework/CoreImage", "OBJC_CLASS_$_CIContext");
		probe_dlopen("CoreML", "/System/Library/Frameworks/CoreML.framework/CoreML", "OBJC_CLASS_$_MLModel");
		probe_dlopen("LocalAuthentication", "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", "OBJC_CLASS_$_LAContext");

		// SystemConfiguration
		probe_dlopen("SystemConfiguration", "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", "SCDynamicStoreCreate");

#if TARGET_OS_OSX
		probe_dlopen("CoreServices", "/System/Library/Frameworks/CoreServices.framework/CoreServices", "LSCopyApplicationURLsForBundleIdentifier");
		probe_dlopen("OpenDirectory", "/System/Library/Frameworks/OpenDirectory.framework/OpenDirectory", "OBJC_CLASS_$_ODSession");
		probe_dlopen("DiskArbitration", "/System/Library/Frameworks/DiskArbitration.framework/DiskArbitration", "DASessionCreate");
#else
		void *mg = open_or_report("MobileGestalt", "/usr/lib/libMobileGestalt.dylib");
		if (mg) {
			typedef CFTypeRef (*mgFn)(CFStringRef);
			mgFn copyAnswer = (mgFn)dlsym(mg, "MGCopyAnswer");
			CFTypeRef name = copyAnswer ? copyAnswer(CFSTR("MarketingName")) : NULL;
			printf("%-22s MarketingName=%s\n", "MobileGestalt",
				name ? [(__bridge id)name description].UTF8String : "null");
			if (name) CFRelease(name);
		}
#endif
	}
	return 0;
}
