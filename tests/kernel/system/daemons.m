// Recorded verification probe for on-demand Apple daemons on macOS 27.2.1 and iOS 27.2.1:
//   macOS: distnoted, fontd, containermanagerd (with opendirectoryd), securityd + secd
//   iOS:   fontservicesd, tccd, containermanagerd, distnoted
//
// Build & run on macOS (identical output natively and under ipswrun 27.2.1, recorded in
// expected/daemons/native.txt):
//   clang -arch arm64 -mmacosx-version-min=11.0 -Wl,-no_fixup_chains -fobjc-arc \
//         -framework Foundation -framework CoreText -framework Security -o daemons daemons.m
//   ipswrun --on-demand 'com.apple.distributed_notifications*' --on-demand 'com.apple.fonts' \
//           --on-demand 'com.apple.containermanagerd*' --on-demand 'com.apple.system.opendirectoryd.*' \
//           --on-demand 'com.apple.SecurityServer' --on-demand 'com.apple.securityd*' 27.2.1 ./daemons
//
// Build & run on iOS (recorded in expected/ios/daemons/24B156.txt):
//   xcrun --sdk iphoneos clang -arch arm64 -mios-version-min=14.0 -Wl,-no_fixup_chains -fobjc-arc \
//         -framework Foundation -framework CoreText -o daemons-ios daemons.m
//   ipswrun --device=iPhone15,2 --on-demand 'com.apple.fonts*' --on-demand 'com.apple.tccd*' \
//           --on-demand 'com.apple.containermanagerd*' --on-demand 'com.apple.distributed_notifications*' \
//           27.2.1 ./daemons-ios
#import <CoreText/CoreText.h>
#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <stdio.h>
#import <string.h>

extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp);

typedef void *cm_query_t;
typedef void *cm_error_t;

int main(void) {
	@autoreleasepool {
		setvbuf(stdout, NULL, _IOLBF, 0);

		// 1. CoreText font discovery (macOS fontd / iOS fontservicesd)
		CFArrayRef fams = CTFontManagerCopyAvailableFontFamilyNames();
		long nFams = fams ? CFArrayGetCount(fams) : -1;
		int hasHelvetica = 0;
		if (fams) {
			for (long i = 0; i < nFams; i++) {
				CFStringRef s = CFArrayGetValueAtIndex(fams, i);
				if (CFStringCompare(s, CFSTR("Helvetica"), 0) == kCFCompareEqualTo) {
					hasHelvetica = 1;
					break;
				}
			}
			CFRelease(fams);
		}
		CTFontRef f = CTFontCreateWithName(CFSTR("Helvetica"), 12.0, NULL);
		CFStringRef full = f ? CTFontCopyFullName(f) : NULL;
		char fname[64] = "(null)";
		if (full) {
			CFStringGetCString(full, fname, sizeof fname, kCFStringEncodingUTF8);
			CFRelease(full);
		}
		if (f) CFRelease(f);
		printf("fonts: count>=50:%d has_helvetica=%d full=%s\n", nFams >= 50, hasHelvetica, fname);

		// 2. containermanagerd query API
		void *cmh = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW);
		cm_query_t (*q_create)(void) = dlsym(cmh, "container_query_create");
		void (*q_set_class)(cm_query_t, uint64_t) = dlsym(cmh, "container_query_set_class");
		void (*q_set_ids)(cm_query_t, void *) = dlsym(cmh, "container_query_set_identifiers");
		void *(*q_single)(cm_query_t) = dlsym(cmh, "container_query_get_single_result");
		cm_error_t (*q_err)(cm_query_t) = dlsym(cmh, "container_query_get_last_error");
		void (*q_free)(cm_query_t) = dlsym(cmh, "container_query_free");
		uint64_t (*err_code)(cm_error_t) = dlsym(cmh, "container_error_get_posix_errno");
		char *(*err_copy)(cm_error_t) = dlsym(cmh, "container_error_copy_unlocalized_description");
		void *(*xpc_str_create)(const char *) = dlsym(RTLD_DEFAULT, "xpc_string_create");
		void *(*xpc_arr_create)(void **, size_t) = dlsym(RTLD_DEFAULT, "xpc_array_create");

		struct { uint64_t cls; const char *id; } cmcases[] = {
#if TARGET_OS_OSX
			{12, "systemgroup.com.apple.configurationprofiles"},
			{2, "com.apple.Safari"},
#else
			{2, "com.apple.Preferences"},
#endif
		};
		for (size_t i = 0; i < sizeof cmcases / sizeof *cmcases; i++) {
			cm_query_t q = q_create();
			q_set_class(q, cmcases[i].cls);
			void *s = xpc_str_create(cmcases[i].id);
			void *a = xpc_arr_create(&s, 1);
			q_set_ids(q, a);
			void *res = q_single(q);
			cm_error_t err = q_err(q);
			char *desc = err && err_copy ? err_copy(err) : NULL;
			// Strip trailing newline/semicolon differences and print concise status
			printf("container(cls=%llu): res=%d posix=%llu desc=%s\n",
			       cmcases[i].cls, res != NULL, err && err_code ? err_code(err) : 0ULL,
			       desc ? desc : "(none)");
			if (desc) free(desc);
			q_free(q);
		}

#if TARGET_OS_OSX
		// 3. distnoted full post/receive round-trip
		__block int got = 0;
		__block NSString *gotVal = @"";
		NSDistributedNotificationCenter *c = [NSDistributedNotificationCenter defaultCenter];
		[c addObserverForName:@"com.example.ipswrun.daemons.ping" object:nil queue:nil usingBlock:^(NSNotification *n) {
			NSString *v = n.userInfo[@"k"];
			if (v) gotVal = v;
			got = 1;
		}];
		[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
		[c postNotificationName:@"com.example.ipswrun.daemons.ping" object:@"obj" userInfo:@{@"k": @"ok"} deliverImmediately:YES];
		for (int i = 0; i < 30 && !got; i++) {
			[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
		}
		printf("distnoted: got=%d val=%s\n", got, gotVal.UTF8String);

		// 4. securityd + secd: verify both Mach services check in cleanly
		mach_port_t sp1 = MACH_PORT_NULL, sp2 = MACH_PORT_NULL;
		kern_return_t kr1 = bootstrap_look_up(bootstrap_port, "com.apple.SecurityServer", &sp1);
		kern_return_t kr2 = bootstrap_look_up(bootstrap_port, "com.apple.securityd.xpc", &sp2);
		printf("securityd_lookup: SecurityServer=%d securityd_xpc=%d\n", kr1, kr2);
#else
		// 3. iOS tccd preflight
		void *tcch = dlopen("/System/Library/PrivateFrameworks/TCC.framework/TCC", RTLD_NOW);
		int (*preflight)(CFStringRef, CFDictionaryRef) = dlsym(tcch, "TCCAccessPreflight");
		printf("tccd: preflight=%d\n", preflight ? preflight(CFSTR("kTCCServiceAddressBook"), NULL) : -1);

		// 4. iOS distnoted check-in
		mach_port_t dsp = MACH_PORT_NULL;
		kern_return_t krD = bootstrap_look_up(bootstrap_port, "com.apple.distributed_notifications@1v3", &dsp);
		printf("distnoted_lookup: kr=%d\n", krD);
#endif
	}
	return 0;
}
