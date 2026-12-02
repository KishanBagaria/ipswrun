// Anisette guest: asks the release's own AuthKit.framework (AKAppleIDSession -> akd -> adid ->
// FairPlayIOKit -> fairplayd, with TLS verified by trustd) to provision with Apple's GSA servers
// and print working Anisette headers.
//
// Build and run under ipswrun with networking and the release's on-demand daemons:
//
//   make -C examples bin/anisette
//   ipswrun --network \
//     --on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed \
//     --on-demand com.apple.bsd.dirhelper --on-demand 'com.apple.trustd*' \
//     27.2.1 examples/bin/anisette
#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <stdio.h>
#import <unistd.h>

static NSString *sha256HexUpper(const void *bytes, size_t len) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)len, digest);
    NSMutableString *s = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [s appendFormat:@"%02X", digest[i]];
    }
    return s;
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        void *h = dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_NOW);
        if (!h) {
            fprintf(stderr, "dlopen AuthKit failed: %s\n", dlerror());
            return 1;
        }
        Class sessionCls = NSClassFromString(@"AKAppleIDSession");
        if (!sessionCls) {
            fprintf(stderr, "AKAppleIDSession not found\n");
            return 1;
        }
        id session = ((id (*)(id, SEL))objc_msgSend)((id)sessionCls, sel_registerName("alloc"));
        session = ((id (*)(id, SEL, id))objc_msgSend)(session, sel_registerName("initWithIdentifier:"), @"com.apple.akd");

        NSURL *url = [NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];

        if ([req respondsToSelector:sel_registerName("ak_addClientInfoHeader")]) {
            ((void (*)(id, SEL))objc_msgSend)(req, sel_registerName("ak_addClientInfoHeader"));
        }
        if ([req respondsToSelector:sel_registerName("ak_addDeviceUDIDHeader")]) {
            ((void (*)(id, SEL))objc_msgSend)(req, sel_registerName("ak_addDeviceUDIDHeader"));
        }
        if ([req respondsToSelector:sel_registerName("ak_addDeviceSerialNumberHeader")]) {
            ((void (*)(id, SEL))objc_msgSend)(req, sel_registerName("ak_addDeviceSerialNumberHeader"));
        }

        NSDictionary *anisette = ((id (*)(id, SEL, id))objc_msgSend)(session, sel_registerName("appleIDHeadersForRequest:"), req);
        if (!anisette || !anisette[@"X-Apple-I-MD"] || !anisette[@"X-Apple-I-MD-M"]) {
            fprintf(stderr, "failed to obtain Anisette headers from akd\n");
            return 1;
        }

        NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
        if (req.allHTTPHeaderFields) {
            [headers addEntriesFromDictionary:req.allHTTPHeaderFields];
        }
        for (NSString *k in anisette) {
            if ([k hasPrefix:@"X-Apple-"] || [k hasPrefix:@"X-MMe-"] || [k hasPrefix:@"X-Mme-"]) {
                headers[k] = [anisette[k] description];
            }
        }
#if TARGET_OS_OSX
        // gethostuuid is macOS's alone: elsewhere the header is what akd gives, or none.
        if (!headers[@"X-Apple-I-MD-LU"]) {
            uuid_t hostUUID;
            struct timespec ts = {0, 0};
            if (gethostuuid(hostUUID, &ts) == 0) {
                headers[@"X-Apple-I-MD-LU"] = sha256HexUpper(hostUUID, sizeof(hostUUID));
            }
        }
#endif
        if (!headers[@"X-Apple-I-SRL-NO"]) {
            headers[@"X-Apple-I-SRL-NO"] = @"0";
        }

        NSArray<NSString *> *keys = [[headers allKeys] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *k in keys) {
            printf("%s: %s\n", k.UTF8String, headers[k].UTF8String);
        }
        return 0;
    }
}
