// Anisette guest: asks the release's own AuthKit.framework (AKAppleIDSession -> akd -> adid ->
// FairPlayIOKit -> fairplayd, with TLS verified by trustd) to provision with Apple's GSA servers
// and print working Anisette headers.
//
// Build and run under ipswrun with networking and the release's on-demand daemons:
//
//   make -C examples bin/anisette
//   ipswrun --network \
//     --on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed \
//     --on-demand 'com.apple.trustd*' \
//     27.2.1 examples/bin/anisette
#import "authkit.h"
#import <CommonCrypto/CommonDigest.h>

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
        if (!authKitSession()) return 1;
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"]];
        NSDictionary *anisette = addAppleHeaders(req);
        if (!anisette[@"X-Apple-I-MD"] || !anisette[@"X-Apple-I-MD-M"]) {
            fprintf(stderr, "failed to obtain Anisette headers from akd\n");
            return 1;
        }

        // Those of Apple's, by the names a client sends them with: AuthKit's own in lower case (BAA's and the
        // device type) are left out.
        NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
        for (NSString *k in req.allHTTPHeaderFields) {
            if ([k hasPrefix:@"X-Apple-"] || [k hasPrefix:@"X-MMe-"] || [k hasPrefix:@"X-Mme-"]) headers[k] = req.allHTTPHeaderFields[k];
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
