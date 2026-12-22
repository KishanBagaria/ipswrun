// Passwords in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and lists the sites and user names of
// the passwords and passkeys in the account's iCloud Keychain, which the release's own securityd syncs to this
// machine's keychain once one of the account's devices has let it in (examples/run.sh icloudmessages trust).
// The passwords themselves are never asked of the keychain: only the items' attributes are.
//
//   examples/run.sh icloudpasswords
#import "icloud.h"
#import <Security/Security.h>

@interface NSObject (ICloudPasswords)
// CKKSControl (Security)
+ (instancetype)CKKSControlObject:(BOOL)synchronous error:(NSError **)error;
- (void)rpcFastStatus:(NSString *)view reply:(void (^)(NSArray<NSDictionary *> *views, NSError *error))reply;
@end

// Waits until securityd has synced the keychain's view of passwords with iCloud, which it does anew at each boot.
static BOOL synced(void) {
    NSError *error = nil;
    id control = [NSClassFromString(@"CKKSControl") CKKSControlObject:NO error:&error];
    if (!control) return complain("securityd's sync could not be asked: %s", error.description.UTF8String ?: "Security has no CKKSControl"), NO;
    NSString *state = nil;
    for (NSDate *start = NSDate.date; -start.timeIntervalSinceNow < 60; runFor(1)) {
        __block NSString *answer = nil; // of this asking, as one that comes late is still written
        if (runUntilDone(10, ^(dispatch_block_t done) {
                [control rpcFastStatus:@"Passwords" reply:^(NSArray<NSDictionary *> *views, NSError *e) {
                    for (NSDictionary *view in views)
                        if ([view[@"view"] isEqual:@"Passwords"]) answer = [view[@"keystate"] description];
                    if (e) answer = e.description;
                    done();
                }];
            }))
            state = answer;
        if ([state isEqual:@"ready"]) return YES;
    }
    return complain("the keychain did not sync in a minute (%s): has one of the account's devices let this machine in?", state.UTF8String ?: "no state"), NO;
}

// The attributes, and not the secrets, of the synced items of a class and access group; nil if refused, said why.
static NSArray<NSDictionary *> *items(CFStringRef class, NSString *group) {
    CFTypeRef found = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)@{
        (id)kSecClass : (__bridge id)class,
        (id)kSecAttrAccessGroup : group,
        (id)kSecAttrSynchronizable : @YES,
        (id)kSecUseDataProtectionKeychain : @YES,
        (id)kSecMatchLimit : (id)kSecMatchLimitAll,
        (id)kSecReturnAttributes : @YES,
    }, &found);
    if (status == errSecItemNotFound) return @[];
    if (status) return complain("%s: keychain error %d", group.UTF8String, (int)status), nil;
    return CFBridgingRelease(found);
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!iCloudAccount() || !synced()) return 1;
        NSArray *passwords = items(kSecClassInternetPassword, @"com.apple.cfnetwork"), *passkeys = items(kSecClassKey, @"com.apple.webkit.webauthn");
        if (!passwords || !passkeys) return 1;
        NSMutableArray<NSString *> *lines = [NSMutableArray new];
        for (NSDictionary *item in passwords)
            [lines addObject:[NSString stringWithFormat:@"%@  %@", item[(id)kSecAttrServer] ?: @"(no site)", item[(id)kSecAttrAccount] ?: @""]];
        // A passkey's label is its site; its user is in a part of it that is not a plain attribute.
        for (NSDictionary *item in passkeys) [lines addObject:[NSString stringWithFormat:@"%@  (passkey)", item[(id)kSecAttrLabel] ?: @"(no site)"]];
        for (NSString *line in [lines sortedArrayUsingSelector:@selector(localizedStandardCompare:)]) printf("%s\n", line.UTF8String);
        printf("\n%lu passwords, %lu passkeys\n", (unsigned long)passwords.count, (unsigned long)passkeys.count);
        return 0;
    }
}
