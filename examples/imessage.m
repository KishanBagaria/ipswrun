// iMessage guest: signs in to an Apple ID (appleid.h), registers this emulated Mac for iMessage with the
// release's own identityservicesd, and sends one message typed at the terminal. It goes to IDS, the layer
// under Messages that registers devices, finds the recipient's and encrypts to each, directly; Messages'
// own daemon (imagent) is not used.
//
// Registering makes the machine one of the account's iMessage devices, which Apple may tell the account's
// other devices of: the guest says so and waits for a yes first. It needs a device identity of its own
// (--identity), kept with the data volume so that the machine is the same device each run.
//
// It runs on --device VirtualMac2,1, whose keychain works, with secd (com.apple.securityd.xpc) started:
// identityservicesd keeps the registration in the data-protection keychain, and without secd it is lost at
// the end of the run. The hooks (ids-hooks.m) stand in for a user logged in at the screen.
//
//   make -C examples bin/imessage bin/ids-hooks.dylib
//   ipswrun --device VirtualMac2,1 --network --identity --data ~/appleid/{build} --home ~/appleid/{build}-home \
//     --hook identityservicesd=examples/bin/ids-hooks.dylib --hook apsd=examples/bin/ids-hooks.dylib \
//     --on-demand 'com.apple.identityservicesd.*' --on-demand com.apple.apsd --on-demand 'com.apple.aps.*' \
//     --on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed \
//     --on-demand 'com.apple.trustd*' --on-demand 'com.apple.accountsd.*' --on-demand 'com.apple.tccd*' \
//     --on-demand com.apple.SystemConfiguration.configd --on-demand com.apple.securityd.xpc \
//     --on-demand 'com.apple.ctkd.*' --on-demand 'com.apple.system.opendirectoryd.*' \
//     27.2.1 examples/bin/imessage
#import "appleid.h"

@interface NSObject (IDS)
// IDSService, IDSAccountController
- (instancetype)initWithService:(NSString *)service;
- (NSArray *)accounts;
// IDSAccountController
- (void)setupAccountWithLoginID:(NSString *)loginID password:(NSString *)password completionHandler:(void (^)(id account, BOOL succeeded, NSError *error))handler;
// IDSAccount
- (NSString *)loginID;
- (int)registrationStatus;
- (int)registrationError;
- (NSArray *)accountRegisteredURIs;
- (NSString *)prefixedURI;
- (void)registerAccount;
- (NSArray *)vettedAliases;
- (NSArray *)aliasStrings;
- (void)addAliases:(NSArray *)aliases;
- (void)validateAliases:(NSArray *)aliases;
// IDSService
- (BOOL)sendMessage:(NSDictionary *)message fromAccount:(id)account toDestinations:(NSSet *)destinations priority:(long long)priority
            options:(NSDictionary *)options identifier:(NSString **)identifier error:(NSError **)error;
@end

static NSString *const madrid = @"com.apple.madrid"; // iMessage's service in IDS

// One of the keys IDS exports for what it is told with a message.
static NSString *idsKey(const char *name) {
    NSString *__strong *key = (NSString *__strong *)dlsym(RTLD_DEFAULT, name);
    if (!key) fprintf(stderr, "IDS has no %s\n", name), exit(1);
    return *key;
}

// The handles registered for the account, as identityservicesd tells its clients: mailto:someone@example.com.
// (registeredURIs reads them from identityservicesd's own keychain item, which only its keychain groups open.)
static NSArray *registered(id account) {
    NSMutableArray *uris = [NSMutableArray array];
    for (id u in [account accountRegisteredURIs]) [uris addObject:[u prefixedURI]];
    return uris;
}

// The account's iMessage account in IDS, once it has handles registered.
static id registeredAccount(id controller, NSString *appleID) {
    for (int waited = 0; waited < 1800; waited += 5) {
        for (id account in [controller accounts]) {
            if (![[account loginID] isEqualToString:appleID]) continue;
            if (registered(account).count) return account;
            // IDS registers only addresses chosen for iMessage, as in Messages' settings, and of them only those
            // Apple has confirmed. The account's email is chosen, and sent to be confirmed as Messages' Verify
            // does: IDS lists none as confirmed before the machine is registered, so it is sent either way, and
            // Apple mails a link only if the address is not confirmed yet.
            static BOOL chosen;
            if (!chosen && (chosen = YES)) {
                if (![[account aliasStrings] containsObject:appleID]) [account addAliases:@[ appleID ]];
                if (![[account vettedAliases] containsObject:appleID]) {
                    [account validateAliases:@[ appleID ]];
                    printf("If Apple mails %s a link to confirm it for iMessage, open it, and the registration goes on.\n",
                           appleID.UTF8String);
                }
            }
            if (waited % 60 == 0)
                fprintf(stderr, "(registration: status %d, error %d)\n", [account registrationStatus], [account registrationError]);
            // A registration this run saw under way that then failed (status -1 with an error, as when the
            // sign-in's token has expired and IDS gets an empty authentication token) is not tried again: the
            // saved sign-in is forgotten, so the next run signs in afresh.
            static BOOL underWay;
            if ([account registrationStatus] >= 0) underWay = YES;
            if (underWay && [account registrationStatus] == -1 && [account registrationError] != -1) {
                forgetAppleAccount();
                fprintf(stderr, "the registration failed (error %d): run again to sign in afresh\n", [account registrationError]);
                return nil;
            }
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:5]];
    }
    return nil;
}

// A handle as IDS names one: tel:+15555550123 or mailto:someone@example.com.
static NSString *uri(NSString *handle) {
    if ([handle hasPrefix:@"tel:"] || [handle hasPrefix:@"mailto:"]) return handle;
    return [handle containsString:@"@"] ? [@"mailto:" stringByAppendingString:handle] : [@"tel:" stringByAppendingString:handle];
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!framework("IDS")) return 1;
        NSDictionary *appleAccountInfo = appleAccount();
        if (!appleAccountInfo) return 1;
        NSString *appleID = appleAccountInfo[@"appleID"];

        id controller = [NSClassFromString(@"IDSAccountController") alloc];
        controller = [controller initWithService:madrid];
        id account = nil;
        for (id a in [controller accounts]) {
            if ([[a loginID] isEqualToString:appleID]) account = a;
        }
        if (!account || !registered(account).count) {
            if (!account) {
                printf("Registering adds this emulated Mac to %s as an iMessage device. Apple may tell the account's\n"
                       "other devices that a new Mac signed in, and it stays listed until removed in the account's settings.\n",
                       appleID.UTF8String);
                NSString *yes = ask("Register it? (yes/no) ", NO);
                if (![yes isEqualToString:@"yes"]) return 1;
            }
            // The password-equivalent token AuthKit gave for the sign-in stands for the password, so the
            // two-factor code is not asked again.
            // IDS answers on the main thread, so it is waited for by running the main run loop (waitFor,
            // which blocks the thread, would never see the answer). For an account it already has, IDS
            // only takes the new token and never answers, so then nothing is waited for.
            __block NSError *error = nil;
            __block BOOL answered = account != nil;
            [controller setupAccountWithLoginID:appleID
                                       password:appleAccountInfo[@"pet"]
                              completionHandler:^(id a, BOOL succeeded, NSError *e) {
                                  error = e;
                                  answered = YES;
                              }];
            while (!answered) [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:1]];
            if (error) return fprintf(stderr, "IDS sign-in failed: %s\n", error.description.UTF8String), 1;
        }
        fprintf(stderr, "(waiting for the registration)\n");
        account = registeredAccount(controller, appleID);
        if (!account) return fprintf(stderr, "the account did not register\n"), 1;
        printf("Registered as %s\n", [[registered(account) componentsJoinedByString:@", "] UTF8String]);

        NSString *to = ask("To (phone number or email): ", NO);
        NSString *text = ask("Message: ", NO);
        if (!to || !text) return 1;
        NSString *from = registered(account).firstObject;
        // A message as Messages encodes it: its text, everyone in the conversation, and its own and the
        // conversation's identifiers.
        NSDictionary *message = @{
            @"t" : text,
            @"p" : @[ uri(to), from ],
            @"r" : NSUUID.UUID.UUIDString,
            @"gid" : NSUUID.UUID.UUIDString,
            @"v" : @"1",
            @"pv" : @0,
            @"gv" : @"8",
        };
        NSData *payload = [NSPropertyListSerialization dataWithPropertyList:message format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
        id service = [[NSClassFromString(@"IDSService") alloc] initWithService:madrid];
        NSString *identifier = nil;
        NSError *error = nil;
        BOOL sent = [service sendMessage:@{}
                             fromAccount:account
                          toDestinations:[NSSet setWithObject:uri(to)]
                                priority:300
                                 options:@{
                                     idsKey("IDSSendMessageOptionCommandKey") : @100,
                                     idsKey("IDSSendMessageOptionDataToEncryptKey") : payload,
                                     // The message is the top level of what is sent, not a field of it, as Messages' iMessage
                                     // service sends one: it is empty here, and all of it is in what is encrypted.
                                     idsKey("IDSSendMessageOptionTopLevelDictionaryKey") : @YES,
                                 }
                              identifier:&identifier
                                   error:&error];
        if (!sent) return fprintf(stderr, "sending failed: %s\n", error.description.UTF8String), 1;
        printf("Sent (%s)\n", identifier.UTF8String);
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:30]];
        return 0;
    }
}
