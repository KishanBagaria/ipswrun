// iMessage guest: signs in to an Apple ID (appleid.h), registers this emulated Mac for iMessage with the
// release's own identityservicesd, and sends one message typed at the terminal. It goes to IDS, the layer
// under Messages that registers devices, finds the recipient's and encrypts to each, directly; Messages'
// own daemon (imagent) is not used. With "listen" it prints the messages that come in the place of sending one,
// and sends each line typed as a reply to the conversation of the last.
//
// Registering makes the machine one of the account's iMessage devices, which Apple may tell the account's
// other devices of: the guest says so and waits for a yes first. It needs a device identity of its own
// (--identity), kept with the data volume so that the machine is the same device each run.
//
// It runs on --device VirtualMac2,1, whose keychain works, with secd (com.apple.securityd.xpc) started:
// identityservicesd keeps the registration in the data-protection keychain, and without secd it is lost at
// the end of the run. The hooks (ids-hooks.m) stand in for a user logged in at the screen.
//
//   examples/run.sh imessage           sends one message typed at the terminal
//   examples/run.sh imessage listen    prints those that come, and sends what is typed as replies
#import "appleid.h"
#import "gzip.h"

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
- (instancetype)initWithService:(NSString *)service commands:(NSSet *)commands;
- (void)addDelegate:(id)delegate queue:(dispatch_queue_t)queue;
- (BOOL)sendBatchMessageProcessedContext:(id)processed;
// IDSBatchMessageProcessedContext
- (instancetype)initWithBatchMessageContext:(id)context;
// IDSIncomingBatchMessage, IDSIncomingMessage, IDSMessageContext
- (id)context;
- (NSArray *)messages;
- (NSData *)decryptedData;
- (id)messageContext;
- (NSString *)fromID;
- (NSDate *)serverReceivedTime;
- (NSString *)originalGUID;
// IMDiMessageIDSDelegate (IMDaemonCore)
+ (NSDictionary *)commandHandlerRegistry;
@end

static NSString *const madrid = @"com.apple.madrid"; // iMessage's service in IDS

// One of the keys IDS exports for what it is told with a message.
static NSString *idsKey(const char *name) {
    NSString *key = constant(name);
    if (!key) complain("IDS has no %s", name), exit(1);
    return key;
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
    BOOL chosen = NO, underWay = NO;
    for (int waited = 0; waited < 1800; waited += 5) {
        for (id account in [controller accounts]) {
            if (![[account loginID] isEqualToString:appleID]) continue;
            if (registered(account).count) return account;
            // IDS registers only addresses chosen for iMessage, as in Messages' settings, and of them only those
            // Apple has confirmed. The account's email is chosen, and sent to be confirmed as Messages' Verify
            // does: IDS lists none as confirmed before the machine is registered, so it is sent either way, and
            // Apple mails a link only if the address is not confirmed yet.
            if (!chosen) {
                chosen = YES;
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
            if ([account registrationStatus] >= 0) underWay = YES;
            if (underWay && [account registrationStatus] == -1 && [account registrationError] != -1) {
                forgetAppleAccount();
                complain("the registration failed (error %d): run again to sign in afresh", [account registrationError]);
                return nil;
            }
        }
        runFor(5);
    }
    return nil;
}

// A handle as IDS names one: tel:+15555550123 or mailto:someone@example.com.
static NSString *uri(NSString *handle) {
    if ([handle hasPrefix:@"tel:"] || [handle hasPrefix:@"mailto:"]) return handle;
    return [handle containsString:@"@"] ? [@"mailto:" stringByAppendingString:handle] : [@"tel:" stringByAppendingString:handle];
}

// Sends a message to a conversation: everyone in it but this account, and its identifier.
static BOOL sendText(id service, id account, NSString *from, NSArray *to, NSString *conversation, NSString *text) {
    // A message as Messages encodes it: its text, everyone in the conversation, and its own and the
    // conversation's identifiers.
    NSDictionary *message = @{
        @"t" : text,
        @"p" : [to arrayByAddingObject:from],
        @"r" : NSUUID.UUID.UUIDString,
        @"gid" : conversation,
        @"v" : @"1",
        @"pv" : @0,
        @"gv" : @"8",
    };
    NSData *payload = [NSPropertyListSerialization dataWithPropertyList:message format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    NSString *identifier = nil;
    NSError *error = nil;
    BOOL sent = [service sendMessage:@{}
                         fromAccount:account
                      toDestinations:[NSSet setWithArray:to]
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
    if (sent) printf("Sent (%s)\n", identifier.UTF8String);
    else complain("not sent: %s", error.description.UTF8String);
    return sent;
}

// A sender's handle as this account's are named, without the token of the device IDS says it was sent from.
static NSString *handle(NSString *sender) {
    CFStringRef (*address)(CFStringRef) = (CFStringRef (*)(CFStringRef))dlsym(RTLD_DEFAULT, "IDSCopyAddressDestinationForDestination");
    if (!address) complain("IDS has no IDSCopyAddressDestinationForDestination"), exit(1);
    return sender ? CFBridgingRelease(address((__bridge CFStringRef)sender)) : nil;
}

static NSString *name(NSString *uri) {
    NSRange colon = [uri rangeOfString:@":"];
    return colon.location == NSNotFound ? uri : [uri substringFromIndex:colon.location + 1];
}

// What a decrypted message says, which is a property list, gzipped or not.
static id unpacked(id message) {
    if (![message isKindOfClass:NSData.class]) return message;
    return [NSPropertyListSerialization propertyListWithData:gunzip(message) ?: message options:0 format:NULL error:nil];
}

// Prints the messages that come, which IDS gives it as it does Messages' daemon (IMDiMessageIDSDelegate), and
// sends what is typed to the conversation of the last.
@interface Listener : NSObject
@property id idsService, account;
@property NSArray *own;           // the account's handles
@property NSArray *others;        // who else is in the last message's conversation
@property NSString *conversation; // and its identifier
@end
@implementation Listener
// IDS gives a message by itself, or several as a batch.
- (void)service:(id)service account:(id)account incomingTopLevelMessage:(NSDictionary *)message fromID:(NSString *)sender messageContext:(id)context {
    [self take:unpacked(message[@"IDSIncomingMessageDecryptedData"]) context:context];
}
- (void)service:(id)service account:(id)account incomingBatchMessage:(id)batch {
    for (id incoming in [batch messages]) {
        [self take:unpacked([incoming decryptedData]) context:[incoming messageContext]];
    }
    // IDS is told that the batch was dealt with, as Messages' daemon tells it.
    id processed = [NSClassFromString(@"IDSBatchMessageProcessedContext") alloc];
    if (![service sendBatchMessageProcessedContext:[processed initWithBatchMessageContext:[batch context]]])
        complain("IDS was not told that a batch of messages was dealt with");
}
- (void)take:(NSDictionary *)message context:(id)context {
    // Receipts, typing and the like have no text.
    if (![message isKindOfClass:NSDictionary.class] || ![message[@"t"] isKindOfClass:NSString.class]) return;
    // A message that waited for this machine can come more than once.
    static NSMutableSet *seen;
    if (!seen) seen = [NSMutableSet set];
    if ([context originalGUID]) {
        if ([seen containsObject:[context originalGUID]]) return;
        [seen addObject:[context originalGUID]];
    }
    NSString *from = handle([context fromID]);
    BOOL mine = [self.own containsObject:from];
    printf("%s  %s: %s\n", stamp([context serverReceivedTime] ?: NSDate.date).UTF8String, mine ? "me" : name(from).UTF8String,
           [message[@"t"] stringByReplacingOccurrencesOfString:@"\uFFFC" withString:@"(attachment)"].UTF8String);
    if (![message[@"p"] isKindOfClass:NSArray.class] || ![message[@"gid"] isKindOfClass:NSString.class]) return;
    NSMutableArray *others = [message[@"p"] mutableCopy];
    [others removeObjectsInArray:self.own];
    if (!others.count) return;
    NSString *conversation = message[@"gid"];
    if (![conversation isEqual:self.conversation] || ![others isEqual:self.others])
        printf("(what you type now goes to %s)\n", [[others valueForKey:@"description"] componentsJoinedByString:@", "].UTF8String);
    self.others = others, self.conversation = conversation;
}
- (void)reply:(NSString *)line {
    if (!self.conversation) return (void)printf("(no message has come to reply to)\n");
    sendText(self.idsService, self.account, self.own.firstObject, self.others, self.conversation, line);
}
// The terminal is read off the main thread, which takes what comes.
- (void)readTerminal {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        char *typed = NULL;
        size_t size = 0;
        while (getline(&typed, &size, stdin) > 0) {
            NSString *line = [@(typed) stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if (line.length) dispatch_async(dispatch_get_main_queue(), ^{ [self reply:line]; });
        }
        free(typed);
    });
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL listening = argc == 2 && !strcmp(argv[1], "listen");
        if (argc > 1 && !listening) return fprintf(stderr, "usage: imessage [listen]\n"), 2;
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
        if (!registered(account).count) {
            if (!account) {
                printf("Registering adds this emulated Mac to %s as an iMessage device. Apple may tell the account's\n"
                       "other devices that a new Mac signed in, and it stays listed until removed in the account's settings.\n",
                       appleID.UTF8String);
                NSString *yes = ask("Register it? (yes/no) ", NO);
                if (![yes isEqualToString:@"yes"]) return 1;
            }
            // The password-equivalent token AuthKit gave for the sign-in stands for the password, so the
            // two-factor code is not asked again.
            // IDS answers on the main thread. For an account it already has, it only takes the new token and
            // never answers, so then nothing is waited for.
            __block NSError *error = nil;
            runUntilDone(0, ^(dispatch_block_t done) {
                [controller setupAccountWithLoginID:appleID
                                           password:appleAccountInfo[@"pet"]
                                  completionHandler:^(id a, BOOL succeeded, NSError *e) {
                                      error = e;
                                      done();
                                  }];
                if (account) done();
            });
            if (error) return complain("IDS sign-in failed: %s", error.description.UTF8String), 1;
        }
        fprintf(stderr, "(waiting for the registration)\n");
        account = registeredAccount(controller, appleID);
        if (!account) return complain("the account did not register"), 1;
        NSArray *own = registered(account);
        printf("Registered as %s\n", [own componentsJoinedByString:@", "].UTF8String);
        if (listening) {
            // IDS gives a client only the commands it says it takes: 100 is a message. What comes is given in
            // order, and one that no client takes, such as a receipt (102), keeps all after it waiting: so all
            // that Messages' daemon takes are, by its own table.
            NSArray *commands = framework("IMDaemonCore") ? [[NSClassFromString(@"IMDiMessageIDSDelegate") commandHandlerRegistry] allKeys] : nil;
            if (!commands.count) return complain("IMDaemonCore does not say what commands Messages takes"), 1;
            id service = [[NSClassFromString(@"IDSService") alloc] initWithService:madrid commands:[NSSet setWithArray:commands]];
            Listener *listener = [Listener new];
            listener.idsService = service, listener.account = account, listener.own = own;
            [service addDelegate:listener queue:dispatch_get_main_queue()];
            printf("(listening: a line you type is sent as a reply to the last message's conversation; control-C ends)\n");
            [listener readTerminal];
            for (;;) runFor(60);
        }
        id service = [[NSClassFromString(@"IDSService") alloc] initWithService:madrid];
        NSString *to = ask("To (phone number or email): ", NO);
        NSString *text = ask("Message: ", NO);
        if (!to || !text) return 1;
        if (!sendText(service, account, own.firstObject, @[ uri(to) ], NSUUID.UUID.UUIDString, text)) return 1;
        runFor(30);
        return 0;
    }
}
