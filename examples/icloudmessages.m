// Messages in iCloud guest: signs the emulated Mac in to iCloud as System Settings does (with appleid.h's
// AuthKit context), and reads records of the account's Messages in iCloud from CloudKit with the
// release's own CloudKit framework and cloudd, as Messages' daemon does: the container com.apple.messages.cloud,
// whose zones (messageManateeZone, chatManateeZone) are end-to-end encrypted with the account's Messages3 keys,
// which cloudd decrypts with. Messages' own daemon (imagent) and its database are not used, and Messages in
// iCloud is not turned on or changed: the records are only read.
//
//   examples/run.sh icloudmessages [records of each zone]   as they are, from the zone's beginning
//   examples/run.sh icloudmessages all        every message, a conversation at a time, the latest last
//   examples/run.sh icloudmessages new        those that came, or were changed, since the last all or new
//   examples/run.sh icloudmessages devices    the devices that can let this machine in to those keys
//   examples/run.sh icloudmessages trust      have one let it in, by its passcode, which is asked for
#import "icloud.h"
#import "gzip.h"

@interface NSObject (ICloudMessages)
// CDPContext, CDPStateController, CDPDevice (CoreCDP)
+ (instancetype)contextForPrimaryAccount;
- (instancetype)initWithContext:(id)context;
- (void)fetchEscrowRecordDevicesWithContext:(id)context usingCache:(BOOL)cache completion:(void (^)(NSArray *devices, NSError *error))completion;
- (NSString *)localizedName;
- (NSString *)model;
- (NSDate *)recordDate;
- (NSUInteger)remainingAttempts;
- (NSUInteger)recoveryStatus;
- (BOOL)hasNumericSecret;
- (NSNumber *)numericSecretLength;
- (BOOL)isCurrentDevice;
- (NSUInteger)localSecretType;
// CDPLocalSecret
- (instancetype)initWithValidatedSecret:(NSString *)secret secretType:(NSUInteger)type;
- (void)setUiProvider:(id)provider;
- (void)repairCloudDataProtectionStateWithCompletion:(void (^)(BOOL succeeded, NSError *error))completion;
// CDPRemoteDeviceSecretValidator
- (void)validateSecret:(NSString *)secret devices:(NSArray *)devices type:(NSUInteger)type withCompletion:(void (^)(BOOL, BOOL, NSError *))completion;
- (void)cancelValidationWithError:(NSError *)error;
// IMSharedUtilitiesProtoCloudKitEncryptedMessage
- (NSString *)messageBody;
@end

static void printField(NSString *key, id value) {
    NSString *shown = [value isKindOfClass:NSData.class] ? [NSString stringWithFormat:@"<%lu bytes>", (unsigned long)[value length]] : [value description];
    if (shown.length > 300) shown = [NSString stringWithFormat:@"<%lu characters>", (unsigned long)shown.length];
    printf("  %s: %s\n", key.UTF8String, [shown stringByReplacingOccurrencesOfString:@"\n" withString:@" "].UTF8String);
}

// A message's text, which is in its msgProto: gzip data that Messages' own class reads.
static NSString *textOf(NSDictionary *fields) {
    NSData *proto = fields[@"msgProto"];
    if (![proto isKindOfClass:NSData.class] || !framework("IMSharedUtilities")) return nil;
    return [(id)[[NSClassFromString(@"IMSharedUtilitiesProtoCloudKitEncryptedMessage") alloc] initWithData:gunzip(proto)] messageBody];
}

// A line a field: data, and values of more than a few hundred characters, are given by their size.
static void printRecord(CKRecord *record) {
    printf("%s %s (modified %s)\n", record.recordType.UTF8String, record.recordID.recordName.UTF8String,
           record.modificationDate.description.UTF8String);
    NSDictionary *fields = fieldsOf(record);
    for (NSString *key in [fields.allKeys sortedArrayUsingSelector:@selector(compare:)]) printField(key, fields[key]);
    NSString *text = textOf(fields);
    if (text) printf("  text: %s\n", text.UTF8String);
}

// Where the last all or new ended in the messages' zone, kept in the machine's home.
static NSString *tokenPath(void) { return [accountPath().stringByDeletingLastPathComponent stringByAppendingPathComponent:@"icloudmessages-token"]; }

static NSString *text(id value) { return [value isKindOfClass:NSString.class] && [value length] ? value : nil; }

// Every message, or those since the last time, by conversation: the one with the latest message is last, and so is
// its latest message.
static int printConversations(CKDatabase *db, BOOL onlyNew) {
    CKServerChangeToken *token = nil;
    if (onlyNew) {
        NSData *kept = [NSData dataWithContentsOfFile:tokenPath()];
        token = kept ? [NSKeyedUnarchiver unarchivedObjectOfClass:CKServerChangeToken.class fromData:kept error:nil] : nil;
        if (!token) printf("(nothing says where the last time ended: every message is read)\n");
    }
    // A message's chatID is its chat's guid, or a group's gid. The blocks run one at a time, and are done with
    // when fetchZone returns.
    NSMutableDictionary<NSString *, NSDictionary *> *chats = [NSMutableDictionary new];
    NSMutableDictionary<NSString *, NSMutableArray<NSDictionary *> *> *talks = [NSMutableDictionary new];
    if (!fetchZone(db, @"chatManateeZone", nil, 0, NULL, ^(CKRecord *record) {
            NSDictionary *fields = fieldsOf(record);
            for (NSString *key in @[ @"gid", @"guid" ])
                if (text(fields[key])) chats[fields[key]] = fields;
        }))
        return 1;
    if (!fetchZone(db, @"messageManateeZone", nil, 0, &token, ^(CKRecord *record) {
            NSDictionary *fields = fieldsOf(record);
            NSString *chat = text(fields[@"chatID"]) ?: @"";
            chat = text(chats[chat][@"guid"]) ?: chat;
            if (!talks[chat]) talks[chat] = [NSMutableArray new];
            [talks[chat] addObject:@{@"time" : fields[@"time"] ?: @0, @"text" : textOf(fields) ?: @"(no text)",
                                     // IMMessageFlags' from-me bit; such a message has no sender
                                     @"from" : [fields[@"flags"] longLongValue] & 4 ? @"me" : text(fields[@"sender"]) ?: @"?"}];
        })) {
        if (onlyNew) complain("nothing was marked as read: the next new starts where this one did");
        return 1;
    }

    NSSortDescriptor *byTime = [NSSortDescriptor sortDescriptorWithKey:@"time" ascending:YES];
    for (NSString *chat in talks) [talks[chat] sortUsingDescriptors:@[ byTime ]];
    NSArray *order = [talks keysSortedByValueUsingComparator:^(NSArray *a, NSArray *b) {
        return [[a.lastObject objectForKey:@"time"] compare:[b.lastObject objectForKey:@"time"]];
    }];
    NSUInteger total = 0;
    for (NSString *chat in order) {
        NSDictionary *fields = chats[chat];
        printf("\n%s (%s)\n", (text(fields[@"name"]) ?: text(fields[@"cid"]) ?: chat).UTF8String, (text(fields[@"svc"]) ?: @"no chat record").UTF8String);
        for (NSDictionary *m in talks[chat]) {
            // The time is of nanoseconds from 2001. An attachment is U+FFFC in the text.
            NSString *when = stamp([NSDate dateWithTimeIntervalSinceReferenceDate:[m[@"time"] longLongValue] / 1e9]);
            NSString *said = [m[@"text"] stringByReplacingOccurrencesOfString:@"\uFFFC" withString:@"(attachment)"];
            printf("  %s  %s: %s\n", when.UTF8String, [m[@"from"] UTF8String],
                   [said stringByReplacingOccurrencesOfString:@"\n" withString:@"\n      "].UTF8String);
            total++;
        }
    }
    printf("\n%lu messages in %lu conversations; times are of %s\n", (unsigned long)total, (unsigned long)talks.count, NSTimeZone.localTimeZone.name.UTF8String);
    NSData *kept = token ? [NSKeyedArchiver archivedDataWithRootObject:token requiringSecureCoding:YES error:nil] : nil;
    if (![kept writeToFile:tokenPath() atomically:YES]) return complain("where this ended could not be kept"), 1;
    return 0;
}

// The account's devices whose passcode lets another into its iCloud Keychain circle, as Apple's escrow service
// lists them. It is only read.
static NSArray *escrowDevices(void) {
    if (!framework("CoreCDP")) return nil;
    id context = [NSClassFromString(@"CDPContext") contextForPrimaryAccount];
    id controller = [[NSClassFromString(@"CDPStateController") alloc] initWithContext:context];
    if (!context || !controller) return complain("CoreCDP has no context for the account, or no CDPStateController"), nil;
    __block NSArray *devices = nil;
    __block NSError *error = nil;
    BOOL answered = runUntilDone(60, ^(dispatch_block_t done) {
        [controller fetchEscrowRecordDevicesWithContext:context usingCache:NO completion:^(NSArray *d, NSError *e) {
            devices = d, error = e;
            done();
        }];
    });
    if (!answered || error) return complain("the account's devices: %s", answered ? error.description.UTF8String : "no answer in a minute"), nil;
    return devices ?: @[];
}

// The first of them that can let this machine in with five attempts or more left, or nil.
static id usableDevice(NSArray *devices) {
    for (id d in devices)
        if (![d isCurrentDevice] && [d remainingAttempts] >= 5) return d;
    return nil;
}

static int printDevices(void) {
    NSArray *devices = escrowDevices();
    if (!devices) return 1;
    printf("%lu devices whose passcode can let this machine in\n", (unsigned long)devices.count);
    for (id d in devices)
        printf("  %s (%s), recorded %s, %s passcode, %lu attempts left, recovery status %lu, secret type %lu%s\n", [d localizedName].UTF8String, [d model].UTF8String,
               [d recordDate].description.UTF8String, [d hasNumericSecret] ? [NSString stringWithFormat:@"%@-digit", [d numericSecretLength]].UTF8String : "alphanumeric",
               (unsigned long)[d remainingAttempts], (unsigned long)[d recoveryStatus], (unsigned long)[d localSecretType], [d isCurrentDevice] ? ", this machine" : "");
    return 0;
}

// What cdpd asks the user for while it lets the machine in (CDPStateUIProvider, whose types its metadata gives):
// the passcode of one of the account's devices, which is asked for at the terminal, once a run, and only given
// to CDP to check, as System Settings' sheet does. Anything else it asks for is said and cancelled.
@interface TrustProvider : NSObject
@end
@implementation TrustProvider {
    BOOL _asked;
    id _own;
}
static NSError *declined(const char *what) {
    printf("cdpd asked for %s, which is not given\n", what);
    return [NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError userInfo:nil];
}
- (void)askFor:(NSArray *)devices with:(id)validator {
    id device = usableDevice(devices);
    NSString *passcode = nil;
    if (device && !_asked) {
        _asked = YES;
        printf("The passcode of the account's %s (%s) lets this machine in to its end-to-end encrypted data; %lu attempts are left.\n",
                [device localizedName].UTF8String, [device model].UTF8String, (unsigned long)[device remainingAttempts]);
        passcode = ask("Its passcode (empty to stop): ", YES);
    }
    if (!passcode.length) return [validator cancelValidationWithError:declined("a device's passcode")];
    [validator validateSecret:passcode devices:@[ device ] type:[device localSecretType] withCompletion:^(BOOL valid, BOOL second, NSError *error) {
        printf("CDP's answer to the passcode: %d, %d, %s\n", valid, second, error.description.UTF8String ?: "no error");
        if (!valid) [validator cancelValidationWithError:error ?: declined("the passcode again")];
    }];
}
- (void)cdpContext:(id)context promptForRemoteSecretWithDevices:(NSArray *)devices offeringRemoteApproval:(BOOL)approval validator:(id)validator {
    [self askFor:devices with:validator];
}
- (void)cdpRecoveryFlowContext:(id)context promptForRemoteSecretWithDevices:(NSArray *)devices validator:(id)validator {
    [self askFor:devices with:validator];
}
- (void)cdpContext:(id)context promptForICSCWithIsNumeric:(BOOL)numeric numericLength:(NSNumber *)length isRandom:(BOOL)random validator:(id)validator {
    [validator cancelValidationWithError:declined("an iCloud security code")];
}
- (void)cdpContext:(id)context promptForAdoptionOfMultipleICSC:(void (^)(BOOL, NSError *))completion {
    completion(NO, declined("one code for all devices"));
}
- (void)cdpContext:(id)context promptForBeneficiaryAccessKeyWithCompletion:(void (^)(id, NSError *))completion {
    completion(nil, declined("an inheritance key"));
}
- (void)cdpContext:(id)context promptForInteractiveAuthenticationWithCompletion:(void (^)(NSDictionary *, NSError *))completion {
    completion(nil, declined("the Apple ID's password"));
}
// This machine's own password: CDP keeps a recovery record of the account's with it, which lets another device in
// as the passcode of one of the account's lets this one. The emulated user's is empty, which would let in anyone
// signed in to the Apple ID, so another is chosen, which only CDP is told.
- (void)ownSecret:(void (^)(id, NSError *))completion {
    if (!_own) {
        printf("CDP keeps a recovery record on the account that this machine's password opens. Choose one for it, of 12 characters or more, and keep it. It is not the passcode of one of your devices, which is asked for after it.\n");
        NSString *password = nil;
        while (!password) {
            password = ask("New password for this machine (empty to stop): ", YES);
            if (!password) return completion(nil, declined("this machine's password"));
            if (password.length < 12) printf("That is %lu characters: it takes 12 or more.\n", (unsigned long)password.length), password = nil;
            else if (![ask("Again: ", YES) isEqualToString:password]) printf("The two are not the same.\n"), password = nil;
        }
        // Type 2 is a Mac's password, and 1 a passcode (CDPLocalizedStringBuilder's _PASSWORD and _PASSCODE).
        _own = [[NSClassFromString(@"CDPLocalSecret") alloc] initWithValidatedSecret:password secretType:2];
    }
    completion(_own, nil);
}
- (void)cdpContext:(id)context createLocalSecretWithCompletion:(void (^)(id, NSError *))completion { [self ownSecret:completion]; }
- (void)cdpContext:(id)context promptForLocalSecretWithCompletion:(void (^)(id, NSError *))completion { [self ownSecret:completion]; }
- (void)cdpContext:(id)context presentRemoteApprovalWithCompletion:(void (^)(BOOL, NSError *))completion {
    completion(NO, declined("another device's approval"));
}
@end

// Has this machine let in to the account's circle of trusted devices by the passcode of one of them. cdpd would
// make a new circle where there is no device to be let in by: it is not asked to do anything then, and run.sh
// has it refuse to (cdp-hooks.m).
static int trust(void) {
    NSArray *devices = escrowDevices();
    if (!devices) return 1;
    if (!usableDevice(devices)) return printf("none of the account's devices can let this machine in with five attempts or more left\n"), 1;
    printf("This machine will be one of the account's trusted devices, and its iCloud Keychain's keys will be kept in the run's --home and --data.\n"
           "First a password is chosen for this machine; then the passcode of one of the account's devices is asked for.\n");
    if (![ask("Let it in? (yes to go on): ", NO) isEqualToString:@"yes"]) return printf("nothing was changed\n"), 1;

    id controller = [[NSClassFromString(@"CDPStateController") alloc] initWithContext:[NSClassFromString(@"CDPContext") contextForPrimaryAccount]];
    if (!controller) return printf("CoreCDP has no CDPStateController\n"), 1;
    TrustProvider *provider = [TrustProvider new];
    [controller setUiProvider:provider];
    __block BOOL ok = NO;
    __block NSError *error = nil;
    BOOL done = runUntilDone(600, ^(dispatch_block_t finished) {
        [controller repairCloudDataProtectionStateWithCompletion:^(BOOL succeeded, NSError *e) {
            ok = succeeded, error = e;
            finished();
        }];
    });
    if (!done) return printf("cdpd did not answer in ten minutes\n"), 1; // what it answers later is not read
    printf("%s%s%s\n", ok ? "cdpd says this machine is let in" : "cdpd did not let this machine in", error ? ": " : "", error ? error.description.UTF8String : "");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *what = argc > 1 ? argv[1] : "10";
        BOOL devices = !strcmp(what, "devices"), letIn = !strcmp(what, "trust"), onlyNew = !strcmp(what, "new"), talks = onlyNew || !strcmp(what, "all");
        char *end;
        long limit = strtol(what, &end, 10);
        if (argc > 2 || (!devices && !letIn && !talks && (*end || limit < 1 || limit > 100000))) return fprintf(stderr, "usage: icloudmessages [records of each zone | all | new | devices | trust]\n"), 2;
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!iCloudAccount()) return 1;
        if (devices) return printDevices();
        if (letIn) return trust();

        // Of imagent's entitlements cloudd needs two: without cloudkit.buddyAccess it never answers here, and
        // without imagent's application identifier it says the client has no application ID.
        CKContainer *messages = container(@"com.apple.messages.cloud", nil);
        __block CKAccountStatus status = CKAccountStatusCouldNotDetermine;
        __block NSError *error = nil;
        BOOL answered = runUntilDone(60, ^(dispatch_block_t done) {
            [messages accountStatusWithCompletionHandler:^(CKAccountStatus s, NSError *e) {
                status = s, error = e;
                done();
            }];
        });
        if (!answered) return complain("CloudKit did not say in a minute whether the account can be used"), 1;
        // CKAccountStatusTemporarilyUnavailable (4, of macOS 12) is what cloudd says of a machine that is not one of
        // the account's trusted devices, and also of one that is, whose requests are answered all the same.
        if (status == 4) printf("(CloudKit says the account is temporarily unavailable; its zones are asked for anyway)\n");
        else if (status != CKAccountStatusAvailable)
            return complain("CloudKit account status %ld: %s", (long)status, error.description.UTF8String ?: "no error"), 1;

        // The zones are asked for by name: a list of the account's zones leaves out those whose keys this machine
        // has not got yet, which cloudd has protectedcloudkeysyncing fetch when one of them is asked for.
        CKDatabase *db = messages.privateCloudDatabase;
        if (talks) return printConversations(db, onlyNew);
        void (^print)(CKRecord *) = ^(CKRecord *record) { printRecord(record); };
        BOOL ok = fetchZone(db, @"chatManateeZone", nil, limit, NULL, print);
        ok = fetchZone(db, @"messageManateeZone", nil, limit, NULL, print) && ok;
        return ok ? 0 : 1;
    }
}
