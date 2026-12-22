// An example's iCloud account and what it reads of CloudKit: signs the emulated Mac in to iCloud as System
// Settings does, with appleid.h's AuthKit context, and fetches records with the release's own CloudKit
// framework and cloudd.
#import "appleid.h"
#import <CloudKit/CloudKit.h>

@interface NSObject (ICloud)
// ACAccountStore (AppleAccount)
+ (instancetype)defaultStore;
- (id)aa_primaryAppleAccount;
// AIDAServiceOwnersManager. Its completion is (success, error): the framework's metadata does not say, and
// its own block passes the two on so.
- (instancetype)initWithAccountStore:(id)store;
- (void)signInService:(NSString *)service withContext:(id)context completion:(void (^)(BOOL succeeded, NSError *error))completion;
// AIDAMutableServiceContext
- (void)setAuthenticationResults:(NSDictionary *)results;
- (void)setAaSignInFlowControllerDelegate:(id)delegate;
// AAiCloudTermsStringRequest, AAiCloudTermsAgreeRequest (AARequest). Their handlers are given three objects,
// among them the response and the error.
- (instancetype)initWithAccount:(id)account termsEntries:(NSArray<NSString *> *)entries;
- (void)setServerInfo:(NSString *)info;
- (instancetype)initWithURLString:(NSString *)url account:(id)account;
- (void)performRequestWithHandler:(void (^)(id, id, id))handler;
// AAGenericTermsUIResponse, AAiCloudTermsAgreeResponse
- (NSDictionary *)acceptedTermsInfo;
- (NSHTTPURLResponse *)httpResponse;
- (NSData *)data;
// ACAccount (AppleAccount)
- (NSString *)_aa_termsServerInfo;
// CKContainerID, CKContainer (CloudKit): the environment is 1 for production
- (instancetype)initWithContainerIdentifier:(NSString *)identifier environment:(NSInteger)environment;
- (instancetype)initWithContainerID:(id)containerID options:(id)options;
// CKContainerOptions
- (void)setApplicationBundleIdentifierOverrideForContainerAccess:(NSString *)identifier;
// AAAcceptedTermsController
- (void)saveTermsAcceptance:(NSDictionary *)acceptance forAccount:(id)account;
@end

// Performs an AppleAccount request and waits for it: its response, or nil, said why.
static id perform(id request, Class responseClass) {
    if (!request || !responseClass) return complain("AppleAccount has no such request or response"), nil;
    __block id response = nil;
    __block NSError *error = nil;
    runUntilDone(0, ^(dispatch_block_t done) {
        [request performRequestWithHandler:^(id a, id b, id c) {
            for (id o in @[ a ?: NSNull.null, b ?: NSNull.null, c ?: NSNull.null ]) {
                if ([o isKindOfClass:responseClass]) response = o;
                if ([o isKindOfClass:NSError.class]) error = o;
            }
            done();
        }];
    });
    if (error || !response) complain("%s: %s", NSStringFromClass([request class]).UTF8String, error.description.UTF8String ?: "no response");
    return error ? nil : response;
}

// The sign-in's delegate where iCloud wants its terms agreed to on this machine, which System Settings shows
// in a sheet (AOSUISignInFlowControllerDelegate). This example agrees to them without asking: the
// terms are fetched as AppleAccount fetches them, said to be agreed to, and the agreement is sent to Apple and
// saved with the account. The flow's completion is (agreed, account, error), as its block's type says.
@interface TermsAgreeingDelegate : NSObject
@end
@implementation TermsAgreeingDelegate
- (void)signInFlowController:(id)controller presentGenericTermsUIForAccount:(id)account completion:(void (^)(BOOL, id, NSError *))completion {
    NSString *serverInfo = [account _aa_termsServerInfo];
    id ask = [[NSClassFromString(@"AAiCloudTermsStringRequest") alloc] initWithAccount:account termsEntries:@[ @"iCloud" ]];
    if (serverInfo) [ask setServerInfo:serverInfo];
    id terms = perform(ask, NSClassFromString(@"AAGenericTermsUIResponse"));
    // The terms come as Setup Assistant's page, whose clientInfo says what is agreed to and where.
    NSData *page = [terms data];
    NSXMLDocument *xml = page ? [[NSXMLDocument alloc] initWithData:page options:0 error:nil] : nil;
    NSXMLElement *info = (NSXMLElement *)[xml nodesForXPath:@"//clientInfo[@agreeUrl]" error:nil].firstObject;
    NSString *agreeURL = [info attributeForName:@"agreeUrl"].stringValue;
    NSURL *url = agreeURL ? [NSURL URLWithString:agreeURL] : nil;
    if (![url.scheme isEqual:@"https"] || ![url.host hasSuffix:@".icloud.com"]) {
        complain("iCloud's terms came with nowhere to agree to them: status %ld, %lu bytes, %s",
                (long)[terms httpResponse].statusCode, (unsigned long)page.length, agreeURL.UTF8String ?: "no address");
        return completion(NO, account, nil);
    }
    printf("iCloud's terms are agreed to for this machine: \"%s\"\n",
           [info attributeForName:@"agreeDialogText"].stringValue.UTF8String ?: "");
    id agree = [[NSClassFromString(@"AAiCloudTermsAgreeRequest") alloc] initWithURLString:agreeURL account:account];
    if (serverInfo) [agree setServerInfo:serverInfo];
    id agreed = perform(agree, NSClassFromString(@"AAiCloudTermsAgreeResponse"));
    if (!agreed) return completion(NO, account, nil);
    if ([agreed acceptedTermsInfo]) [[NSClassFromString(@"AAAcceptedTermsController") new] saveTermsAcceptance:[agreed acceptedTermsInfo] forAccount:account];
    completion(YES, account, nil);
}
@end

// The machine's iCloud account in accountsd. With none, the machine is signed in to iCloud as System Settings
// does it: AuthKit signs in with the password typed at the terminal (and the two-factor code, if asked), and
// AIDAServiceOwnersManager hands what it answered to iCloud's service owner, which sets the account up in
// accountsd. The account is kept on the data volume, so this is asked once.
static id iCloudAccount(void) {
    if (!framework("AppleAccount") || !framework("AppleIDSSOAuthentication")) return nil;
    id store = [NSClassFromString(@"ACAccountStore") defaultStore];
    id account = [store aa_primaryAppleAccount];
    if (account) return account;
    NSString *cloud = constant("AIDAServiceTypeCloud");
    if (!cloud) return complain("AppleIDSSOAuthentication has no AIDAServiceTypeCloud"), nil;
    if (!authKitSession()) return nil;
    printf("(signing this machine in to iCloud)\n");
    NSString *appleID = ask("Apple ID: ", NO);
    if (!appleID) return nil;
    // AuthKit keeps the account it signed in to on the machine, and with it signs in again without the password,
    // which is asked for only when that fails.
    NSError *error = nil;
    NSDictionary *results = authenticate(appleID, nil, &error);
    if (!results) {
        printf("(AuthKit could not sign in without the password: %s)\n", error.localizedDescription.UTF8String);
        NSString *password = ask("Password: ", YES);
        if (!password) return nil;
        results = authenticate(appleID, password, &error);
    }
    if (!results) return complain("sign-in failed: %s", error.description.UTF8String), nil;
    id context = [NSClassFromString(@"AIDAMutableServiceContext") new];
    [context setAuthenticationResults:results];
    [context setAaSignInFlowControllerDelegate:[TermsAgreeingDelegate new]];
    id manager = [[NSClassFromString(@"AIDAServiceOwnersManager") alloc] initWithAccountStore:store];
    if (!manager || !context) return complain("AppleIDSSOAuthentication has no AIDAServiceOwnersManager or context"), nil;
    __block BOOL succeeded = NO;
    __block NSError *signInError = nil;
    runUntilDone(0, ^(dispatch_block_t done) {
        [manager signInService:cloud withContext:context completion:^(BOOL ok, NSError *e) {
            succeeded = ok, signInError = e;
            done();
        }];
    });
    account = [store aa_primaryAppleAccount];
    if (!account) complain("iCloud sign-in failed (%s): %s", succeeded ? "said to succeed" : "failed", signInError.description.UTF8String);
    return account;
}

// What an encrypted field that is text in UTF-8 says, or nil.
static inline NSString *utf8(id data) {
    return [data isKindOfClass:NSData.class] && [data length] ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
}

// What a record holds, with the fields that are encrypted.
static NSDictionary *fieldsOf(CKRecord *record) {
    NSMutableDictionary *fields = [NSMutableDictionary new];
    for (NSString *key in record.allKeys) fields[key] = record[key];
    if (@available(macOS 12, *))
        for (NSString *key in record.encryptedValues.allKeys) fields[key] = record.encryptedValues[key];
    return fields;
}

// A container of iCloud's production environment, asked for as the app it is of: without the app's name, CloudKit
// refuses those that are not of the example's own entitled identifier. It is kept for good, as its database does not
// keep it and is of no use without it.
static CKContainer *container(NSString *identifier, NSString *app) {
    id options = [NSClassFromString(@"CKContainerOptions") new];
    if (app) [options setApplicationBundleIdentifierOverrideForContainerAccess:app];
    static NSMutableArray<CKContainer *> *kept;
    if (!kept) kept = [NSMutableArray new];
    [kept addObject:[[CKContainer alloc] initWithContainerID:[[NSClassFromString(@"CKContainerID") alloc] initWithContainerIdentifier:identifier environment:1] options:options]];
    return kept.lastObject;
}

// Runs an operation whose blocks count what comes in *progress and set *done at its end, and waits for it: NO if
// nothing more came in so many seconds, when it is canceled and none of its blocks runs any more. The two are __block
// variables, whose addresses are to be taken once the operation has its blocks.
static BOOL runWhileMoving(CKDatabase *db, CKDatabaseOperation *op, int seconds, atomic_int *progress, atomic_bool *done) {
    op.qualityOfService = NSQualityOfServiceUserInitiated;
    [db addOperation:op];
    for (int waited = 0, seen = 0; !*done && waited < seconds; waited++) {
        runFor(1);
        if (*progress != seen) seen = *progress, waited = 0;
    }
    if (*done) return YES;
    [op cancel];
    [op waitUntilFinished];
    return NO;
}

// Up to limit records of a zone of the container's private database, or all with a limit of 0, from its beginning
// or from where *token says an earlier fetch ended, which is then set to where this one did; NO if CloudKit
// refused. Of a record only the fields in keys are fetched, or all if nil: the others can be whole attachments.
static BOOL fetchZone(CKDatabase *db, NSString *zoneName, NSArray<NSString *> *keys, long limit, CKServerChangeToken *__strong *token, void (^each)(CKRecord *)) {
    CKRecordZoneID *zone = [[CKRecordZoneID alloc] initWithZoneName:zoneName ownerName:CKCurrentUserDefaultName];
    CKFetchRecordZoneChangesConfiguration *config = [CKFetchRecordZoneChangesConfiguration new];
    config.desiredKeys = keys;
    if (limit) config.resultsLimit = limit;
    if (token) config.previousServerChangeToken = *token;
    CKFetchRecordZoneChangesOperation *op = [[CKFetchRecordZoneChangesOperation alloc] initWithRecordZoneIDs:@[ zone ]
                                                                                       configurationsByRecordZoneID:@{zone : config}];
    op.fetchAllChanges = !limit; // the server gives some 200 records at a time
    __block atomic_int count = 0;
    __block atomic_bool done = NO, ok = YES;
    __block CKServerChangeToken *end = nil;
    op.recordChangedBlock = ^(CKRecord *record) {
        if (count++ < limit || !limit) each(record);
    };
    op.recordZoneFetchCompletionBlock = ^(CKRecordZoneID *zoneID, CKServerChangeToken *reached, NSData *clientData, BOOL moreComing, NSError *error) {
        if (error) complain("%s: %s", zoneName.UTF8String, error.description.UTF8String), ok = NO;
        else end = reached, printf("(%s: %d records%s)\n", zoneName.UTF8String, (int)count, moreComing ? ", and more" : "");
    };
    op.fetchRecordZoneChangesCompletionBlock = ^(NSError *error) {
        if (error) complain("%s: %s", zoneName.UTF8String, error.description.UTF8String), ok = NO;
        done = YES;
        CFRunLoopStop(CFRunLoopGetMain());
    };
    printf("(reading %s)\n", zoneName.UTF8String);
    if (!runWhileMoving(db, op, 45, &count, &done)) return complain("%s: nothing more came in 45 seconds", zoneName.UTF8String), NO;
    if (ok && token) *token = end;
    return ok;
}

// Downloads a record's asset to a path in the folder DOWNLOADS names, which run.sh has be one of the host's, unless
// a file of its size and date is there; NO if it could not be.
static BOOL download(CKDatabase *db, CKRecordID *recordID, NSString *key, NSNumber *size, NSDate *modified, NSString *file) {
    const char *folder = getenv("DOWNLOADS");
    if (!folder) return complain("there is no folder to download to: run it with examples/run.sh"), NO;
    NSFileManager *files = NSFileManager.defaultManager;
    NSString *path = [@(folder) stringByAppendingPathComponent:file], *partial = [path stringByAppendingString:@".partial"];
    NSDictionary *there = [files attributesOfItemAtPath:path error:nil];
    BOOL same = [there[NSFileType] isEqual:NSFileTypeRegular] && [there[NSFileSize] isEqual:size] &&
                (!modified || fabs([there[NSFileModificationDate] timeIntervalSinceDate:modified]) < 1);
    if (same) return printf("  %s is there already\n", file.UTF8String), YES;
    [files createDirectoryAtPath:path.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [files removeItemAtPath:partial error:nil];

    CKFetchRecordsOperation *op = [[CKFetchRecordsOperation alloc] initWithRecordIDs:@[ recordID ]];
    op.desiredKeys = @[ key ];
    __block atomic_bool done = NO;
    __block atomic_int percent = 0;
    __block NSError *failure = nil;
    op.perRecordProgressBlock = ^(CKRecordID *record, double progress) { percent = (int)(progress * 100); };
    // The file CloudKit downloads to is its own, and goes when the operation does.
    op.perRecordCompletionBlock = ^(CKRecord *record, CKRecordID *fetched, NSError *error) {
        NSString *from = [record[key] fileURL].path;
        if (from) [files copyItemAtPath:from toPath:partial error:&error];
        failure = error;
    };
    op.fetchRecordsCompletionBlock = ^(NSDictionary *records, NSError *error) {
        failure = failure ?: error;
        done = YES;
        CFRunLoopStop(CFRunLoopGetMain());
    };
    const char *problem = runWhileMoving(db, op, 60, &percent, &done) ? NULL : "nothing more came in a minute";
    NSNumber *got = [files attributesOfItemAtPath:partial error:nil][NSFileSize];
    if (!problem && !got) problem = failure.description.UTF8String ?: "it has no data";
    if (!problem && size && ![got isEqual:size]) problem = "it came with another size";
    // The whole file takes the place of what was there at once.
    if (!problem && rename(partial.fileSystemRepresentation, path.fileSystemRepresentation)) problem = strerror(errno);
    if (problem) {
        complain("%s: %s", file.UTF8String, problem);
        [files removeItemAtPath:partial error:nil];
        return NO;
    }
    if (modified) [files setAttributes:@{NSFileModificationDate : modified} ofItemAtPath:path error:nil];
    printf("  %s\n", file.UTF8String);
    return YES;
}
