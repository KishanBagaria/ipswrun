// IDS lookup guest: says for each phone number or email it is given whether it is registered with Apple's
// IDS for iMessage, FaceTime and Group FaceTime, as Messages and FaceTime learn whether to offer them for a
// contact. It asks the release's own identityservicesd (IDSIDQueryController), which asks Apple, and it
// registers nothing itself.
//
// Apple answers only a device registered with IDS, and identityservicesd asks from a handle the machine is
// registered as for that service: the run is one of a machine the iMessage example has registered, with
// the same data volume and home and its device identity (--identity). That registration lasts from run to
// run only if secd (com.apple.securityd.xpc) ran when it was made, as identityservicesd keeps it in the
// data-protection keychain. A Mac registered for iMessage alone is not registered for FaceTime, and its
// FaceTime lines say so.
//
//   make -C examples bin/idslookup
//   ipswrun --device VirtualMac2,1 --network --identity --data ~/appleid/{build} --home ~/appleid/{build}-home \
//     --on-demand 'com.apple.identityservicesd.*' --on-demand com.apple.apsd --on-demand 'com.apple.aps.*' \
//     --on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed \
//     --on-demand 'com.apple.trustd*' --on-demand 'com.apple.accountsd.*' --on-demand 'com.apple.tccd*' \
//     --on-demand com.apple.SystemConfiguration.configd --on-demand com.apple.securityd.xpc \
//     --on-demand 'com.apple.ctkd.*' --on-demand 'com.apple.system.opendirectoryd.*' \
//     27.2.1 examples/bin/idslookup +15555550123 someone@example.com
//
// examples/run.sh idslookup <handles> builds both and runs that.
//
// It forces a lookup (forceRefreshIDStatusForDestinations:): otherwise identityservicesd answers a handle it
// looked up in the last minutes from its cache, without asking Apple.
#import "private.h"

@interface NSObject (IDS)
// IDSAccountController, IDSAccount, IDSURI
- (instancetype)initWithService:(NSString *)service;
- (NSArray *)accounts;
- (NSArray *)accountRegisteredURIs;
- (NSString *)prefixedURI;
// IDSIDQueryController
+ (instancetype)sharedInstance;
- (BOOL)forceRefreshIDStatusForDestinations:(NSArray *)destinations
                                    service:(NSString *)service
                                 listenerID:(NSString *)listenerID
                                      queue:(dispatch_queue_t)queue
                            completionBlock:(void (^)(NSDictionary *statuses))completion;
@end

// The services asked about, by the names IDS exports for them.
static const char *const services[][2] = {
    {"IDSServiceNameiMessage", "iMessage"},
    {"IDSServiceNameFaceTime", "FaceTime"},
    {"IDSServiceNameFaceTimeMulti", "Group FaceTime"},
};
enum { serviceCount = sizeof services / sizeof *services };

// A handle as IDS names one: tel:+15555550123 or mailto:someone@example.com. A phone number is written
// without its spaces, dashes, dots and brackets; IDS knows one only in full, with its country code.
static NSString *uri(NSString *handle) {
    if ([handle hasPrefix:@"tel:"] || [handle hasPrefix:@"mailto:"]) return handle;
    if ([handle containsString:@"@"]) return [@"mailto:" stringByAppendingString:handle];
    NSString *number = [[handle componentsSeparatedByCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" -.()"]]
        componentsJoinedByString:@""];
    if (![number hasPrefix:@"+"])
        fprintf(stderr, "idslookup: %s has no country code (+1 and so on), and IDS knows a number only with one\n",
                handle.UTF8String);
    return [@"tel:" stringByAppendingString:number];
}

// The handle the machine is registered as for a service, waiting up to wait seconds for identityservicesd
// to have its registration loaded, or nil.
static NSString *registeredAs(NSString *service, int wait) {
    id controller = [[NSClassFromString(@"IDSAccountController") alloc] initWithService:service];
    for (int waited = 0;; waited++) {
        for (id account in [controller accounts])
            for (id u in [account accountRegisteredURIs]) return [u prefixedURI];
        if (waited >= wait) return nil;
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:1]];
    }
}

// What an IDS status is, as measured on 27.2.1: 1 for a handle Apple has registered for the service, 2 for
// one it has not, and 0 when identityservicesd has no answer (Apple's reply did not say, or it did not ask).
enum { noAnswer = 0, registered = 1, notRegistered = 2, notAsked = -1 };
static const char *statusName(long status) {
    switch (status) {
    case noAnswer: return "no answer";
    case registered: return "yes";
    case notRegistered: return "no";
    case notAsked: return "-";
    default: return "other";
    }
}

// Prints a table of each handle's status for each service, and returns what idslookup exits with: 0 if
// every handle is on iMessage, 1 if one is not, 3 if Apple did not say for one.
static int report(NSArray *handles, NSArray *destinations, long statuses[][serviceCount]) {
    int width = 6;
    for (NSString *handle in handles) width = MAX(width, (int)strlen(handle.UTF8String));
    printf("%-*s", width + 2, "handle");
    for (size_t s = 0; s < serviceCount; s++) printf(s + 1 < serviceCount ? "%-16s" : "%s", services[s][1]);
    printf("\n");
    int exitStatus = 0;
    for (NSUInteger d = 0; d < destinations.count; d++) {
        printf("%-*s", width + 2, [handles[d] UTF8String]);
        for (size_t s = 0; s < serviceCount; s++) printf(s + 1 < serviceCount ? "%-16s" : "%s", statusName(statuses[d][s]));
        printf("\n");
        if (statuses[d][0] == notRegistered && exitStatus == 0) exitStatus = 1;
        if (statuses[d][0] != registered && statuses[d][0] != notRegistered) exitStatus = 3;
    }
    return exitStatus;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (argc < 2) return fprintf(stderr, "usage: idslookup <phone number or email>...\n"), 2;
        if (!framework("IDS")) return 1;
        NSMutableArray *destinations = [NSMutableArray array], *handles = [NSMutableArray array];
        for (int i = 1; i < argc; i++) {
            NSString *destination = uri(@(argv[i]));
            [destinations addObject:destination];
            [handles addObject:[destination substringFromIndex:[destination rangeOfString:@":"].location + 1]];
        }
        long (*statuses)[serviceCount] = calloc(destinations.count, sizeof *statuses);

        id controller = [NSClassFromString(@"IDSIDQueryController") sharedInstance];
        dispatch_queue_t queue = dispatch_queue_create("idslookup", NULL);
        NSMutableArray *unregistered = [NSMutableArray array];
        for (size_t s = 0; s < serviceCount; s++) {
            NSString *__strong *name = (NSString *__strong *)dlsym(RTLD_DEFAULT, services[s][0]);
            if (!name) return fprintf(stderr, "IDS has no %s\n", services[s][0]), 1;
            // identityservicesd asks Apple from a handle the machine is registered as for the service, and
            // without one does not ask at all.
            if (!registeredAs(*name, s == 0 ? 120 : 0)) {
                if (s == 0)
                    return fprintf(stderr, "idslookup: this machine is not registered for iMessage: register it with the "
                                           "iMessage example (imessage.m) on the same data volume and home first\n"),
                           3;
                [unregistered addObject:@(services[s][1])];
                for (NSUInteger d = 0; d < destinations.count; d++) statuses[d][s] = notAsked;
                continue;
            }
            __block NSDictionary *answer = nil;
            waitFor(^(dispatch_block_t done) {
                BOOL asked = [controller forceRefreshIDStatusForDestinations:destinations
                                                                     service:*name
                                                                  listenerID:@"idslookup"
                                                                       queue:queue
                                                             completionBlock:^(NSDictionary *a) {
                                                                 answer = a;
                                                                 done();
                                                             }];
                if (!asked) done();
            });
            for (NSUInteger d = 0; d < destinations.count; d++) statuses[d][s] = [answer[destinations[d]] longValue];
        }
        int exitStatus = report(handles, destinations, statuses);
        if (unregistered.count)
            printf("(%s not asked: this machine is not registered for %s)\n",
                   [[unregistered componentsJoinedByString:@" and "] UTF8String], unregistered.count > 1 ? "them" : "it");
        return exitStatus;
    }
}
