// Find My guest: signs in to an Apple ID (appleid.h) and lists the account's devices and the people
// sharing their location with it, from the Find My services the release's FMIPCore and FMFCore ask
// (/fmipservice/device/<dsid>/initClient and /fmipservice/friends/<dsid>/first/initClient). Every request
// carries the anisette AuthKit makes.
//
//   make -C examples bin/findmy
//   ipswrun --network --data ~/appleid/{build} --home ~/appleid/{build}-home \
//     --on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed \
//     --on-demand 'com.apple.trustd*' --on-demand 'com.apple.accountsd.*' \
//     27.2.1 examples/bin/findmy
#import "appleid.h"

// Find My's services answer 330 with the host that keeps the account (X-Apple-MMe-Host), as iCloud's do;
// the requests after are sent there. A 401 is said by *refused.
static NSDictionary *findMyRequest(NSString **host, NSString *path, NSDictionary *account, NSString *token, NSDictionary *body, BOOL *refused) {
    for (int hops = 0; hops < 3; hops++) {
        NSString *url = [NSString stringWithFormat:@"https://%@%@", *host, path];
        NSMutableURLRequest *req = applePost(url, basicAuth(account[@"dsid"], token), @"application/json; charset=utf-8",
                                             [NSJSONSerialization dataWithJSONObject:body options:0 error:nil]);
        // What FMIPCore and FMFCore put on each request to their service.
        [req setValue:@"1.0" forHTTPHeaderField:@"X-Apple-Realm-Support"];
        [req setValue:@"3.0" forHTTPHeaderField:@"X-Apple-Find-API-Ver"];
        [req setValue:@"Forever" forHTTPHeaderField:@"X-Apple-AuthScheme"];
        NSHTTPURLResponse *resp = nil;
        NSData *data = fetch(req, &resp);
        if (resp.statusCode == 330 && resp.allHeaderFields[@"X-Apple-MMe-Host"]) {
            *host = resp.allHeaderFields[@"X-Apple-MMe-Host"];
            continue;
        }
        if (resp.statusCode == 401) *refused = YES;
        if (resp.statusCode != 200 || !data) {
            NSString *text = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            fprintf(stderr, "%s: HTTP %ld %s\n", url.UTF8String, (long)resp.statusCode, [text substringToIndex:MIN(text.length, (NSUInteger)300)].UTF8String);
            return nil;
        }
        return [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    }
    return nil;
}

static NSString *place(NSDictionary *loc) {
    if (![loc isKindOfClass:NSDictionary.class] || !loc[@"latitude"]) return @"no location";
    static NSDateFormatter *f;
    if (!f) f = [NSDateFormatter new], f.dateFormat = @"yyyy-MM-dd HH:mm";
    id ms = loc[@"timeStamp"] ?: loc[@"timestamp"];
    return [NSString stringWithFormat:@"%.5f, %.5f (±%.0f m, %@)", [loc[@"latitude"] doubleValue], [loc[@"longitude"] doubleValue],
                                      [loc[@"horizontalAccuracy"] doubleValue],
                                      [ms isKindOfClass:NSNumber.class] ? [f stringFromDate:[NSDate dateWithTimeIntervalSince1970:[ms doubleValue] / 1000]] : @""];
}

static NSDictionary *clientContext(void) {
    static NSDictionary *context;
    if (context) return context;
    NSDictionary *v = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    return context = @{@"appName" : @"FindMy", @"appVersion" : @"4.0", @"osVersion" : v[@"ProductVersion"] ?: @"", @"fmly" : @YES,
             @"shouldLocate" : @YES, @"selectedDevice" : @"all", @"inactiveTime" : @0};
}

static void listDevices(NSDictionary *account, BOOL *refused) {
    printf("Devices\n");
    NSString *token = account[@"tokens"][@"mmeFMIPAppToken"] ?: account[@"tokens"][@"mmeFMIPToken"];
    if (!token) return (void)printf("  (none: the account has no Find My token)\n");
    NSString *host = @"fmipmobile.icloud.com";
    NSString *base = [NSString stringWithFormat:@"/fmipservice/device/%@/", account[@"dsid"]];
    NSDictionary *answer = findMyRequest(&host, [base stringByAppendingString:@"initClient"], account, token, @{@"clientContext" : clientContext()}, refused);
    if (!answer) return (void)printf("  (none: Find My did not answer)\n");

    // initClient answers with the list; where the devices are comes in the answers to refreshClient as they
    // report in, which Find My asks for every few seconds while it is open.
    NSMutableArray *order = [NSMutableArray array];
    NSMutableDictionary *devices = [NSMutableDictionary dictionary];
    for (int round = 0; answer; round++) {
        for (NSDictionary *d in answer[@"content"]) {
            id key = d[@"id"] ?: d[@"name"];
            if (!key) continue;
            if (!devices[key]) [order addObject:key], devices[key] = [NSMutableDictionary dictionary];
            for (NSString *k in d) {
                if (![d[k] isKindOfClass:NSNull.class]) devices[key][k] = d[k];
            }
        }
        BOOL waiting = NO;
        for (id key in order) {
            NSDictionary *d = devices[key];
            waiting |= ![d[@"location"] isKindOfClass:NSDictionary.class] && [d[@"locationEnabled"] boolValue] && ![d[@"locationFinished"] boolValue];
        }
        if (!waiting || round == 12) {
            if (round) fprintf(stderr, ")\n");
            break;
        }
        fprintf(stderr, round ? "." : "  (waiting for devices to say where they are");
        sleep(5);
        answer = findMyRequest(&host, [base stringByAppendingString:@"refreshClient"], account, token,
                               @{@"clientContext" : clientContext(), @"serverContext" : answer[@"serverContext"] ?: NSNull.null}, refused);
    }
    for (id key in order) {
        NSDictionary *d = devices[key];
        NSString *battery = d[@"batteryLevel"] ? [NSString stringWithFormat:@", battery %.0f%%", [d[@"batteryLevel"] doubleValue] * 100] : @"";
        printf("  %s (%s)%s: %s\n", [d[@"name"] description].UTF8String, [d[@"deviceDisplayName"] description].UTF8String, battery.UTF8String,
               place(d[@"location"]).UTF8String);
    }
}

// Who a person is: the handles they share with, or else Find My's identifier for them.
static const char *who(NSDictionary *person, NSArray *handles) {
    return [[handles componentsJoinedByString:@", "] ?: person[@"id"] description].UTF8String;
}

static void listPeople(NSDictionary *account, BOOL *refused) {
    printf("People\n");
    NSString *token = account[@"tokens"][@"mmeFMFAppToken"] ?: account[@"tokens"][@"mmeFMFToken"];
    if (!token) return (void)printf("  (none: the account has no Find My people token)\n");
    NSString *host = @"fmfmobile.icloud.com";
    NSString *path = [NSString stringWithFormat:@"/fmipservice/friends/%@/first/initClient", account[@"dsid"]];
    NSDictionary *people = findMyRequest(&host, path, account, token,
                                         @{@"clientContext" : clientContext(), @"dataContext" : NSNull.null, @"serverContext" : NSNull.null}, refused);
    if (!people) return (void)printf("  (none: Find My did not answer)\n");
    NSMutableDictionary *locations = [NSMutableDictionary dictionary];
    for (NSDictionary *l in people[@"locations"]) {
        if (l[@"id"]) locations[l[@"id"]] = l[@"location"];
    }
    for (NSDictionary *f in people[@"following"]) {
        NSArray *handles = f[@"invitationAcceptedHandles"] ?: f[@"invitationFromHandles"];
        // One whose devices share their location end to end encrypted (FindMyLocate's secure locations) is
        // not placed by this service: only the account's own devices hold the keys to read where they are.
        NSString *where = locations[f[@"id"]] || ![f[@"secureLocationsCapable"] boolValue] ? place(locations[f[@"id"]])
                                                                                            : @"shares an encrypted location this service does not give";
        printf("  %s: %s\n", who(f, handles), where.UTF8String);
    }
    for (NSDictionary *f in people[@"followers"]) {
        NSArray *handles = f[@"invitationAcceptedHandles"] ?: f[@"invitationSentToHandles"];
        printf("  %s: sees your location\n", who(f, handles));
    }
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        for (int attempt = 0; attempt < 2; attempt++) {
            NSDictionary *account = appleAccount();
            if (!account) return 1;
            BOOL refused = NO;
            listDevices(account, &refused);
            if (refused && attempt == 0) {
                fprintf(stderr, "(the saved tokens were refused; signing in again)\n");
                forgetAppleAccount();
                continue;
            }
            listPeople(account, &refused);
            return 0;
        }
        return 1;
    }
}
