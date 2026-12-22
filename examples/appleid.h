// Signing in to an Apple ID through the release's own AuthKit (AKAppleIDAuthenticationController -> akd,
// which does GrandSlam's SRP with anisette from adid/fairplayd), asking at the terminal for the Apple ID,
// its password and the two-factor code, and getting the account's iCloud tokens from loginDelegates.
//
// What it gets is kept in the guest's home, readable by its owner only, and used again on the next run, so
// the account is asked for once: run with a --home that stays, and delete ~/Library/Application
// Support/ipswrun-examples/apple-account.plist in it to sign in again. A guest that finds the saved tokens
// refused calls forgetAppleAccount() and signs in again.
//
// It signs in no device to iCloud: the emulated machine is not added to the account's devices.
#import "authkit.h"
#import <fcntl.h>
#import <objc/runtime.h>

static NSError *cancelled(void) { return [NSError errorWithDomain:@"AKAuthenticationError" code:-7003 userInfo:nil]; }

static NSData *fetch(NSURLRequest *req, NSHTTPURLResponse **response) {
    __block NSData *body = nil;
    __block NSURLResponse *resp = nil;
    __block NSError *err = nil;
    waitFor(^(dispatch_block_t done) {
        [[NSURLSession.sharedSession dataTaskWithRequest:req
                                       completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                                           body = d, resp = r, err = e;
                                           done();
                                       }] resume];
    });
    if (err) complain("%s: %s", req.URL.absoluteString.UTF8String, err.description.UTF8String);
    *response = (NSHTTPURLResponse *)resp;
    return body;
}

// A page the server sends in the sign-in, which a Mac shows in a sheet (presentServerProvidedUIWithConfiguration:):
// for two-factor sign-in, gsa.apple.com/auth/verify/trusteddevice, which has the account's devices show a
// code. Each request is signed by AuthKit's loader (AKAppleIDServerResourceLoadDelegate); the code goes to
// GrandSlam's validate in the security-code header AuthKit's own requests carry it in, which answers ec 0
// and the account's tokens in its headers (X-Apple-PE-Token and the rest), the response akd takes back.
static void presentServerUI(id self, SEL _cmd, id configuration, void (^completion)(NSHTTPURLResponse *, NSDictionary *, NSError *)) {
    id loader = [configuration resourceLoadDelegate];
    NSMutableURLRequest *req = [[configuration request] mutableCopy];
    [loader _signRequest:req];
    NSHTTPURLResponse *resp = nil;
    fetch(req, &resp);
    if (resp.statusCode != 200) {
        complain("%s: HTTP %ld", req.URL.absoluteString.UTF8String, (long)resp.statusCode);
        return completion(resp, nil, cancelled());
    }
    [loader processResponse:resp];
    if ([loader respondsToSelector:@selector(isResponseFinal:)] && [loader isResponseFinal:resp]) return completion(resp, nil, nil);
    for (int tries = 0; tries < 3; tries++) {
        NSString *code = ask("Two-factor code: ", NO);
        if (!code) break;
        req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2/validate"]];
        [req setValue:code forHTTPHeaderField:@"security-code"];
        [loader _signRequest:req];
        NSData *body = fetch(req, &resp);
        NSDictionary *status = body ? [NSPropertyListSerialization propertyListWithData:body options:0 format:NULL error:nil] : nil;
        if (resp.statusCode == 200 && [status[@"ec"] integerValue] == 0 && resp.allHeaderFields[@"X-Apple-PE-Token"]) {
            // akd reads how the sheet ended from the final response's X-Apple-AK-Action (complete, continue,
            // cancel...: +[AKAppleIDServerResourceLoadDelegate signalFromServerResponse:]) and fails the sign-in
            // with -7039 without one. validate's response has none: on a Mac the sheet's page says it is
            // complete once the code is taken, so it is said here.
            NSMutableDictionary *headers = [resp.allHeaderFields mutableCopy];
            if (!headers[@"X-Apple-AK-Action"]) headers[@"X-Apple-AK-Action"] = @"complete";
            resp = [[NSHTTPURLResponse alloc] initWithURL:resp.URL statusCode:resp.statusCode HTTPVersion:@"HTTP/1.1" headerFields:headers];
            [loader processResponse:resp];
            return completion(resp, nil, nil);
        }
        complain("%s", [status[@"em"] description].UTF8String ?: [NSString stringWithFormat:@"HTTP %ld", (long)resp.statusCode].UTF8String);
    }
    completion(nil, nil, cancelled());
}

// The rest of what a full AKAppleIDAuthenticationUIProvider shows (a password asked again, proximity
// pairing, recovery) has no terminal form here: it is said, and answered as cancelled, the reply's last
// argument being the error and those before it nil, NO or 0. The number of the reply's arguments is read
// from the block's type in the protocol's extended method types.
static int replyArguments(const char *types) {
    const char *q = strrchr(types, '<');
    if (!q || strncmp(q, "<v@?", 4) != 0) return -1;
    int count = 0;
    for (q += 4; *q && *q != '>'; q++) {
        if (*q == '"') {
            if (!(q = strchr(q + 1, '"'))) return -1;
        } else if (strchr("@BQqiIlLcC", *q)) {
            count++;
        }
    }
    return count;
}

// libobjc's own: a protocol method's types with those of its blocks' arguments, which
// protocol_copyMethodDescriptionList leaves out.
extern const char *_protocol_getMethodTypeEncoding(Protocol *, SEL, BOOL required, BOOL instance);

static void addCancelling(Class c, Protocol *proto) {
    for (int required = 0; required < 2; required++) {
        unsigned n = 0;
        struct objc_method_description *ms = protocol_copyMethodDescriptionList(proto, required, YES, &n);
        for (unsigned i = 0; i < n; i++) {
            SEL sel = ms[i].name;
            const char *types = _protocol_getMethodTypeEncoding(proto, sel, required, YES) ?: "";
            int replyCount = replyArguments(types);
            NSUInteger replyIndex = [NSMethodSignature signatureWithObjCTypes:ms[i].types].numberOfArguments - 3;
            if (replyCount < 1 || replyCount > 4 || replyIndex > 2) continue;
            // Taking a sheet away that this guest never showed is done: its reply is (YES, nil).
            BOOL dismissing = strncmp(sel_getName(sel), "dismiss", 7) == 0 && strstr(types, "<v@?B@");
            // The arguments before the reply may be numbers, not objects, so none is taken as one but the reply.
            id imp = ^(id me, void *a, void *b, void *d) {
                id reply = (__bridge id)((void *[]){a, b, d})[replyIndex];
                if (dismissing) return ((void (^)(BOOL, id))reply)(YES, nil);
                complain("AuthKit asked for %s, which this guest does not show", sel_getName(sel));
                NSError *e = cancelled();
                switch (replyCount) {
                case 1: ((void (^)(id))reply)(e); break;
                case 2: ((void (^)(id, id))reply)(nil, e); break;
                case 3: ((void (^)(id, id, id))reply)(nil, nil, e); break;
                case 4: ((void (^)(id, id, id, id))reply)(nil, nil, nil, e); break;
                }
            };
            class_addMethod(c, sel, imp_implementationWithBlock(imp), ms[i].types); // keeps a method the class has
        }
        free(ms);
    }
}

// AuthKit calls a context's own prompts only where its class says it is a full
// AKAppleIDAuthenticationUIProvider (-[AKAppleIDAuthenticationContext _capabilityForUIDisplay]), and takes
// such a context only from a class whose name starts with AK
// (-[AKAppleIDAuthenticationContextManager registerContext:]); a Mac's own prompts are windows.
static Class terminalContextClass(void) {
    Class c = objc_getClass("AKTerminalAuthenticationContext"); // made once a process
    if (c) return c;
    c = objc_allocateClassPair(NSClassFromString(@"AKAppleIDAuthenticationContext"), "AKTerminalAuthenticationContext", 0);
    class_addMethod(c, sel_registerName("presentServerProvidedUIWithConfiguration:completion:"), (IMP)presentServerUI, "v32@0:8@16@?24");
    for (NSString *name in @[ @"AKAppleIDAuthenticationLimitedUIProvider", @"AKAppleIDServerAuthenticationUIProvider", @"AKAppleIDAuthenticationUIProvider" ]) {
        Protocol *p = objc_getProtocol(name.UTF8String);
        if (!p) continue;
        addCancelling(c, p);
        class_addProtocol(c, p);
    }
    objc_registerClassPair(c);
    return c;
}

// Signs in through AuthKit and gives what it answered; with no password, as an account AuthKit keeps on this machine
// (AKAppleIDAuthenticationTypeSilent, 1).
static NSDictionary *authenticate(NSString *appleID, NSString *password, NSError **error) {
    id context = [[terminalContextClass() alloc] init];
    [context setUsername:appleID];
    [context setIsUsernameEditable:NO];
    if (password) [context _setPassword:password];
    else [context setAuthenticationType:1];
    __block NSDictionary *results = nil;
    __block NSError *failure = nil;
    waitFor(^(dispatch_block_t done) {
        [[NSClassFromString(@"AKAppleIDAuthenticationController") new] authenticateWithContext:context
                                                                                   completion:^(NSDictionary *r, NSError *e) {
                                                                                       results = r, failure = e;
                                                                                       done();
                                                                                   }];
    });
    *error = failure;
    return results;
}

static NSString *basicAuth(NSString *user, NSString *password) {
    NSData *d = [[NSString stringWithFormat:@"%@:%@", user, password] dataUsingEncoding:NSUTF8StringEncoding];
    return [@"Basic " stringByAppendingString:[d base64EncodedStringWithOptions:0]];
}

static NSMutableURLRequest *applePost(NSString *url, NSString *auth, NSString *type, NSData *body) {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.HTTPMethod = @"POST";
    req.HTTPBody = body;
    [req setValue:type forHTTPHeaderField:@"Content-Type"];
    [req setValue:auth forHTTPHeaderField:@"Authorization"];
    addAppleHeaders(req);
    return req;
}

// Finds a value by key anywhere in what AuthKit or a service answered.
static id find(id obj, NSString *key) {
    if ([obj isKindOfClass:NSDictionary.class] && obj[key]) return obj[key];
    for (id v in [obj isKindOfClass:NSDictionary.class] ? [obj allValues] : [obj isKindOfClass:NSArray.class] ? obj : @[]) {
        id r = find(v, key);
        if (r) return r;
    }
    return nil;
}

static NSString *accountPath(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/ipswrun-examples/apple-account.plist"];
}

static void forgetAppleAccount(void) { [NSFileManager.defaultManager removeItemAtPath:accountPath() error:nil]; }

// The account, signed in to now or when saved: appleID, pet (the password-equivalent token GrandSlam gives,
// which iCloud's services take in place of the password), dsid, and tokens (each iCloud service's, from
// loginDelegates). nil, said why, when the sign-in fails.
static NSDictionary *appleAccount(void) {
    if (!authKitSession()) return nil;
    NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:accountPath()];
    if (saved[@"dsid"] && saved[@"tokens"]) {
        fprintf(stderr, "(signed in as %s, saved in ~/%s)\n", [saved[@"appleID"] UTF8String],
                [accountPath() substringFromIndex:NSHomeDirectory().length + 1].UTF8String);
        return saved;
    }

    NSString *appleID = ask("Apple ID: ", NO);
    NSString *password = ask("Password: ", YES);
    if (!appleID || !password) return nil;
    NSError *error = nil;
    NSDictionary *results = authenticate(appleID, password, &error);
    if (!results) {
        complain("sign-in failed: %s", error.description.UTF8String);
        return nil;
    }
    id pet = find(results, @"com.apple.gs.idms.pet");
    if ([pet isKindOfClass:NSDictionary.class]) pet = pet[@"token"];
    if (![pet isKindOfClass:NSString.class]) {
        complain("AuthKit gave no password-equivalent token; it gave: %s", [results.allKeys componentsJoinedByString:@" "].UTF8String);
        return nil;
    }

    // loginDelegates: the account's iCloud identity and the tokens of its services.
    NSData *body = [NSPropertyListSerialization dataWithPropertyList:@{
        @"apple-id" : appleID,
        @"delegates" : @{@"com.apple.mobileme" : @{}},
        @"password" : pet,
        @"client-id" : NSUUID.UUID.UUIDString,
    }
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    NSHTTPURLResponse *resp = nil;
    NSData *data = fetch(applePost(@"https://setup.icloud.com/setup/iosbuddy/loginDelegates", basicAuth(appleID, pet), @"text/plist", body), &resp);
    NSDictionary *login = data ? [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil] : nil;
    NSString *dsid = [find(login, @"dsid") description];
    NSDictionary *tokens = find(login, @"tokens");
    if (resp.statusCode != 200 || !dsid || ![tokens isKindOfClass:NSDictionary.class]) {
        complain("loginDelegates: HTTP %ld, status %s %s", (long)resp.statusCode, [find(login, @"status") description].UTF8String,
                [find(login, @"status-message") description].UTF8String);
        return nil;
    }

    NSDictionary *account = @{@"appleID" : appleID, @"pet" : pet, @"dsid" : dsid, @"tokens" : tokens};
    NSString *path = accountPath();
    [NSFileManager.defaultManager createDirectoryAtPath:path.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    NSData *plist = [NSPropertyListSerialization dataWithPropertyList:account format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    if (fd < 0 || write(fd, plist.bytes, plist.length) != (ssize_t)plist.length) complain("could not save the account in %s", path.UTF8String);
    if (fd >= 0) close(fd);
    return account;
}
