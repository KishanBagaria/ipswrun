// The hooks the iCloud messages example asks for in cdpd (ipswrun --hook), which sees to the account's
// end-to-end encryption keys, and why.
//
// It takes connections only from programs Apple signed (or on Apple's internal builds), which it tells by their
// code signing flags. The example is signed on this Mac. This answers that the caller is one Apple signed. The
// entitlements cdpd asks a caller for are still asked for.
//
// It can also make the account a new circle of trusted devices, or reset the one it has, which loses what only
// the old one's keys read, and it makes one without asking where it finds no device to be let in by. The example
// is only ever to be let in to the circle there is, so everything that makes or resets one is refused here. If
// one of those is not found cdpd ends, rather than run without the refusal.
//
// It is the run's change to Apple's code, not the emulator's, and with it cdpd is not running as shipped.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSError *refusal(NSString *what) {
    fprintf(stderr, "cdp-hooks: refused %s, which would make or reset the account's circle\n", what.UTF8String);
    return [NSError errorWithDomain:@"ipswrun.cdp-hooks" code:1 userInfo:@{NSLocalizedDescriptionKey : [@"refused " stringByAppendingString:what]}];
}

// Refuses a method whose last argument, after count others that are each a word, says why it failed: by an
// NSError ** (its answer is then nil or NO), or by a completion handler of (BOOL, NSError *).
static void refuse(const char *class, BOOL ofClass, const char *selector, int count, BOOL handler) {
    Class c = objc_getClass(class);
    SEL sel = sel_registerName(selector);
    Method method = ofClass ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!method) {
        fprintf(stderr, "cdp-hooks: no %c[%s %s] to refuse: cdpd ends\n", ofClass ? '+' : '-', class, selector);
        _exit(1);
    }
    NSString *what = [NSString stringWithFormat:@"%c[%s %s]", ofClass ? '+' : '-', class, selector];
    uintptr_t (^said)(int, const uintptr_t *) = ^uintptr_t(int n, const uintptr_t *a) {
        NSError *error = refusal(what);
        if (handler && a[n]) ((__bridge void (^)(BOOL, NSError *))(void *)a[n])(NO, error);
        if (!handler && a[n]) *(__autoreleasing NSError **)(void *)a[n] = error;
        return 0;
    };
    id block = nil;
    if (count == 0) block = ^uintptr_t(void *self, uintptr_t a) { return said(0, (uintptr_t[]){a}); };
    if (count == 1) block = ^uintptr_t(void *self, uintptr_t a, uintptr_t b) { return said(1, (uintptr_t[]){a, b}); };
    if (count == 2) block = ^uintptr_t(void *self, uintptr_t a, uintptr_t b, uintptr_t c) { return said(2, (uintptr_t[]){a, b, c}); };
    if (count == 4) block = ^uintptr_t(void *self, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d, uintptr_t e) { return said(4, (uintptr_t[]){a, b, c, d, e}); };
    if (!block) block = ^uintptr_t(void *self) { refusal(what); return 0; }; // its error is on the stack among smaller arguments, and is not said
    IMP refusing = imp_implementationWithBlock(block);
    method_setImplementation(method, refusing);
    if (class_getMethodImplementation(ofClass ? object_getClass(c) : c, sel) != refusing) {
        fprintf(stderr, "cdp-hooks: %s is not refused: cdpd ends\n", what.UTF8String);
        _exit(1);
    }
}

static BOOL signedByApple(id self, SEL _cmd, unsigned int flags, BOOL internalBuild) { return YES; }

__attribute__((constructor)) static void hook(void) {
    refuse("OTClique", YES, "newFriendsWithContextData:error:", 1, NO);
    refuse("OTClique", YES, "newFriendsWithContextData:resetReason:error:", 2, NO);
    refuse("OTClique", YES, "resetProtectedData:error:", 1, NO);
    refuse("OTClique", YES, "resetProtectedData:idmsTargetContext:idmsCuttlefishPassword:notifyIdMS:error:", 4, NO);
    refuse("OTClique", NO, "establish:", 0, NO);
    refuse("OTClique", NO, "establish:error:", 1, NO);
    refuse("OTClique", NO, "resetAndEstablish:idmsTargetContext:idmsCuttlefishPassword:notifyIdMS:accountSettings:isGuitarfish:accountIsW:altDSID:flowID:deviceSessionID:canSendMetrics:error:", -1, NO);
    refuse("OTClique", NO, "removeFriendsInClique:error:", 1, NO);
    refuse("CDPCircleProxyImpl", NO, "requestToResetProtectedData:", 0, NO);
    refuse("CDPSOSCircleProxyImpl", NO, "requestToResetProtectedData:", 0, NO);
    refuse("CDPSOSCircleProxyImpl", NO, "requestToResetCircle:", 0, NO);
    refuse("CDPSOSCircleProxyImpl", NO, "requestToResetCloudKitDataForReason:error:", 1, NO);
    refuse("CDPSOSCircleProxyImpl", NO, "resetToOffering:", 0, NO);
    refuse("CDPDCircleController", NO, "resetCircleIncludingCloudKitData:cloudKitResetReasonDescription:withCompletion:", 2, YES);
    refuse("CDPDSOSCircleController", NO, "resetCircleIncludingCloudKitData:cloudKitResetReasonDescription:withCompletion:", 2, YES);
    refuse("CDPDStateMachine", NO, "_resetAccountCDPStateWithCompletion:", 0, YES);
    refuse("CDPDStateMachine", NO, "resetAccountCDPStateWithCompletion:", 0, YES);
    refuse("CDPProtectedCloudStorageProxyImpl", NO, "pdpPCSResetProtectedData:completion:", 1, YES);

    Method method = class_getClassMethod(objc_getClass("CDPDXPCListener"), sel_registerName("_isAppleBinaryOrInternalBuildWithCodeSignFlags:isInternalBuild:"));
    if (!method) {
        fprintf(stderr, "cdp-hooks: no +[CDPDXPCListener _isAppleBinaryOrInternalBuildWithCodeSignFlags:isInternalBuild:] to answer\n");
        return;
    }
    method_setImplementation(method, (IMP)signedByApple);
    fprintf(stderr, "cdp-hooks: callers are said to be signed by Apple, and no circle is made or reset\n");
}
