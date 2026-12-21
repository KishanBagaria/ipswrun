// The hooks the IDS examples (idslookup, and imessage) ask for in identityservicesd, apsd and adid
// (ipswrun --hook), and why.
// Both stand in for a user logged in at the Mac's screen, which ipswrun cannot give: a login
// window, a Dock and WindowServer, which need a display and a GPU it does not have.
//
// identityservicesd: on a Mac, IDS registers an account, and sends nothing (an ID lookup
// included: it times out after about two minutes), until system setup is complete, which SetupAssistantFramework says
// (+[SAUserSetupState getSetupStateForUser:], state 2) only while a process named Dock runs for
// the user and Setup Assistant does not. This answers that setup is complete, as it is on a Mac in
// use.
//
// apsd: push connections, which IDS sends its lookups and messages over, are kept for each user
// logged in at the screen, which apsd asks
// WindowServer for (CGSSessionCopyAllSessionProperties). This answers that one is: the first
// user made (the first of 501 and up), as on a Mac with one user.
//
// adid: in a virtual machine (kern.hv_vmm_present 1), adid provisions the machine for Apple's
// services only through the virtual machine's FairPlay device, which ipswrun does not have
// (limits.md), so no Apple ID signs in. This answers that the machine is not a virtual one, as
// before ipswrun said it is, so adid provisions it as it does a Mac's own hardware.
//
// Nothing else of these daemons is changed. It is the run's change to Apple's code, not the
// emulator's, and with it the daemons are not running as shipped.
//
//   make -C examples bin/ids-hooks.dylib
//   ipswrun --hook identityservicesd=examples/bin/ids-hooks.dylib --hook apsd=examples/bin/ids-hooks.dylib \
//     --hook adid=examples/bin/ids-hooks.dylib \
//     ... 27.2.1 examples/bin/idslookup someone@example.com
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <pwd.h>
#import <string.h>
#import <sys/sysctl.h>

extern CFArrayRef CGSSessionCopyAllSessionProperties(void);
extern const CFStringRef kCGSSessionUserIDKey;

// The sessions at the screen: one, of the first user made.
static CFArrayRef sessions(void) {
    uid_t first = 0;
    setpwent();
    for (struct passwd *user; (user = getpwent());)
        if (user->pw_uid >= 501 && (!first || user->pw_uid < first)) first = user->pw_uid;
    endpwent();
    if (!first) return CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
    NSDictionary *session = @{(__bridge NSString *)kCGSSessionUserIDKey : @(first)};
    return (__bridge_retained CFArrayRef)@[ session ];
}

// dyld calls sessions where the process calls CGSSessionCopyAllSessionProperties.
// adid asks whether the machine is a virtual one by name: it is answered that it is not.
static int sysctlByName(const char *name, void *old, size_t *oldSize, void *new, size_t newSize) {
    if (name && !strcmp(name, "kern.hv_vmm_present") && !new && oldSize) {
        if (old) {
            if (*oldSize < sizeof(int)) return errno = ENOMEM, -1;
            *(int *)old = 0;
        }
        *oldSize = sizeof(int);
        return 0;
    }
    return sysctlbyname(name, old, oldSize, new, newSize);
}

__attribute__((used, section("__DATA,__interpose"))) static const struct {
    const void *replacement, *original;
} interposed[] = {
    {(const void *)sessions, (const void *)CGSSessionCopyAllSessionProperties},
    {(const void *)sysctlByName, (const void *)sysctlbyname},
};

static unsigned long long setUp(id self, SEL _cmd, unsigned int user) { return 2; }

__attribute__((constructor)) static void hook(void) {
    if (!strcmp(getprogname(), "adid")) return;
    if (!dlopen("/System/Library/PrivateFrameworks/SetupAssistantFramework.framework/Versions/A/SetupAssistantFramework", RTLD_NOW)) {
        fprintf(stderr, "ids-hooks: no SetupAssistantFramework: %s\n", dlerror());
        return;
    }
    Method method = class_getClassMethod(objc_getClass("SAUserSetupState"), sel_registerName("getSetupStateForUser:"));
    if (!method) {
        fprintf(stderr, "ids-hooks: no +[SAUserSetupState getSetupStateForUser:] to answer\n");
        return;
    }
    method_setImplementation(method, (IMP)setUp);
    fprintf(stderr, "ids-hooks: system setup is said to be complete\n");
}
