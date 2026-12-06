// What the examples that use Apple's private frameworks share: loading one, and, needed by them and of
// use to any guest, waiting for what a completion block answers and asking at the terminal. A framework's
// own methods are declared in a category on NSObject (as authkit.h does AuthKit's), so a message to one of
// its objects, an id, is written as any other: [session appleIDHeadersForRequest:req].
#pragma once
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <readpassphrase.h>
#import <unistd.h>

// Loads /System/Library/PrivateFrameworks/<name>.framework, or says why it could not.
static inline BOOL framework(const char *name) {
    char path[256];
    snprintf(path, sizeof path, "/System/Library/PrivateFrameworks/%s.framework/%s", name, name);
    if (dlopen(path, RTLD_NOW)) return YES;
    fprintf(stderr, "could not load %s: %s\n", name, dlerror());
    return NO;
}

// Starts work and waits until it calls the block it is given.
static inline void waitFor(void (^work)(dispatch_block_t done)) {
    dispatch_semaphore_t finished = dispatch_semaphore_create(0);
    work(^{
        dispatch_semaphore_signal(finished);
    });
    dispatch_semaphore_wait(finished, DISPATCH_TIME_FOREVER);
}

// A line typed at the terminal, without what surrounds it, or nil; a secret one is not echoed.
static inline NSString *ask(const char *prompt, BOOL secret) {
    char buf[512];
    if (secret && isatty(0)) {
        if (!readpassphrase(prompt, buf, sizeof buf, RPP_ECHO_OFF)) return nil;
    } else {
        fputs(prompt, stdout);
        fflush(stdout);
        if (!fgets(buf, sizeof buf, stdin)) return nil;
    }
    NSString *s = [@(buf) stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    memset(buf, 0, sizeof buf);
    return s.length ? s : nil;
}
