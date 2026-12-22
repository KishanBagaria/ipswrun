// What the examples that use Apple's private frameworks share: loading one, and, needed by them and of
// use to any guest, waiting for what a completion block answers and asking at the terminal. A framework's
// own methods are declared in a category on NSObject (as authkit.h does AuthKit's), so a message to one of
// its objects, an id, is written as any other: [session appleIDHeadersForRequest:req].
#pragma once
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <stdatomic.h>
#import <readpassphrase.h>
#import <unistd.h>

// Says an error on standard error, after the example's name, by which run.sh knows it from the daemons' output.
__attribute__((format(printf, 1, 2))) static inline void complain(const char *format, ...) {
    const char *slash = strrchr(__BASE_FILE__, '/'), *file = slash ? slash + 1 : __BASE_FILE__;
    char *message = NULL;
    va_list args;
    va_start(args, format);
    vasprintf(&message, format, args);
    va_end(args);
    fprintf(stderr, "%.*s: %s\n", (int)strcspn(file, "."), file, message);
    free(message);
}

// Loads /System/Library/PrivateFrameworks/<name>.framework, or says why it could not.
static inline BOOL framework(const char *name) {
    char path[256];
    snprintf(path, sizeof path, "/System/Library/PrivateFrameworks/%s.framework/%s", name, name);
    if (dlopen(path, RTLD_NOW)) return YES;
    complain("could not load %s: %s", name, dlerror());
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

// Runs the main run loop, which what answers on the main thread needs: waitFor blocks it.
static inline void runFor(double seconds) { CFRunLoopRunInMode(kCFRunLoopDefaultMode, seconds, false); }

// As waitFor, for such an answer: NO if none came in so many seconds, with no limit if 0. Off the main thread,
// whose run loop is not this thread's to run, it only waits.
static inline BOOL runUntilDone(double seconds, void (^work)(dispatch_block_t done)) {
    __block atomic_bool finished = NO;
    dispatch_semaphore_t answered = dispatch_semaphore_create(0);
    work(^{
        finished = YES;
        dispatch_semaphore_signal(answered);
        CFRunLoopStop(CFRunLoopGetMain());
    });
    if (!NSThread.isMainThread)
        return !dispatch_semaphore_wait(answered, seconds ? dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)) : DISPATCH_TIME_FOREVER);
    for (NSDate *start = NSDate.date; !finished && (!seconds || -start.timeIntervalSinceNow < seconds);) runFor(1);
    return finished;
}

// A time as the examples print one.
static inline NSString *stamp(NSDate *date) {
    static NSDateFormatter *format;
    if (!format) {
        format = [NSDateFormatter new];
        format.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        format.dateFormat = @"yyyy-MM-dd HH:mm";
    }
    return [format stringFromDate:date];
}

// A number of bytes as the examples print one.
static inline NSString *sizeText(long long bytes) { return [NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile]; }

// A string a loaded framework exports, or nil.
static inline NSString *constant(const char *name) {
    NSString *__strong *value = (NSString *__strong *)dlsym(RTLD_DEFAULT, name);
    return value ? *value : nil;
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
