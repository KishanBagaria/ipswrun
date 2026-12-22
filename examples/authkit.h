// The release's AuthKit as the examples use it: a session with akd, and the headers it puts on a request to
// Apple. Its methods are declared here as the frameworks of the release have them; AuthKit has no public header.
#pragma once
#import "private.h"

@interface NSObject (AuthKit)
// AKAppleIDSession
- (instancetype)initWithIdentifier:(NSString *)identifier;
- (NSDictionary *)appleIDHeadersForRequest:(NSURLRequest *)request;
// NSMutableURLRequest (AuthKit)
- (void)ak_addClientInfoHeader;
- (void)ak_addDeviceUDIDHeader;
- (void)ak_addDeviceSerialNumberHeader;
// AKAppleIDAuthenticationContext
- (void)setUsername:(NSString *)username;
- (void)_setPassword:(NSString *)password;
- (void)setIsUsernameEditable:(BOOL)editable;
- (void)setAuthenticationType:(NSUInteger)type;
// AKAppleIDAuthenticationController
- (void)authenticateWithContext:(id)context completion:(void (^)(NSDictionary *results, NSError *error))completion;
// AKServerRequestConfiguration and its AKAppleIDServerResourceLoadDelegate
- (id)resourceLoadDelegate;
- (NSURLRequest *)request;
- (void)_signRequest:(NSMutableURLRequest *)request;
- (void)processResponse:(NSHTTPURLResponse *)response;
- (BOOL)isResponseFinal:(NSHTTPURLResponse *)response;
@end

// The session with akd, made the first time it is asked for; nil if AuthKit could not be loaded.
static inline id authKitSession(void) {
    static id session;
    if (!session && framework("AuthKit")) session = [[NSClassFromString(@"AKAppleIDSession") alloc] initWithIdentifier:@"com.apple.akd"];
    return session;
}

// Puts on a request what AuthKit puts on one to Apple: the client and device it is, then anisette
// (X-Apple-I-MD, -MD-M, -MD-RINFO, -MD-LU) and the time, which it also answers; nil if akd gave none.
static inline NSDictionary *addAppleHeaders(NSMutableURLRequest *req) {
    if ([req respondsToSelector:@selector(ak_addClientInfoHeader)]) [req ak_addClientInfoHeader];
    if ([req respondsToSelector:@selector(ak_addDeviceUDIDHeader)]) [req ak_addDeviceUDIDHeader];
    if ([req respondsToSelector:@selector(ak_addDeviceSerialNumberHeader)]) [req ak_addDeviceSerialNumberHeader];
    NSDictionary *headers = [authKitSession() appleIDHeadersForRequest:req];
    for (NSString *k in headers) [req setValue:[headers[k] description] forHTTPHeaderField:k];
    return headers;
}
