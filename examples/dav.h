// What the contacts and calendar examples share: the iCloud account (icloud.h) says where its server for each is,
// and the server is asked over CardDAV or CalDAV as the account, with the headers AuthKit gives Apple's requests,
// without which it refuses them. Nothing but PROPFIND and REPORT is sent, which only read.
#import "icloud.h"

@interface NSObject (DAV)
// ACAccount (AppleAccount)
- (NSString *)aa_authToken;
- (NSString *)aa_personID;
- (NSDictionary *)propertiesForDataclass:(NSString *)dataclass;
@end

// An element's descendants of a name, whatever prefix the server gives its namespace.
static NSArray<NSXMLNode *> *named(NSXMLNode *node, NSString *name) {
    return [node nodesForXPath:[NSString stringWithFormat:@".//*[local-name()='%@']", name] error:nil];
}

// What the server answers of each thing asked about (its response elements), or nil, said why.
static NSArray<NSXMLNode *> *davAsk(id account, NSString *method, NSString *depth, NSURL *url, NSString *body) {
    NSMutableURLRequest *req = applePost(url.absoluteString, basicAuth([[account aa_personID] description], [account aa_authToken]),
                                         @"text/xml; charset=utf-8", [body dataUsingEncoding:NSUTF8StringEncoding]);
    req.HTTPMethod = method;
    [req setValue:depth forHTTPHeaderField:@"Depth"];
    NSHTTPURLResponse *resp = nil;
    NSData *data = fetch(req, &resp);
    NSXMLDocument *answer = resp.statusCode == 207 && data ? [[NSXMLDocument alloc] initWithData:data options:0 error:nil] : nil;
    if (!answer) return complain("%s %s: HTTP %ld", method.UTF8String, url.host.UTF8String, (long)resp.statusCode), nil;
    return named(answer, @"response");
}

// Where a property of what is at url points.
static NSURL *davFind(id account, NSURL *url, NSString *property, NSString *ns) {
    NSString *body = [NSString stringWithFormat:@"<propfind xmlns=\"DAV:\"><prop><p:%@ xmlns:p=\"%@\"/></prop></propfind>", property, ns];
    for (NSXMLNode *response in davAsk(account, @"PROPFIND", @"0", url, body)) {
        NSString *href = named(named(response, property).firstObject, @"href").firstObject.stringValue;
        if (href) return [NSURL URLWithString:href relativeToURL:url].absoluteURL;
    }
    return complain("%s names no %s", url.host.UTF8String, property.UTF8String), nil;
}

// What the two protocols call the account's service, the property of its principal that names where its collections
// are, a collection, what is in one, and themselves.
typedef struct {
    __unsafe_unretained NSString *dataclass, *home, *collection, *data, *ns;
} DAVService;
static const DAVService CardDAV = {@"com.apple.Dataclass.Contacts", @"addressbook-home-set", @"addressbook", @"address-data", @"urn:ietf:params:xml:ns:carddav"};
static const DAVService CalDAV = {@"com.apple.Dataclass.Calendars", @"calendar-home-set", @"calendar", @"calendar-data", @"urn:ietf:params:xml:ns:caldav"};

// Has each of the account's address books, or calendars, asked a query, and each called with its name and what it
// answered, a vCard or iCalendar file for each thing in it; NO if any could not be read, when the others still are.
static BOOL davRead(id account, DAVService service, NSString *query, void (^each)(NSString *collection, NSArray<NSString *> *files)) {
    NSString *server = [[account propertiesForDataclass:service.dataclass][@"url"] description];
    if (!server) return complain("the account has no server for %s", service.dataclass.UTF8String), NO;
    NSURL *url = davFind(account, [NSURL URLWithString:server], @"current-user-principal", @"DAV:");
    if (url) url = davFind(account, url, service.home, service.ns);
    NSArray *collections = url ? davAsk(account, @"PROPFIND", @"1", url, @"<propfind xmlns=\"DAV:\"><prop><resourcetype/><displayname/></prop></propfind>") : nil;
    BOOL ok = collections != nil;
    for (NSXMLNode *collection in collections) {
        NSString *href = named(collection, @"href").firstObject.stringValue;
        if (!href || !named(named(collection, @"resourcetype").firstObject, service.collection).count) continue;
        NSArray *found = davAsk(account, @"REPORT", @"1", [NSURL URLWithString:href relativeToURL:url].absoluteURL, query);
        if (!found) ok = NO;
        NSMutableArray<NSString *> *files = [NSMutableArray new];
        for (NSXMLNode *response in found) {
            NSString *file = [named(response, service.data).firstObject.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
            if (file.length) [files addObject:file];
        }
        each(named(collection, @"displayname").firstObject.stringValue ?: @"", files);
    }
    return ok;
}
