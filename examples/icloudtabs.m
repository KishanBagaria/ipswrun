// Safari's tabs in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and prints the tabs open in Safari on
// each of the account's devices, and those of its tab groups, which it reads from Safari's own container of
// CloudKit, com.apple.SafariShared.CloudTabs, with the release's CloudKit and cloudd. Safari, its sync agent and its
// databases are not used, and the tabs are only read.
//
//   examples/run.sh icloudtabs
#import "icloud.h"

@interface NSObject (ICloudTabs)
// NSData (SafariCore, which SafariShared loads)
- (NSData *)safari_dataByDecompressingData;
// WBSCRDTPosition (SafariShared)
- (instancetype)initWithDictionaryRepresentation:(NSDictionary *)dictionary;
- (NSComparisonResult)compare:(id)position;
@end

// The text of a field: a device's tabs have it as an archived string, and tab groups as UTF-8.
static NSString *textOf(NSData *data) {
    NSString *text = [data isKindOfClass:NSData.class] ? [NSKeyedUnarchiver unarchivedObjectOfClass:NSString.class fromData:data error:nil] : nil;
    text = text ?: utf8(data);
    return text.length ? text : nil;
}

// Where a tab is among the others; a tab group's has the position under "default".
static id positionOf(NSDictionary *fields) {
    NSData *data = fields[@"Position"], *json = [data isKindOfClass:NSData.class] ? [data safari_dataByDecompressingData] : nil;
    NSDictionary *position = json ? [NSJSONSerialization JSONObjectWithData:json options:0 error:nil] : nil;
    if (![position isKindOfClass:NSDictionary.class]) return nil;
    return [[NSClassFromString(@"WBSCRDTPosition") alloc] initWithDictionaryRepresentation:position[@"default"] ?: position];
}

// Prints a zone's tabs under what each is in, which is of one record type and named by a field of the tab's.
static BOOL printTabs(CKDatabase *db, NSString *zone, NSString *ownerType, NSString *ownerName, NSString *tabType, NSString *owner, NSUInteger *count) {
    NSMutableDictionary<CKRecordID *, NSDictionary *> *owners = [NSMutableDictionary new];
    NSMutableDictionary<CKRecordID *, NSMutableArray<NSDictionary *> *> *tabs = [NSMutableDictionary new];
    if (!fetchZone(db, zone, @[ ownerName, owner, @"LastModified", @"Title", @"URL", @"Position" ], 0, NULL, ^(CKRecord *record) {
            NSDictionary *fields = fieldsOf(record);
            if ([record.recordType isEqual:ownerType]) owners[record.recordID] = fields;
            CKRecordID *in = [record.recordType isEqual:tabType] ? [fields[owner] recordID] : nil;
            if (!in) return;
            if (!tabs[in]) tabs[in] = [NSMutableArray new];
            NSMutableDictionary *tab = [NSMutableDictionary new];
            tab[@"title"] = textOf(fields[@"Title"]), tab[@"url"] = textOf(fields[@"URL"]), tab[@"position"] = positionOf(fields);
            [tabs[in] addObject:tab];
        }))
        return NO;
    for (CKRecordID *in in owners) {
        NSDate *modified = owners[in][@"LastModified"];
        printf("\n%s%s\n", (textOf(owners[in][ownerName]) ?: @"(no name)").UTF8String, modified ? [NSString stringWithFormat:@" (%@)", stamp(modified)].UTF8String : "");
        for (NSDictionary *tab in [tabs[in] sortedArrayUsingDescriptors:@[ [NSSortDescriptor sortDescriptorWithKey:@"position" ascending:YES] ]]) {
            NSString *title = tab[@"title"], *url = tab[@"url"];
            printf("  %s\n", (title ?: url ?: @"(no title)").UTF8String);
            if (title && url) printf("    %s\n", url.UTF8String);
            ++*count;
        }
    }
    return YES;
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!framework("SafariShared") || !iCloudAccount()) return 1;
        CKDatabase *db = container(@"com.apple.SafariShared.CloudTabs", @"com.apple.SafariBookmarksSyncAgent").privateCloudDatabase;
        NSUInteger open = 0, grouped = 0;
        BOOL devices = printTabs(db, @"CloudTabs", @"CloudTabDevice", @"DeviceName", @"CloudTab", @"OwningDevice", &open);
        printf("\nTab groups\n");
        BOOL groups = printTabs(db, @"TabGroups", @"TabGroup", @"Title", @"TabGroupTab", @"ParentFolder", &grouped);
        printf("\n%lu open tabs, %lu in tab groups; times are of %s\n", (unsigned long)open, (unsigned long)grouped, NSTimeZone.localTimeZone.name.UTF8String);
        return devices && groups ? 0 : 1;
    }
}
