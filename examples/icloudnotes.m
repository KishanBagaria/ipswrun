// Notes in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and prints the account's notes, which it
// reads from Notes' own container of CloudKit, com.apple.notes, with the release's CloudKit and cloudd. A note's
// text is taken from its document by Notes' own class. The Notes app and its database are not used, and the
// notes are only read.
//
//   examples/run.sh icloudnotes
#import "icloud.h"

@interface NSObject (ICloudNotes)
// ICTTMergeableStringVersionedDocument, ICTTMergeableString (NotesShared)
- (instancetype)initWithData:(NSData *)data replicaID:(NSUUID *)replica;
- (id)mergeableString;
- (NSAttributedString *)attributedString;
@end

// A note's text, or why there is none to print.
static NSString *textOf(NSString *type, NSDictionary *fields) {
    if ([type isEqual:@"PasswordProtectedNote"]) return @"(locked with a password)";
    NSData *document = fields[@"TextDataEncrypted"];
    if (![document isKindOfClass:NSData.class]) return @"(no text in the record: too long to be kept in it, perhaps)";
    id note = [[NSClassFromString(@"ICTTMergeableStringVersionedDocument") alloc] initWithData:document replicaID:NSUUID.UUID];
    return [[[note mergeableString] attributedString] string] ?: @"(Notes does not read its text)";
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!framework("NotesShared") || !iCloudAccount()) return 1;
        NSMutableDictionary<NSString *, NSString *> *folders = [NSMutableDictionary new];
        NSMutableArray<CKRecord *> *notes = [NSMutableArray new];
        NSArray *keys = @[ @"Deleted", @"Folder", @"ModificationDate", @"TitleEncrypted", @"TextDataEncrypted" ];
        if (!fetchZone(container(@"com.apple.notes", @"com.apple.Notes").privateCloudDatabase, @"Notes", keys, 0, NULL, ^(CKRecord *record) {
                if ([record.recordType hasSuffix:@"Note"]) [notes addObject:record]; // PasswordProtectedNote too
                if ([record.recordType isEqual:@"Folder"]) folders[record.recordID.recordName] = utf8(fieldsOf(record)[@"TitleEncrypted"]);
            }))
            return 1;
        [notes sortUsingComparator:^(CKRecord *a, CKRecord *b) {
            return [a[@"ModificationDate"] ?: a.modificationDate compare:b[@"ModificationDate"] ?: b.modificationDate];
        }];
        int count = 0;
        for (CKRecord *record in notes) {
            NSDictionary *fields = fieldsOf(record);
            if ([fields[@"Deleted"] boolValue]) continue;
            CKReference *folder = fields[@"Folder"];
            printf("\n%s  %s  (%s)\n", stamp(fields[@"ModificationDate"] ?: record.modificationDate).UTF8String,
                   (utf8(fields[@"TitleEncrypted"]) ?: @"(no title)").UTF8String, (folders[folder.recordID.recordName] ?: @"no folder").UTF8String);
            NSString *said = [textOf(record.recordType, fields) stringByReplacingOccurrencesOfString:@"\uFFFC" withString:@"(attachment)"];
            printf("  %s\n", [said stringByReplacingOccurrencesOfString:@"\n" withString:@"\n  "].UTF8String);
            count++;
        }
        printf("\n%d notes; times are of %s\n", count, NSTimeZone.localTimeZone.name.UTF8String);
        return 0;
    }
}
