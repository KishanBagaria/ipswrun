// Reminders in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and prints the account's reminders by
// list, which it reads from Reminders' own container of CloudKit, com.apple.reminders, with the release's CloudKit
// and cloudd. A reminder's title and notes are taken from their documents by Reminders' own class. The Reminders
// app, its daemon and its database are not used, and the reminders are only read.
//
//   examples/run.sh icloudreminders
#import "icloud.h"

@interface NSObject (ICloudReminders)
// REMCRMergeableStringDocument (ReminderKit). The source names who edits the document, which nothing here does.
- (instancetype)initWithReplicaIDSource:(id)source serializedData:(NSData *)data error:(NSError **)error;
- (NSString *)string;
@end

static NSString *textOf(id document) {
    if (![document isKindOfClass:NSData.class]) return nil;
    return [[[NSClassFromString(@"REMCRMergeableStringDocument") alloc] initWithReplicaIDSource:[NSClassFromString(@"REMReplicaIDSource") new]
                                                                                serializedData:document error:nil] string];
}

int main(void) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!framework("ReminderKit") || !iCloudAccount()) return 1;
        NSMutableDictionary<NSString *, NSString *> *lists = [NSMutableDictionary new];
        NSMutableDictionary<NSString *, NSMutableArray<NSDictionary *> *> *reminders = [NSMutableDictionary new];
        NSArray *keys = @[ @"Deleted", @"Name", @"List", @"CreationDate", @"DueDate", @"Completed", @"Flagged", @"TitleDocument", @"NotesDocument" ];
        if (!fetchZone(container(@"com.apple.reminders", @"com.apple.remindd").privateCloudDatabase, @"Reminders", keys, 0, NULL, ^(CKRecord *record) {
                NSDictionary *fields = fieldsOf(record);
                if ([fields[@"Deleted"] boolValue]) return;
                if ([record.recordType isEqual:@"List"]) lists[record.recordID.recordName] = fields[@"Name"];
                if (![record.recordType isEqual:@"Reminder"]) return;
                NSString *list = [fields[@"List"] recordID].recordName ?: @"";
                if (!reminders[list]) reminders[list] = [NSMutableArray new];
                [reminders[list] addObject:fields];
            }))
            return 1;
        NSSortDescriptor *byCreation = [NSSortDescriptor sortDescriptorWithKey:@"CreationDate" ascending:YES];
        NSUInteger count = 0;
        for (NSString *list in reminders) {
            printf("\n%s\n", (lists[list] ?: @"(no list)").UTF8String);
            for (NSDictionary *fields in [reminders[list] sortedArrayUsingDescriptors:@[ byCreation ]]) {
                NSDate *due = fields[@"DueDate"];
                printf("  [%c] %s%s%s\n", [fields[@"Completed"] boolValue] ? 'x' : ' ', (textOf(fields[@"TitleDocument"]) ?: @"(no title)").UTF8String,
                       [fields[@"Flagged"] boolValue] ? " (flagged)" : "",
                       [due isKindOfClass:NSDate.class] ? [@", due " stringByAppendingString:stamp(due)].UTF8String : "");
                NSString *notes = textOf(fields[@"NotesDocument"]);
                if (notes.length) printf("      %s\n", [notes stringByReplacingOccurrencesOfString:@"\n" withString:@"\n      "].UTF8String);
                count++;
            }
        }
        printf("\n%lu reminders; times are of %s\n", (unsigned long)count, NSTimeZone.localTimeZone.name.UTF8String);
        return 0;
    }
}
