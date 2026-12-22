// Photos in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and lists the account's photo library, which
// it reads from Photos' own container of CloudKit, com.apple.photos.cloud, with the release's CloudKit and
// cloudd, or downloads its originals. The Photos app, its daemon and its library are not used, and
// the photos are only read.
//
//   examples/run.sh icloudphotos                     when each was taken, its name, size and kind
//   examples/run.sh icloudphotos download [count]    the originals of the newest so many, or of all, to OUT
#import "icloud.h"

// A photo is two records: its CPLAsset, what was done with it, and the CPLMaster that names, the file that was taken.
static NSString *nameOf(NSDictionary *master) {
    NSString *name = utf8(master[@"filenameEnc"]).lastPathComponent;
    return name.length ? name : @"(no name)";
}

// The file an original is downloaded to: cameras use a name again, so it has the start of the record's.
static NSString *fileOf(CKRecordID *master, NSDictionary *fields) {
    NSString *name = nameOf(fields), *tag = [[master.recordName componentsSeparatedByCharactersInSet:NSCharacterSet.alphanumericCharacterSet.invertedSet] componentsJoinedByString:@""];
    NSString *file = [NSString stringWithFormat:@"%@-%@", name.stringByDeletingPathExtension, [tag substringToIndex:MIN(tag.length, (NSUInteger)8)]];
    return name.pathExtension.length ? [file stringByAppendingPathExtension:name.pathExtension] : file;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL downloads = argc > 1 && !strcmp(argv[1], "download");
        char *end = "";
        long limit = argc > 2 ? strtol(argv[2], &end, 10) : 0;
        if ((argc > 1 && !downloads) || argc > 3 || *end || limit < 0 || (argc > 2 && !limit)) return fprintf(stderr, "usage: icloudphotos [download [count]]\n"), 2;
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!iCloudAccount()) return 1;
        CKDatabase *db = container(@"com.apple.photos.cloud", @"com.apple.cloudphotod").privateCloudDatabase;
        NSMutableArray<NSDictionary *> *assets = [NSMutableArray new];
        NSMutableDictionary<CKRecordID *, NSDictionary *> *masters = [NSMutableDictionary new];
        NSArray *keys = @[ @"masterRef", @"assetDate", @"isDeleted", @"isExpunged", @"isFavorite", @"isHidden", @"filenameEnc", @"itemType",
                           @"resOriginalWidth", @"resOriginalHeight", @"resOriginalFileSize" ];
        if (!fetchZone(db, @"PrimarySync", keys, 0, NULL, ^(CKRecord *record) {
                NSDictionary *fields = fieldsOf(record);
                if ([record.recordType isEqual:@"CPLMaster"]) masters[record.recordID] = fields;
                if ([record.recordType isEqual:@"CPLAsset"] && ![fields[@"isDeleted"] boolValue] && ![fields[@"isExpunged"] boolValue]) [assets addObject:fields];
            }))
            return 1;
        [assets sortUsingDescriptors:@[ [NSSortDescriptor sortDescriptorWithKey:@"assetDate" ascending:NO] ]];
        if (downloads && limit && (NSUInteger)limit < assets.count) [assets removeObjectsInRange:NSMakeRange(limit, assets.count - limit)];

        unsigned long long bytes = 0;
        NSUInteger failed = 0;
        for (NSDictionary *asset in assets) {
            CKRecordID *master = [asset[@"masterRef"] recordID];
            NSDictionary *fields = masters[master];
            if (!fields) {
                complain("a photo's original is not in the library");
                failed++;
                continue;
            }
            bytes += [fields[@"resOriginalFileSize"] unsignedLongLongValue];
            if (downloads) {
                @autoreleasepool {
                    failed += !download(db, master, @"resOriginalRes", fields[@"resOriginalFileSize"], asset[@"assetDate"], fileOf(master, fields));
                }
                continue;
            }
            printf("%s  %s  %sx%s  %s  %s%s%s\n", asset[@"assetDate"] ? stamp(asset[@"assetDate"]).UTF8String : "(no date)       ", nameOf(fields).UTF8String,
                   [fields[@"resOriginalWidth"] description].UTF8String ?: "?", [fields[@"resOriginalHeight"] description].UTF8String ?: "?",
                   sizeText([fields[@"resOriginalFileSize"] longLongValue]).UTF8String,
                   [fields[@"itemType"] description].UTF8String ?: "", [asset[@"isFavorite"] boolValue] ? ", favorite" : "", [asset[@"isHidden"] boolValue] ? ", hidden" : "");
        }
        printf("\n%lu photos and videos, %s%s\n", (unsigned long)assets.count, sizeText(bytes).UTF8String,
               failed ? [NSString stringWithFormat:@"; %lu could not be read", (unsigned long)failed].UTF8String : "");
        return failed ? 1 : 0;
    }
}
