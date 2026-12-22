// iCloud Drive guest: signs the emulated Mac in to iCloud (icloud.h) and lists the files and folders of the account's
// iCloud Drive, which it reads from CloudKit's com.apple.clouddocs, with the release's CloudKit and cloudd, or
// downloads them. The Mac's own iCloud Drive and its daemon are not used, and the files are only read.
// The folders that apps keep apart, which are other zones of the container, are not listed.
//
//   examples/run.sh iclouddrive                    each file and folder, with when it was changed and its size
//   examples/run.sh iclouddrive download [path]    everything, or what is at the path, to OUT
#import "icloud.h"

// A file or folder is a "structure" record, which has its name and the folder it is in; what a file holds is in a
// "content" record of the same identifier: documentStructure/<id> and documentContent/<id>.

// A name as a part of a path, which it cannot lead out of.
static NSString *nameOf(NSDictionary *fields) {
    NSString *name = utf8(fields[@"encryptedBasename"]) ?: @"", *extension = fields[@"extension"];
    if (extension.length) name = [name stringByAppendingFormat:@".%@", extension];
    name = [name stringByReplacingOccurrencesOfString:@"/" withString:@":"];
    return !name.length || [name isEqual:@"."] || [name isEqual:@".."] ? @"(no name)" : name;
}

// Where an item is, from the top of the Drive, which is a folder of its own that has no parent. What is in a folder
// that is not among the records is put in one of that folder's identifier. Each found is kept in paths.
static NSString *pathOf(NSString *item, NSDictionary<NSString *, NSDictionary *> *items, NSMutableDictionary<NSString *, NSString *> *paths) {
    if (paths[item]) return paths[item];
    NSString *parent = [items[item][@"parent"] recordID].recordName;
    if (!parent) return paths[item] = items[item] || [item.lastPathComponent isEqual:@"root"] ? @"" : [NSString stringWithFormat:@"(%@)", item.lastPathComponent];
    paths[item] = @"(in itself)"; // until its own is known, which ends a loop
    return paths[item] = [pathOf(parent, items, paths) stringByAppendingPathComponent:nameOf(items[item])];
}

static NSDate *changed(NSDictionary *fields) { return fields[@"mtime"] ? [NSDate dateWithTimeIntervalSince1970:[fields[@"mtime"] doubleValue]] : nil; }

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL downloads = argc > 1 && !strcmp(argv[1], "download");
        if ((argc > 1 && !downloads) || argc > 3) return fprintf(stderr, "usage: iclouddrive [download [path]]\n"), 2;
        NSString *wanted = argc > 2 ? [@(argv[2]) stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"/"]] : @"";
        setvbuf(stdout, NULL, _IOLBF, 0);
        if (!iCloudAccount()) return 1;
        CKDatabase *db = container(@"com.apple.clouddocs", @"com.apple.bird").privateCloudDatabase;
        NSMutableDictionary<NSString *, NSDictionary *> *items = [NSMutableDictionary new];
        NSMutableDictionary<NSString *, CKRecord *> *contents = [NSMutableDictionary new];
        if (!fetchZone(db, @"com.apple.CloudDocs", @[ @"encryptedBasename", @"extension", @"parent", @"mtime", @"size" ], 0, NULL, ^(CKRecord *record) {
                if ([record.recordType isEqual:@"structure"]) items[record.recordID.recordName] = fieldsOf(record);
                if ([record.recordType isEqual:@"content"]) contents[record.recordID.recordName.lastPathComponent] = record;
            }))
            return 1;

        NSMutableDictionary<NSString *, NSString *> *known = [NSMutableDictionary new], *paths = [NSMutableDictionary new];
        for (NSString *item in items) {
            NSString *path = pathOf(item, items, known);
            if (path.length && (!wanted.length || [path isEqual:wanted] || [path hasPrefix:[wanted stringByAppendingString:@"/"]])) paths[item] = path;
        }
        NSUInteger count = 0, failed = 0;
        unsigned long long bytes = 0;
        for (NSString *item in [paths keysSortedByValueUsingSelector:@selector(localizedStandardCompare:)]) {
            NSString *path = paths[item];
            if ([item hasPrefix:@"directory/"]) {
                if (!downloads) printf("%-16s  %9s  %s/\n", "", "", path.UTF8String);
                continue;
            }
            count++;
            CKRecord *record = contents[item.lastPathComponent];
            NSDictionary *content = record ? fieldsOf(record) : nil;
            bytes += [content[@"size"] unsignedLongLongValue];
            if (downloads) {
                @autoreleasepool {
                    if (content) failed += !download(db, record.recordID, @"fileContent", content[@"size"], changed(content), path);
                    else complain("%s: the Drive has no contents of it", path.UTF8String), failed++;
                }
                continue;
            }
            printf("%-16s  %9s  %s\n", stamp(changed(content)).UTF8String ?: "",
                   content ? sizeText([content[@"size"] longLongValue]).UTF8String : "?", path.UTF8String);
        }
        if (wanted.length && !count) return complain("no file at %s", wanted.UTF8String), 1;
        printf("\n%lu files, %s%s\n", (unsigned long)count, sizeText(bytes).UTF8String,
               failed ? [NSString stringWithFormat:@"; %lu could not be downloaded", (unsigned long)failed].UTF8String : "");
        return failed ? 1 : 0;
    }
}
