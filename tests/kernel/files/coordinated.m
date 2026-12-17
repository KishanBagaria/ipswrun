// What a document's save takes of Foundation, into a folder of the user's own: a replacement
// folder appropriate for the file, a write done atomically, and one under file coordination,
// which filecoordinationd answers. It prints the same on a Mac as under ipswrun.
#import <Foundation/Foundation.h>

static void say(const char *what, BOOL ok, NSError *e) {
	printf("%s: %s\n", what, ok ? "done" : [[NSString stringWithFormat:@"%@ %ld", e.domain, (long)e.code] UTF8String]);
}

int main(void) {
	@autoreleasepool {
		NSFileManager *fm = NSFileManager.defaultManager;
		NSString *dir = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"coordinated-%d", getpid()]];
		[fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
		NSURL *folder = [NSURL fileURLWithPath:dir isDirectory:YES];
		NSError *e = nil;
		NSURL *rep = [fm URLForDirectory:NSItemReplacementDirectory inDomain:NSUserDomainMask appropriateForURL:[folder URLByAppendingPathComponent:@"file"] create:YES error:&e];
		say("a replacement folder", rep != nil, e);
		if (rep) {
			printf("  named for the program, in TemporaryItems: %s\n", [rep.path.stringByDeletingLastPathComponent.lastPathComponent isEqual:@"TemporaryItems"] && [rep.lastPathComponent hasPrefix:@"NSIRD_"] ? "yes" : "no");
			[fm removeItemAtURL:rep error:nil];
		}
		NSData *data = [@"written\n" dataUsingEncoding:NSUTF8StringEncoding];
		e = nil;
		say("written atomically", [data writeToURL:[folder URLByAppendingPathComponent:@"atomic"] options:NSDataWritingAtomic error:&e], e);
		__block BOOL wrote = NO;
		__block NSError *inner = nil;
		e = nil;
		NSURL *target = [folder URLByAppendingPathComponent:@"coordinated"];
		[[[NSFileCoordinator alloc] initWithFilePresenter:nil] coordinateWritingItemAtURL:target options:NSFileCoordinatorWritingForReplacing error:&e byAccessor:^(NSURL *u) {
			wrote = [data writeToURL:u options:NSDataWritingAtomic error:&inner];
		}];
		say("written under coordination", e == nil && wrote, e ?: inner);
		printf("  there after: %s\n", [fm fileExistsAtPath:target.path] ? "yes" : "no");
		[fm removeItemAtPath:dir error:nil];
	}
	return 0;
}
