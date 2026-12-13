// Lists binaries or LaunchDaemon ProgramArguments from inside a release (works on macOS and iOS).
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int is_macho(const char *path) {
	struct stat st;
	if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return 0;
	unsigned int magic = 0;
	ssize_t n = read(fd, &magic, sizeof(magic));
	close(fd);
	if (n != 4) return 0;
	return magic == 0xfeedfacf || magic == 0xcffaedfe || magic == 0xbebafeca || magic == 0xcafebabe;
}

static void list_binaries(unsigned long limit) {
	NSArray<NSString *> *dirs = @[@"/bin", @"/sbin", @"/usr/bin", @"/usr/sbin", @"/usr/libexec"];
	NSFileManager *fm = [NSFileManager defaultManager];
	for (NSString *dir in dirs) {
		NSArray<NSString *> *items = [[fm contentsOfDirectoryAtPath:dir error:nil]
			sortedArrayUsingSelector:@selector(compare:)];
		for (NSString *item in items) {
			NSString *full = [dir stringByAppendingPathComponent:item];
			if (is_macho(full.UTF8String)) {
				printf("%s\n", full.UTF8String);
				if (limit && --limit == 0) return;
			}
		}
	}
}

// Prefer a name launchd can expose before the job has checked in.
static BOOL can_trigger(id options) {
	if ([options isKindOfClass:[NSNumber class]]) return [options boolValue];
	if (![options isKindOfClass:[NSDictionary class]]) return NO;
	for (NSString *key in options) {
		if ([key caseInsensitiveCompare:@"HideUntilCheckIn"] == NSOrderedSame ||
		    [key isEqualToString:@"_ExperimentalNonLaunching"]) {
			if ([options[key] isEqual:@YES]) return NO;
		}
	}
	return YES;
}

static void list_daemons(unsigned long limit) {
	NSString *dir = @"/System/Library/LaunchDaemons";
	NSFileManager *fm = [NSFileManager defaultManager];
	NSArray<NSString *> *items = [[fm contentsOfDirectoryAtPath:dir error:nil]
		sortedArrayUsingSelector:@selector(compare:)];
	for (NSString *item in items) {
		if (![item hasSuffix:@".plist"]) continue;
		NSString *full = [dir stringByAppendingPathComponent:item];
		NSData *data = [NSData dataWithContentsOfFile:full];
		if (!data) continue;
		id obj = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
		if (![obj isKindOfClass:[NSDictionary class]]) continue;
		NSDictionary *dict = obj;
		NSString *label = dict[@"Label"];
		if (![label isKindOfClass:[NSString class]]) continue;
		NSArray *progArgs = dict[@"ProgramArguments"];
		NSString *prog = dict[@"Program"];
		NSMutableArray<NSString *> *argv = [NSMutableArray array];
		if ([progArgs isKindOfClass:[NSArray class]] && progArgs.count > 0) {
			for (id a in progArgs) {
				if ([a isKindOfClass:[NSString class]]) [argv addObject:a];
			}
		} else if ([prog isKindOfClass:[NSString class]]) {
			[argv addObject:prog];
		}
		if (argv.count == 0) continue;
		if (!is_macho(argv[0].UTF8String)) continue;
		// The label, the Mach services launchd would hold for it (or "-"), then what it is run as.
		NSDictionary *services = dict[@"MachServices"];
		NSString *names = @"-";
		if ([services isKindOfClass:[NSDictionary class]] && services.count > 0) {
			NSMutableArray *ordered = [[services.allKeys sortedArrayUsingSelector:@selector(compare:)] mutableCopy];
			// Keep even a hidden-only job in the Mach survey so failed
			// lookups stay visible instead of running it outside launchd.
			for (NSUInteger i = 0; i < ordered.count; i++) {
				if (can_trigger(services[ordered[i]])) {
					[ordered exchangeObjectAtIndex:0 withObjectAtIndex:i];
					break;
				}
			}
			names = [ordered componentsJoinedByString:@","];
		}
		printf("%s\t%s", label.UTF8String, names.UTF8String);
		for (NSString *a in argv) {
			printf("\t%s", a.UTF8String);
		}
		printf("\n");
		if (limit && --limit == 0) return;
	}
}

int main(int argc, char **argv) {
	@autoreleasepool {
		if (argc < 2) {
			fprintf(stderr, "usage: list <binaries|daemons> [limit]\n");
			return 2;
		}
		unsigned long limit = argc > 2 ? strtoul(argv[2], NULL, 10) : 0;
		if (strcmp(argv[1], "binaries") == 0) {
			list_binaries(limit);
		} else if (strcmp(argv[1], "daemons") == 0) {
			list_daemons(limit);
		} else {
			fprintf(stderr, "unknown mode: %s\n", argv[1]);
			return 2;
		}
	}
	return 0;
}
