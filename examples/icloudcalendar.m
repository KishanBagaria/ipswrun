// Calendar in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and prints the events of the account's
// calendars, which it reads from the account's CalDAV server (dav.h). The server gives each time a repeating
// event comes in the days asked for. The Calendar app, its daemon and its database are not used, and the
// events are only read.
//
//   examples/run.sh icloudcalendar [days]    the events of the next so many days (30), or with -, of the last
//   examples/run.sh icloudcalendar ics       every event, as the iCalendar files that calendars import
#import "dav.h"

// The first line of an event with a name (RFC 5545): its value, unescaped, and the parameters before it.
static NSString *property(NSString *event, NSString *name, NSString **parameters) {
    for (NSString *line in [event componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        if (![line hasPrefix:name] || line.length == name.length || ![@";:" containsString:[line substringWithRange:NSMakeRange(name.length, 1)]]) continue;
        // The value is after the first colon that is not in a quoted parameter.
        BOOL quoted = NO;
        for (NSUInteger i = name.length; i < line.length; i++) {
            unichar c = [line characterAtIndex:i];
            if (c == '"') quoted = !quoted;
            if (c != ':' || quoted) continue;
            if (parameters) *parameters = [line substringWithRange:NSMakeRange(name.length, i - name.length)];
            NSMutableString *value = [NSMutableString new];
            for (NSUInteger k = i + 1; k < line.length; k++) {
                unichar v = [line characterAtIndex:k];
                if (v == '\\' && k + 1 < line.length) {
                    v = [line characterAtIndex:++k];
                    if (v == 'n' || v == 'N') v = ' ';
                }
                [value appendFormat:@"%C", v];
            }
            return value;
        }
    }
    return nil;
}

// A date or time of an event, which is UTC's, a zone's by name, or of no zone.
static NSDate *dateOf(NSString *event, NSString *name, BOOL *wholeDay) {
    NSString *parameters = nil, *value = property(event, name, &parameters);
    if (!value) return nil;
    NSDateFormatter *format = [NSDateFormatter new];
    format.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    *wholeDay = value.length == 8;
    format.dateFormat = *wholeDay ? @"yyyyMMdd" : @"yyyyMMdd'T'HHmmss";
    NSRange zone = [parameters rangeOfString:@"TZID="];
    if ([value hasSuffix:@"Z"]) {
        format.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
        value = [value substringToIndex:value.length - 1];
    } else if (zone.length) {
        NSString *named = [[parameters substringFromIndex:NSMaxRange(zone)] componentsSeparatedByString:@";"].firstObject;
        format.timeZone = [NSTimeZone timeZoneWithName:[named stringByReplacingOccurrencesOfString:@"\"" withString:@""]] ?: NSTimeZone.localTimeZone;
    }
    return [format dateFromString:value];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL raw = argc == 2 && !strcmp(argv[1], "ics");
        char *end = "";
        long days = argc > 1 && !raw ? strtol(argv[1], &end, 10) : 30;
        if (argc > 2 || *end || !days || days < -3660 || days > 3660) return fprintf(stderr, "usage: icloudcalendar [days | ics]\n"), 2;
        setvbuf(stdout, NULL, _IOLBF, 0);
        id account = iCloudAccount();
        if (!account) return 1;

        NSDate *now = NSDate.date, *other = [now dateByAddingTimeInterval:days * 86400.0];
        NSDateFormatter *utc = [NSDateFormatter new];
        utc.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        utc.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
        utc.dateFormat = @"yyyyMMdd'T'HHmmss'Z'";
        NSString *range = [NSString stringWithFormat:@"start=\"%@\" end=\"%@\"", [utc stringFromDate:[now earlierDate:other]], [utc stringFromDate:[now laterDate:other]]];
        NSString *query = [NSString stringWithFormat:@"<c:calendar-query xmlns=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><prop><c:calendar-data>%@</c:calendar-data></prop>"
                                                      "<c:filter><c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"VEVENT\">%@</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>",
                                                     raw ? @"" : [NSString stringWithFormat:@"<c:expand %@/>", range],
                                                     raw ? @"" : [NSString stringWithFormat:@"<c:time-range %@/>", range]];
        __block NSUInteger calendars = 0;
        NSMutableArray<NSArray *> *events = [NSMutableArray new]; // when, and what is printed of it
        BOOL ok = davRead(account, CalDAV, query, ^(NSString *calendar, NSArray<NSString *> *files) {
            calendars++;
            for (NSString *file in files) {
                if (raw) {
                    printf("%s\n", file.UTF8String);
                    continue;
                }
                // A long line goes on in the next, after a space or tab.
                NSString *data = [file stringByReplacingOccurrencesOfString:@"\r?\n[ \t]" withString:@"" options:NSRegularExpressionSearch range:NSMakeRange(0, file.length)];
                NSArray *parts = [data componentsSeparatedByString:@"BEGIN:VEVENT"];
                for (NSUInteger i = 1; i < parts.count; i++) {
                    // Its alarms have properties of the same names.
                    NSString *event = [parts[i] componentsSeparatedByString:@"END:VEVENT"].firstObject;
                    event = [event stringByReplacingOccurrencesOfString:@"BEGIN:VALARM[\\s\\S]*?END:VALARM" withString:@"" options:NSRegularExpressionSearch range:NSMakeRange(0, event.length)];
                    BOOL wholeDay = NO;
                    NSDate *start = dateOf(event, @"DTSTART", &wholeDay);
                    NSString *location = property(event, @"LOCATION", NULL);
                    NSString *when = start ? stamp(start) : @"(no time)       ";
                    if (wholeDay) when = [[when substringToIndex:10] stringByAppendingString:@" all day"];
                    [events addObject:@[ start ?: NSDate.distantPast, [NSString stringWithFormat:@"%@  %@%@ [%@]", when, property(event, @"SUMMARY", NULL) ?: @"(no title)",
                                                                                                    location.length ? [@", " stringByAppendingString:location] : @"", calendar] ]];
                }
            }
        });
        if (raw) return ok ? 0 : 1;
        [events sortUsingComparator:^NSComparisonResult(NSArray *a, NSArray *b) { return [a[0] compare:b[0]]; }];
        for (NSArray *event in events) printf("%s\n", [event[1] UTF8String]);
        printf("\n%lu events of the %s %ld days in %lu calendars; times are of %s\n", (unsigned long)events.count, days < 0 ? "last" : "next", labs(days), (unsigned long)calendars, NSTimeZone.localTimeZone.name.UTF8String);
        return ok ? 0 : 1;
    }
}
