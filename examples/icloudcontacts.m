// Contacts in iCloud guest: signs the emulated Mac in to iCloud (icloud.h) and prints the account's contacts, which
// it reads from the account's CardDAV server (dav.h) and the release's Contacts framework takes from their
// vCards. The Contacts app, its daemon and its database are not used, and the contacts are only read.
//
//   examples/run.sh icloudcontacts          names, organizations, phone numbers, emails
//   examples/run.sh icloudcontacts vcard    the vCards themselves, which address books import
#import "dav.h"
#import <Contacts/Contacts.h>

static void printContact(CNContact *contact) {
    NSString *name = [CNContactFormatter stringFromContact:contact style:CNContactFormatterStyleFullName];
    NSString *organization = contact.organizationName;
    printf("%s%s\n", (name ?: organization.length ? organization : @"(no name)").UTF8String,
           name && organization.length && ![name isEqual:organization] ? [NSString stringWithFormat:@" (%@)", organization].UTF8String : "");
    for (CNLabeledValue<CNPhoneNumber *> *phone in contact.phoneNumbers) printf("  %s\n", phone.value.stringValue.UTF8String);
    for (CNLabeledValue<NSString *> *email in contact.emailAddresses) printf("  %s\n", email.value.UTF8String);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL raw = argc == 2 && !strcmp(argv[1], "vcard");
        if (argc > 1 && !raw) return fprintf(stderr, "usage: icloudcontacts [vcard]\n"), 2;
        setvbuf(stdout, NULL, _IOLBF, 0);
        id account = iCloudAccount();
        if (!account) return 1;
        NSMutableArray<CNContact *> *contacts = [NSMutableArray new];
        __block BOOL understood = YES;
        BOOL ok = davRead(account, CardDAV, @"<c:addressbook-query xmlns=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:carddav\"><prop><c:address-data/></prop></c:addressbook-query>",
                          ^(NSString *book, NSArray<NSString *> *cards) {
            for (NSString *card in cards) {
                // A group is a card too, which is of no one.
                if ([card rangeOfString:@"X-ADDRESSBOOKSERVER-KIND:group" options:NSCaseInsensitiveSearch].length) continue;
                if (raw) {
                    printf("%s\n", card.UTF8String);
                    continue;
                }
                NSError *error = nil;
                NSArray *read = [CNContactVCardSerialization contactsWithData:[card dataUsingEncoding:NSUTF8StringEncoding] error:&error];
                if (read) [contacts addObjectsFromArray:read];
                else complain("a contact could not be read: %s", error.description.UTF8String), understood = NO;
            }
        });
        [contacts sortUsingComparator:[CNContact comparatorForNameSortOrder:CNContactSortOrderUserDefault]];
        for (CNContact *contact in contacts) printContact(contact);
        if (!raw) printf("\n%lu contacts\n", (unsigned long)contacts.count);
        return ok && understood ? 0 : 1;
    }
}
