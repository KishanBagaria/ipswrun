// The storage class a sandbox extension's token says of a file: the field that is 01 of most
// files numbers a class for others, by the kernel's own map of paths to classes. A Mac numbers
// the classes as it first meets them, so the numbers are another's on every start: what is
// printed is which of these files are of one class (a letter each, in the order met here) and
// which of none. Each file is one that is not there, in a folder that is (made if it is not).
// It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

char *sandbox_extension_issue_file(const char *class, const char *path, unsigned flags);

// field is the nth field of a token after its signature, by semicolons.
static const char *field(char *token, int n) {
	char *at = token;
	for (int i = 0; at && i < n; i++)
		at = strchr(at, ';') ? strchr(at, ';') + 1 : NULL;
	if (!at)
		return "none";
	if (strchr(at, ';'))
		*strchr(at, ';') = 0;
	return at;
}

static char met[32][8];
static int mets;

// say prints the class of a file in a folder, the folder made with those above it.
static void say(const char *what, const char *folder, const char *file) {
	char path[PATH_MAX];
	snprintf(path, sizeof path, "%s", folder);
	for (char *at = path + 1; (at = strchr(at, '/')); at++) {
		*at = 0;
		mkdir(path, 0700);
		*at = '/';
	}
	mkdir(path, 0700);
	snprintf(path, sizeof path, "%s/%s", folder, file);
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	if (!token) {
		printf("%s: no token: %s\n", what, strerror(errno));
		return;
	}
	const char *class = field(token, 10);
	if (!strcmp(class, "01")) {
		printf("%s: no class\n", what);
		return;
	}
	int i = 0;
	while (i < mets && strcmp(met[i], class))
		i++;
	if (i == mets && mets < 32)
		snprintf(met[mets++], sizeof met[0], "%s", class);
	printf("%s: class %c\n", what, 'A' + i);
}

int main(void) {
	const char *home = getenv("HOME");
	char dir[PATH_MAX], temp[PATH_MAX];
	if (!home || !confstr(_CS_DARWIN_USER_TEMP_DIR, temp, sizeof temp)) {
		printf("no home or no folder for what is temporary\n");
		return 1;
	}
#define IN(folder) (snprintf(dir, sizeof dir, "%s/%s", home, folder), dir)
	say("a group's container", IN("Library/Group Containers"), "tokenclass.not-there");
	say("another group's", IN("Library/Group Containers"), "tokenclass.not-there-2");
	say("the folder of groups' containers", IN("Library"), "Group Containers");
	say("a daemon's container", IN("Library/Daemon Containers"), "tokenclass.not-there");
	say("an app's container that is none", IN("Library/Containers"), "tokenclass.not-there");
	say("Documents", IN("Documents"), "tokenclass.not-there");
	say("Documents again", IN("Documents"), "tokenclass.not-there-2");
	say("Desktop", IN("Desktop"), "tokenclass.not-there");
	say("Downloads", IN("Downloads"), "tokenclass.not-there");
	say("Movies", IN("Movies"), "tokenclass.not-there");
	say("Music", IN("Music"), "tokenclass.not-there");
	say("Pictures", IN("Pictures"), "tokenclass.not-there");
	say("a photo library", IN("Pictures"), "tokenclass.photoslibrary");
	say("Mail", IN("Library/Mail"), "tokenclass.not-there");
	say("Mail's settings of this Mac, by a UUID", IN("Library/Preferences/ByHost"), "com.apple.mail-shared.01234567-89AB-CDEF-0123-456789abcdef.plist");
	say("by what is no UUID", IN("Library/Preferences/ByHost"), "com.apple.mail-shared.01234567-89AB-CDEF-0123-456789abcdeg.plist");
	say("by a UUID with a letter more", IN("Library/Preferences/ByHost"), "com.apple.mail-shared.01234567-89AB-CDEF-0123-456789abcdef0.plist");
	say("what was saved by itself", IN("Library/Autosave Information"), "tokenclass.not-there");
	say("the settings", IN("Library/Preferences"), "tokenclass.not-there.plist");
	say("the home", home, "tokenclass.not-there");
	if (temp[strlen(temp) - 1] == '/')
		temp[strlen(temp) - 1] = 0;
	say("what is temporary", temp, "tokenclass.not-there");
	say("the folder of temporary items", temp, "TemporaryItems");
	snprintf(dir, sizeof dir, "%s/TemporaryItems", temp);
	say("a temporary item", dir, "tokenclass.not-there");
	return 0;
}
