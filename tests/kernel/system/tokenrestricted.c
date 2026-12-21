// The storage class a sandbox extension's token says of what the system's protection restricts
// on the data volume (SF_RESTRICTED): the class the file, or the nearest folder above it, is
// marked with (com.apple.rootless), 03 of an empty mark. A Mac numbers the other classes as it
// first meets them, so what is printed is which of these are of one class (a letter each, in the
// order met here), and which of the system's (03).
#include <errno.h>
#include <stdio.h>
#include <string.h>

char *sandbox_extension_issue_file(const char *class, const char *path, unsigned flags);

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

static void say(const char *what, const char *path) {
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	if (!token) {
		printf("%s: no token: %s\n", what, strerror(errno));
		return;
	}
	char one[2048], other[2048];
	snprintf(one, sizeof one, "%s", token);
	snprintf(other, sizeof other, "%s", token);
	const char *there = field(one, 7), *class = field(other, 10);
	if (!strcmp(class, "01") || !strcmp(class, "03")) {
		printf("%s: %s, %s\n", what, there, strcmp(class, "01") ? "the system's class" : "no class");
		return;
	}
	int i = 0;
	while (i < mets && strcmp(met[i], class))
		i++;
	if (i == mets && mets < 32)
		snprintf(met[mets++], sizeof met[0], "%s", class);
	printf("%s: %s, class %c\n", what, there, 'A' + i);
}

int main(void) {
	say("the assets' folder", "/System/Library/AssetsV2");
	say("what is not there in it", "/System/Library/AssetsV2/tokenrestricted.not-there");
	say("the older assets' folder, of the same mark", "/System/Library/Assets");
	say("Apple's folder, of an empty mark", "/Library/Apple");
	say("what is not there in it", "/Library/Apple/tokenrestricted.not-there");
	say("the updates' folder", "/Library/Updates");
	say("the analytics' folder", "/Library/CoreAnalytics");
	say("the updates' folder again", "/Library/Updates");
	return 0;
}
