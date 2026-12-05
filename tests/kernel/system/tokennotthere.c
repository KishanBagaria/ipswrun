// A sandbox extension for a file that is not there, in a folder that may not be unlinked (the
// user's folder of caches, which the system flags so): the token is of the folder, and the
// field that says something else of a flagged folder itself says 01 of a file that would be in
// it. It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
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

int main(void) {
	char dir[PATH_MAX], path[PATH_MAX];
	if (!confstr(_CS_DARWIN_USER_CACHE_DIR, dir, sizeof dir)) {
		printf("no folder of caches: %s\n", strerror(errno));
		return 1;
	}
	struct stat st;
	if (stat(dir, &st)) {
		printf("the folder of caches: %s\n", strerror(errno));
		return 1;
	}
	printf("the folder of caches may not be unlinked %d\n", (st.st_flags & SF_NOUNLINK) != 0);
	snprintf(path, sizeof path, "%snot-there-for-a-token", dir);
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", path, 0);
	if (!token) {
		printf("no token: %s\n", strerror(errno));
		return 1;
	}
	char there[8], says[8];
	char copy[4096];
	snprintf(copy, sizeof copy, "%s", token);
	snprintf(there, sizeof there, "%s", field(copy, 7));
	snprintf(copy, sizeof copy, "%s", token);
	snprintf(says, sizeof says, "%s", field(copy, 10));
	printf("a file not there in it: there %s, and the field says %s\n", there, says);
	return 0;
}
