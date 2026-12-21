// A sandbox extension for what the system puts on the Preboot volume: a cryptex's app, a file in
// it, the cryptex, the folder of cryptexes, the volume's root, and a name in the app's folder
// that is not there. Each token says whether the file is there, the volume's id and the file's
// number as stat says them (of its folder, of one not there), its class, and its path in small
// letters. It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <libgen.h>

char *sandbox_extension_issue_file(const char *class, const char *path, unsigned flags);

// field is the nth field of a token after its signature, by semicolons.
static char *field(const char *token, int n, char *out, size_t size) {
	const char *at = token;
	for (int i = 0; at && i < n; i++)
		at = strchr(at, ';') ? strchr(at, ';') + 1 : NULL;
	if (!at)
		return strcpy(out, "none");
	size_t len = strchr(at, ';') ? (size_t)(strchr(at, ';') - at) : strlen(at);
	snprintf(out, size, "%.*s", (int)len, at);
	return out;
}

static void ask(const char *path) {
	struct stat st;
	struct statfs sf;
	char of[1024];
	snprintf(of, sizeof of, "%s", path);
	int there = stat(path, &st) == 0;
	const char *dir = there ? path : dirname(of);
	if (!there)
		stat(dir, &st);
	statfs(dir, &sf);
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	if (!token) {
		printf("%s: %s\n", path, strerror(errno));
		return;
	}
	char f[9][1100];
	for (int i = 0; i < 9; i++)
		field(token, i + 6, f[i], sizeof f[i]);
	// After the class's name: there, the volume, the number, the class, the path.
	printf("%s: %s, there %s, volume %s, number %s, class %s, %s\n", path, f[0], f[1],
	       strtoul(f[2], 0, 16) == (unsigned long)(uint32_t)st.st_dev ? "as stat's" : "not stat's",
	       strtoull(f[3], 0, 16) == st.st_ino ? "as stat's" : "not stat's", f[4], f[5]);
	printf("  stat's volume is statfs's: %d\n", (uint32_t)st.st_dev == (uint32_t)sf.f_fsid.val[0]);
	free(token);
}

int main(void) {
	ask("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app");
	ask("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist");
	ask("/System/Volumes/Preboot/Cryptexes/App");
	ask("/System/Volumes/Preboot/Cryptexes");
	ask("/System/Volumes/Preboot");
	ask("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Nope");
	return 0;
}
