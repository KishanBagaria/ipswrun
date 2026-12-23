// A sandbox extension's token for a file named by a path that begins /.nofollow/ or
// /.resolve/<flags>/, as containermanagerd names a container's folder (macOS 27.3): whether it is
// issued, of what path the token says it is, whether it is there, and whether its device, number
// and storage class are those of a token for the same file without the prefix. Of a file, a folder,
// a file of the system volume and one that is not there, and of a link and a path through one where
// the prefix refuses links; with no flag and with 0x2 (the path to be the file's own as written).
// It prints the same on a Mac as under ipswrun.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char *sandbox_extension_issue_file(const char *extension_class, const char *path, uint32_t flags);

static char dir[] = "/private/tmp/tokenprefix.XXXXXX";

// split is a token's fields: 7 whether it is there, 8 the device, 9 the number, 10 the storage class, 11 the path.
static int split(char *token, char **fields) {
	int count = 0;
	for (char *part = token ? strtok(token, ";") : NULL; part && count < 12; part = strtok(NULL, ";")) fields[count++] = part;
	return count;
}

// shown is a path with the made up name of the folder left out.
static const char *shown(const char *path) {
	static char out[1200];
	const char *name = strrchr(dir, '/') + 1, *at = strcasestr(path, name);
	if (!at) return path;
	snprintf(out, sizeof out, "%.*sNAME%s", (int)(at - path), path, at + strlen(name));
	return out;
}

static void say(const char *prefix, const char *path, uint32_t flags) {
	char whole[1200], *with[12] = {0}, *without[12] = {0};
	snprintf(whole, sizeof whole, "%s%s", prefix, path);
	errno = 0;
	char *token = sandbox_extension_issue_file("com.apple.app-sandbox.read", whole, flags);
	int error = errno;
	printf("%s, flags %#x: ", shown(whole), flags);
	if (!token) {
		printf("none (%s)\n", strerror(error));
		return;
	}
	char *plain = sandbox_extension_issue_file("com.apple.app-sandbox.read", path, 0);
	int n = split(token, with), m = split(plain, without);
	if (n < 12) printf("%d fields\n", n);
	else if (m < 12) printf("there %s, of %s; none without the prefix\n", with[7], shown(with[11]));
	else
		printf("there %s, of %s; as without the prefix: device %d number %d class %d path %d\n", with[7], shown(with[11]), !strcmp(with[8], without[8]),
		       !strcmp(with[9], without[9]), !strcmp(with[10], without[10]), !strcmp(with[11], without[11]));
	free(token);
	free(plain);
}

int main(void) {
	if (!mkdtemp(dir)) return 1;
	char file[200], folder[200], in[200], missing[200], missing_in[200], through[200], link[200];
	snprintf(file, sizeof file, "%s/file", dir);
	snprintf(folder, sizeof folder, "%s/folder", dir);
	snprintf(in, sizeof in, "%s/folder/in", dir);
	snprintf(missing, sizeof missing, "%s/nonesuch", dir);
	snprintf(missing_in, sizeof missing_in, "%s/nonesuch/in", dir);
	snprintf(through, sizeof through, "/tmp%s/file", dir + strlen("/private/tmp"));
	close(open(file, O_CREAT | O_WRONLY, 0644));
	mkdir(folder, 0755);
	snprintf(link, sizeof link, "%s/link", dir);
	symlink("file", link);
	close(open(in, O_CREAT | O_WRONLY, 0644));
	const char *paths[] = {file, folder, in, missing, missing_in, through, link, "/System/Library/CoreServices/SystemVersion.plist"};
	static const char *prefixes[] = {"", "/.nofollow", "/.resolve/0", "/.resolve/1", "/.resolve/2"};
	for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++)
		for (unsigned j = 0; j < sizeof prefixes / sizeof *prefixes; j++)
			for (uint32_t flags = 0; flags <= 2; flags += 2)
				if (j == 1 || j == 3 || (paths[i] != through && paths[i] != link)) say(prefixes[j], paths[i], flags);
	unlink(link);
	unlink(in);
	rmdir(folder);
	unlink(file);
	rmdir(dir);
	return 0;
}
