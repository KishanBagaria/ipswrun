// The folders a user has for its own temporary files and caches, which confstr says
// (_CS_DARWIN_USER_DIR, _CS_DARWIN_USER_TEMP_DIR, _CS_DARWIN_USER_CACHE_DIR): libSystem asks
// the release's dirhelper to make them, which launchd starts when it is asked for. Each is
// said, is under /var/folders, is a folder the user alone may use, and is the same when asked
// again; a file can be made in the temporary one. It prints the same natively on a Mac as
// under ipswrun: the names themselves differ from user to user, and are not printed.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	static const struct {
		int name;
		const char *what;
	} dirs[] = {{_CS_DARWIN_USER_DIR, "user"}, {_CS_DARWIN_USER_TEMP_DIR, "temporary"}, {_CS_DARWIN_USER_CACHE_DIR, "cache"}};
	char path[1024], again[1024];
	for (int i = 0; i < 3; i++) {
		path[0] = again[0] = 0;
		size_t n = confstr(dirs[i].name, path, sizeof path);
		confstr(dirs[i].name, again, sizeof again);
		struct stat st = {0};
		int there = n && stat(path, &st) == 0;
		printf("%s: said %d, under /var/folders %d, a folder %d, mode %o, the user's %d, the same again %d\n", dirs[i].what, n > 0,
			!strncmp(path, "/var/folders/", 13), there && S_ISDIR(st.st_mode), there ? st.st_mode & 0777 : 0, there && st.st_uid == getuid(),
			!strcmp(path, again));
		if (dirs[i].name == _CS_DARWIN_USER_TEMP_DIR && n) {
			strlcat(path, "userdirs.tmp", sizeof path);
			int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
			printf("a file in it: made %d, written %zd, removed %d\n", fd >= 0, write(fd, "x", 1), unlink(path) == 0);
			close(fd);
		}
	}
	return 0;
}
