// Check the installed agent's listener without connecting to it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	const char *path = getenv("SSH_AUTH_SOCK");
	const char prefix[] = "/var/run/com.apple.launchd.";
	if (!path || strncmp(path, prefix, sizeof prefix - 1)) return 1;
	const char *leaf = strrchr(path, '/');
	if (leaf != path + sizeof prefix - 1 + 10 || strcmp(leaf, "/Listeners")) return 2;
	char dir[sizeof prefix + 10];
	memcpy(dir, path, sizeof dir - 1);
	dir[sizeof dir - 1] = 0;
	struct stat parent, socket;
	if (lstat(dir, &parent) || lstat(path, &socket)) return 3;
	if (!S_ISDIR(parent.st_mode) || !S_ISSOCK(socket.st_mode)) return 4;
	if (parent.st_uid != getuid() || socket.st_uid != getuid()) return 5;
	printf("private directory group %u mode %o, listener group %u mode %o\n",
	    parent.st_gid, parent.st_mode & 0777, socket.st_gid, socket.st_mode & 0777);
	return 0;
}
