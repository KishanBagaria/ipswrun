// Resolve the kernel's startup IDs before stat can register either path.
#include <stdio.h>
#include <string.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>

static int check(const char *key, char **apple) {
	unsigned long long fs, ino;
	for (; *apple; apple++) {
		if (strncmp(*apple, key, strlen(key)) || (*apple)[strlen(key)] != '=') continue;
		if (sscanf(*apple + strlen(key) + 1, "%llx,%llx", &fs, &ino) != 2) return 1;
		fsid_t volume;
		memcpy(&volume, &fs, sizeof volume);
		char path[1024];
		struct stat st;
		if (fsgetpath(path, sizeof path, &volume, ino) < 0) {
			perror(key);
			return 1;
		}
		int match = !stat(path, &st) && st.st_ino == ino;
		printf("%s ID matches stat: %d\n", key, match);
		return !match;
	}
	printf("%s missing\n", key);
	return 1;
}

int main(int argc, char **argv, char **envp, char **apple) {
	int err = check("executable_file", apple);
	return check("dyld_file", apple) || err;
}
