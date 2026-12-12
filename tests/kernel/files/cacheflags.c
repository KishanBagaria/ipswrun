// Cache controls change the open file shared by duplicates.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void probe(const char *label, int fd) {
	int copy = dup(fd);
	if (copy < 0) exit(1);
	int before = fcntl(copy, F_GETFL);
	int changes[][2] = {{62,1}, {112,1}, {48,1}, {48,0}, {62,0}, {112,1}, {112,0}, {45,0}, {45,1}};
	printf("%s:", label);
	for (unsigned i = 0; i < sizeof changes / sizeof *changes; i++) {
		int result = fcntl(fd, changes[i][0], changes[i][1]);
		int error = result < 0 ? errno : 0;
		printf(" %d/%x", error, before ^ fcntl(copy, F_GETFL));
	}
	puts("");
	close(copy);
	close(fd);
}

int main(void) {
	const char *dir = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
	char path[1024];
	snprintf(path, sizeof path, "%s/cacheflags.XXXXXX", dir);
	int fd = mkstemp(path), ends[2];
	if (fd < 0 || unlink(path) || pipe(ends)) return 1;
	probe("file", fd);
	probe("image", open("/System/Library/CoreServices/SystemVersion.plist", O_RDONLY));
	probe("directory", open(dir, O_RDONLY));
	probe("device", open("/dev/null", O_RDWR));
	probe("pipe", ends[0]);
	return close(ends[1]);
}
