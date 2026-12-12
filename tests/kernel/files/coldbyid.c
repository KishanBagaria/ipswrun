// Run twice on the same release in separate machines, passing the first
// run's stdout as the second run's argument. Neither readdir nor stat
// may register the file in the second machine before the ID lookup.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

int main(int argc, char **argv) {
	const char *path = "/usr/share/zoneinfo.default/zone.tab";
	struct stat st;
	if (argc == 1) {
		if (stat(path, &st) || st.st_nlink != 1) return 1;
		printf("%llu\n", (unsigned long long)st.st_ino);
		return 0;
	}
	char *end;
	errno = 0;
	uint64_t id = strtoull(argv[1], &end, 10);
	if (argc != 2 || !id || *end || errno == ERANGE) return 2;
	struct statfs vol;
	if (statfs("/", &vol)) return 3;
	int fd = syscall(SYS_openbyid_np, &vol.f_fsid, &id, O_RDONLY);
	if (fd < 0) {
		if (errno != EPERM) { perror("openbyid_np"); return 4; }
		puts("openbyid_np: EPERM");
	} else {
		if (fstat(fd, &st) || st.st_ino != id) return 5;
		close(fd);
		puts("openbyid_np: matched");
	}
	char out[1024];
	if (fsgetpath(out, sizeof out, &vol.f_fsid, id) < 0) { perror("fsgetpath"); return 6; }
	printf("fsgetpath: %s\n", out);
	return strcmp(path, out) || stat(out, &st) || st.st_ino != id;
}
