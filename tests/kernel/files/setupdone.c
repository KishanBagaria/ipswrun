// What a Mac that has been set up keeps to say so: /var/db/.AppleSetupDone, which a daemon
// looks for before it does its work (CSCSupportd).
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
int main(void) {
	struct stat st;
	if (stat("/var/db/.AppleSetupDone", &st) != 0) { printf("stat: %s\n", strerror(errno)); return 0; }
	printf("mode %o owner %u:%u size %lld flags %x links %d\n", st.st_mode, st.st_uid, st.st_gid, (long long)st.st_size, st.st_flags, (int)st.st_nlink);
	int fd = open("/var/db/.AppleSetupDone", O_RDONLY);
	printf("open: %s\n", fd < 0 ? strerror(errno) : "ok");
	printf("access: %s\n", access("/var/db/.AppleSetupDone", R_OK) ? strerror(errno) : "ok");
	return 0;
}
