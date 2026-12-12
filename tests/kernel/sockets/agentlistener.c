// Read the installed Aqua agent's socket without connecting to it.
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
	struct stat st;
	if (lstat("/var/run/filesystemui.socket", &st)) {
		perror("lstat");
		return 1;
	}
	printf("socket %d owned by user %d group %u mode %o\n",
	    S_ISSOCK(st.st_mode), st.st_uid == getuid(), st.st_gid, st.st_mode & 0777);
	return 0;
}
