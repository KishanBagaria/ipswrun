// Run with maphost.py. The writer is outside the guest, on the same inode.
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 3 || chdir(argv[1])) return 1;
	int fd = open("data", O_RDWR);
	int grow = !strcmp(argv[2], "grow");
	size_t len = grow ? 80 * 1024 * 1024 : 16384;
	volatile char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED || p[0] != 'a') return 2;
	p[1] = 'G';
	int ready = open("ready", O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (ready < 0 || close(ready)) return 3;
	if (!strcmp(argv[2], "calls")) {
		for (int i = 0; access("done", F_OK); i++) {
			if (i == 1000) return 4;
			usleep(10000);
		}
	} else if (!strcmp(argv[2], "mach")) {
		while (p[0] == 'a') {
			mach_port_type_t type;
			if (mach_port_type(mach_task_self(), mach_task_self(), &type)) return 6;
		}
	} else {
		// No call or timer can make the host write visible for us.
		while (p[0] == 'a') {}
	}
	if (grow) printf("tail %c\n", p[len - 1]);
	printf("mapped %c%c\n", p[0], p[1]);
	if (msync((void *)p, 16384, MS_SYNC | MS_INVALIDATE)) return 5;
	printf("synced %c%c\n", p[0], p[1]);
	return 0;
}
