// Run with maphost.py. The writer is outside the guest, on the same inode.
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2 || chdir(argv[1])) return 1;
	int fd = open("data", O_RDWR);
	volatile char *p = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED || p[0] != 'a') return 2;
	p[1] = 'G';
	int ready = open("ready", O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (ready < 0 || close(ready)) return 3;
	for (int i = 0; access("done", F_OK); i++) {
		if (i == 1000) return 4;
		usleep(10000);
	}
	printf("mapped %c%c\n", p[0], p[1]);
	if (msync((void *)p, 16384, MS_SYNC | MS_INVALIDATE)) return 5;
	printf("synced %c%c\n", p[0], p[1]);
	return 0;
}
