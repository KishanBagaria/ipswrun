// F_PREALLOCATE validates the descriptor and position before entering a
// vnode operation. Only that operation copies fst_bytesalloc back.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <util.h>

static int request(int fd, fstore_t *r) {
	return fcntl(fd, F_PREALLOCATE, r) < 0 ? errno : 0;
}

static void probe(const char *label, int fd) {
	if (fd < 0) {
		printf("%s open %d\n", label, errno);
		return;
	}
	if (!strncmp(label, "link", 4)) printf("mode %d ", fcntl(fd, F_GETFL) & O_ACCMODE);
	printf("%s null %d", label, request(fd, NULL));
	fstore_t items[] = {
		{0, F_PEOFPOSMODE, 1, 0, -7},
		{0, F_PEOFPOSMODE, 0, 0, -7},
		{0, F_PEOFPOSMODE, 0, -1, -7},
		{F_ALLOCATEALL, F_PEOFPOSMODE, 0, 4096, -7},
		{0, F_VOLPOSMODE, 4096, 0, -7}
	};
	for (unsigned i = 0; i < sizeof items/sizeof *items; i++) {
		int err = request(fd, &items[i]);
		printf(" %d/%lld", err, items[i].fst_bytesalloc);
	}
	puts("");
	close(fd);
}

static void protect(const char *label, int fd) {
	size_t page = getpagesize();
	char *mem = mmap(NULL, 2*page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
	if (mem == MAP_FAILED) exit(2);
	printf("%s copyout", label);
	for (int i = 0; i < 2; i++) {
		fstore_t *r = (void *)(mem + page - (i ? 16 : sizeof *r));
		*r = (fstore_t){0, F_PEOFPOSMODE, 0, 0, -7};
		if (mprotect(mem, page, PROT_READ)) exit(3);
		int err = request(fd, r);
		printf(" %d/%lld", err, r->fst_bytesalloc);
		if (mprotect(mem, page, PROT_READ|PROT_WRITE)) exit(4);
	}
	puts("");
	munmap(mem, 2*page);
	close(fd);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/allocfd.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600) || symlink("file", "link")) return 1;
	probe("new", open("file", O_CREAT|O_RDWR, 0600));
	probe("read", open("file", O_RDONLY));
	probe("events", open("file", O_EVTONLY));
	probe("directory", open(".", O_RDONLY));
	probe("link read", open("link", O_SYMLINK|O_RDONLY));
	probe("link write", open("link", O_SYMLINK|O_WRONLY));
	int linkfd = open("link", O_SYMLINK|O_RDWR);
	probe("link both", dup(linkfd));
	close(linkfd);
	probe("fifo read", open("fifo", O_NONBLOCK|O_RDONLY));
	probe("fifo both", open("fifo", O_NONBLOCK|O_RDWR));
	probe("null read", open("/dev/null", O_RDONLY));
	probe("null write", open("/dev/null", O_WRONLY));
	probe("zero", open("/dev/zero", O_RDWR));
	probe("queue", kqueue());
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 5;
	probe("socket", pair[0]); close(pair[1]);
	if (pipe(pair)) return 6;
	probe("pipe read", pair[0]); probe("pipe write", pair[1]);
	if (openpty(&pair[0], &pair[1], NULL, NULL, NULL)) return 7;
	probe("slave", pair[1]); probe("master", pair[0]);
	protect("file", open("file", O_RDWR));
	protect("device", open("/dev/null", O_RDWR));
	return unlink("file") || unlink("link") || unlink("fifo") || chdir("/") || rmdir(dir);
}
