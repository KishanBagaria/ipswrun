// MAC label calls distinguish a vnode from other descriptors before
// parsing the first label element. Input strings are copied first.
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

struct label {size_t len; char *text;};
static int check(int call, int fd, char *text) {
	struct label label = {64, text};
	return syscall(call, fd, &label) == -1 ? errno : 0;
}

static void probe(const char *kind, int fd) {
	char text[64] = "*";
	int get = check(388, fd, text);
	printf("%s: get %d unknown %d set %d malformed %d\n", kind, get,
	       check(388, fd, "unknown"), check(389, fd, "unknown/value"), check(389, fd, "bad"));
}

int main(void) {
	int fds[2];
	if (pipe(fds)) return 1;
	probe("pipe", fds[0]);
	probe("socket", socket(AF_INET, SOCK_DGRAM, 0));
	probe("kqueue", kqueue());
	probe("file", open("/usr/lib/dyld", O_RDONLY));
	probe("missing", -1);
	char name[32];
	snprintf(name, sizeof name, "/maclabel-%d", getpid());
	int shm = shm_open(name, O_CREAT|O_EXCL|O_RDWR, 0600);
	if (shm == -1) return 2;
	shm_unlink(name);
	probe("shm", shm);
	int sem = syscall(268, name, O_CREAT|O_EXCL, 0600, 1);
	if (sem == -1) return 3;
	sem_unlink(name);
	probe("semaphore", sem);
	probe("necp", syscall(501, 0));
	struct label label = {64, "unknown/value"};
	int r = syscall(387, &label);
	printf("set process %d/%d\n", r, r == -1 ? errno : 0);
	r = syscall(383, "/no-such-mac-file", &label);
	printf("set missing file %d/%d\n", r, r == -1 ? errno : 0);
	return 0;
}
