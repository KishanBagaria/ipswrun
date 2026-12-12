// Vnode-only controls validate the descriptor before reading an argument.
// Observe cache flag changes through a duplicate of the same open file.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <util.h>

static int ask(int fd, int cmd, uintptr_t arg) {
	int r = fcntl(fd, cmd, arg);
	return r < 0 ? -errno : r;
}

static void probe(const char *name, int fd, int checkLV) {
	if (fd < 0) exit(2);
	struct radvisory range = {0, 1};
	uint64_t spec[3] = {0, 0, 1};
	char msg[64] = {0};
	uint64_t lv[3] = {0, sizeof msg, (uintptr_t)msg};
	printf("%s read %d/%d spec %d/%d", name, ask(fd, 44, 0), ask(fd, 44, (uintptr_t)&range),
	       ask(fd, 101, 0), ask(fd, 101, (uintptr_t)spec));
	printf(" lv %d", ask(fd, 98, 0));
	if (checkLV) {
		int err = ask(fd, 98, (uintptr_t)lv);
		printf("/%d/%d", err, msg[0] != 0);
	}
	printf(" confined %d/%d\n", ask(fd, 96, 0), ask(fd, 95, 0));
	int other = dup(fd);
	if (other < 0) exit(3);
	int before = ask(fd, F_GETFL, 0);
	printf("%s duplicate %d cache", name, ask(fd, 95, 1));
	int cmds[] = {45, 48, 62, 112};
	for (unsigned i = 0; i < sizeof cmds / sizeof *cmds; i++) {
		int on = cmds[i] != 45;
		int set = ask(fd, cmds[i], on);
		int delta = before ^ ask(other, F_GETFL, 0);
		int clear = ask(other, cmds[i], !on);
		printf(" %d:%d/%x/%d/%x", cmds[i], set, delta, clear, before ^ ask(fd, F_GETFL, 0));
	}
	printf(" sync %d/%d\n", ask(fd, 51, 0), ask(fd, 85, 0));
	close(other);
	close(fd);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	char dir[1024];
	snprintf(dir, sizeof dir, "%s/fdcontrol.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(dir) || chdir(dir) || mkfifo("fifo", 0600) || symlink("file", "link")) return 1;
	int fd = open("file", O_RDWR | O_CREAT, 0600);
	if (fd < 0 || write(fd, "abc", 3) != 3) return 1;
	probe("file", fd, 1);
	probe("write", open("file", O_WRONLY), 1);
	probe("directory", open(".", O_RDONLY), 1);
	probe("link", open("link", O_SYMLINK), 1);
	probe("fifo", open("fifo", O_NONBLOCK|O_RDWR), 1);
	probe("null", open("/dev/null", O_RDWR), 1);
	probe("zero", open("/dev/zero", O_RDWR), 0);
	probe("queue", kqueue(), 1);
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 4;
	probe("socket", pair[0], 1); close(pair[1]);
	if (pipe(pair)) return 5;
	probe("pipe", pair[0], 1); close(pair[1]);
	if (openpty(&pair[0], &pair[1], NULL, NULL, NULL)) return 6;
	probe("slave", pair[1], 0); probe("master", pair[0], 0);
	return unlink("file") || unlink("link") || unlink("fifo") || chdir("/") || rmdir(dir);
}
