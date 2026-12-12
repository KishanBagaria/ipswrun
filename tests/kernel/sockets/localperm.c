// unp_connect authorizes writing the named socket before examining its peer.
// Use a private directory and fresh clients so no connection is reused.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static struct sockaddr_un name = {.sun_family = AF_UNIX};

static int attempt(int type, int message) {
	int fd = socket(AF_UNIX, type, 0);
	if (fd < 0) return -1;
	struct sockaddr *addr = (struct sockaddr *)&name;
	int result = message ? sendto(fd, "x", 1, 0, addr, sizeof name) : connect(fd, addr, sizeof name);
	int error = result < 0 ? errno : 0;
	close(fd);
	return error;
}

static void check(const char *what, mode_t mode) {
	if (chmod(name.sun_path, mode)) exit(1);
	int stream = attempt(SOCK_STREAM, 0);
	int datagram = attempt(SOCK_DGRAM, 0);
	int message = attempt(SOCK_DGRAM, 1);
	printf("%s %04o: stream %d, datagram %d, sendto %d\n", what, mode, stream, datagram, message);
}

int main(void) {
	char dir[104];
	const char *tmp = getenv("TMPDIR");
	if (snprintf(dir, sizeof dir, "%s/lp.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 1;
	if (snprintf(name.sun_path, sizeof name.sun_path, "%s/s", dir) >= sizeof name.sun_path) return 1;
	name.sun_len = SUN_LEN(&name);
	int file = open(name.sun_path, O_CREAT | O_EXCL | O_RDWR, 0600);
	if (file < 0) return 1;
	close(file);
	check("regular", 0000);
	if (unlink(name.sun_path)) return 1;
	for (int i = 0; i < 2; i++) {
		int fd = socket(AF_UNIX, i ? SOCK_DGRAM : SOCK_STREAM, 0);
		if (bind(fd, (struct sockaddr *)&name, sizeof name)) return 1;
		if (!i) {
			check("bound", 0000);
			check("bound", 0200);
			if (listen(fd, 4)) return 1;
		}
		const char *what = i ? "datagram" : "listening";
		check(what, 0400);
		check(what, 0077);
		check(what, 0200);
		close(fd);
		check("closed", 0000);
		check("closed", 0200);
		if (unlink(name.sun_path)) return 1;
	}
	return rmdir(dir) != 0;
}
