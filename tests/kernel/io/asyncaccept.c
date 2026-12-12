// Observe when a local listener passes SIGIO ownership and flags to an accepted socket.
#include "../proc/socketinfo.h"
#include <signal.h>

static volatile sig_atomic_t calls;
static void caught(int sig) { calls++; }
static void show(const char *event) {
	printf("%s %d\n", event, calls);
	calls = 0;
}

int main(void) {
	struct sigaction sa = {.sa_handler = caught};
	if (sigaction(SIGIO, &sa, NULL)) return 1;
	const char *tmp = getenv("TMPDIR");
	char dir[100];
	if (snprintf(dir, sizeof dir, "%s/async-XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 2;
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof(a.sun_path), "%s/s", dir);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	if (bind(l, (void *)&a, sizeof(a)) || listen(l, 4)) return 3;
	for (int mode = 0; mode < 4; mode++) {
		int c = socket(AF_UNIX, SOCK_STREAM, 0);
		if (fcntl(l, F_SETOWN, (mode&1) ? getpid() : 0) || fcntl(l, F_SETFL, (mode&1) ? O_ASYNC : 0)) return 4;
		show("setup");
		if (connect(c, (void *)&a, sizeof(a))) return 5;
		show("connect");
		if (write(c, "a", 1) != 1) return 6;
		show("queued write");
		if (fcntl(l, F_SETOWN, (mode&2) ? getpid() : 0) || fcntl(l, F_SETFL, (mode&2) ? O_ASYNC : 0)) return 7;
		int s = accept(l, NULL, NULL);
		if (s < 0) return 8;
		printf("mode %d owner %d async %d\n", mode, fcntl(s,F_GETOWN)==getpid(), !!(fcntl(s,F_GETFL)&O_ASYNC));
		show("accept");
		describe("accepted", get(3, s));
		if (write(c, "b", 1) != 1) return 9;
		show("accepted write");
		close(c);
		show("client close");
		close(s);
		show("server close");
	}
	close(l);
	show("listener close");
	unlink(a.sun_path);
	rmdir(dir);
	return 0;
}
