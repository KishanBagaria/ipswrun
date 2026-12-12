// A local datagram peer going away leaves one reset. Once it is read,
// the surviving socket can block again and receive from another sender.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t fired;
static void ring(int sig) { fired = 1; }

static int result(ssize_t n) { return n < 0 ? -errno : (int)n; }

int main(void) {
	struct sigaction action = {.sa_handler = ring};
	if (sigaction(SIGALRM, &action, NULL)) return 1;
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
	close(pair[1]);
	char buf[8] = {0};
	printf("peek after close %d\n", result(recv(pair[0], buf, sizeof buf, MSG_PEEK)));
	printf("read after close %d\n", result(read(pair[0], buf, sizeof buf)));
	printf("nonblocking after reset %d\n", result(recv(pair[0], buf, sizeof buf, MSG_DONTWAIT)));
	struct itimerval timer = {.it_value.tv_usec = 50000, .it_interval.tv_usec = 50000};
	if (setitimer(ITIMER_REAL, &timer, NULL)) return 1;
	int n = result(read(pair[0], buf, sizeof buf));
	struct itimerval off = {0};
	if (setitimer(ITIMER_REAL, &off, NULL)) return 1;
	printf("blocking after reset %d, interrupted %d\n", n, fired);
	close(pair[0]);

	char dir[104];
	const char *tmp = getenv("TMPDIR");
	if (snprintf(dir, sizeof dir, "%s/dgr.XXXXXX", tmp ? tmp : "/tmp") >= sizeof dir || !mkdtemp(dir)) return 1;
	struct sockaddr_un receiver = {.sun_family = AF_UNIX}, peer = {.sun_family = AF_UNIX};
	if (snprintf(receiver.sun_path, sizeof receiver.sun_path, "%s/r", dir) >= sizeof receiver.sun_path ||
	    snprintf(peer.sun_path, sizeof peer.sun_path, "%s/p", dir) >= sizeof peer.sun_path) return 1;
	receiver.sun_len = SUN_LEN(&receiver);
	peer.sun_len = SUN_LEN(&peer);
	int rx = socket(AF_UNIX, SOCK_DGRAM, 0), tx = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (bind(rx, (struct sockaddr *)&receiver, sizeof receiver) ||
	    bind(tx, (struct sockaddr *)&peer, sizeof peer) ||
	    connect(rx, (struct sockaddr *)&peer, sizeof peer)) return 1;
	close(tx);
	int error = 0;
	socklen_t len = sizeof error;
	if (getsockopt(rx, SOL_SOCKET, SO_ERROR, &error, &len)) return 1;
	printf("named peer error %d\n", error);
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		close(rx);
		int other = socket(AF_UNIX, SOCK_DGRAM, 0);
		usleep(50000);
		_exit(sendto(other, "new", 3, 0, (struct sockaddr *)&receiver, sizeof receiver) != 3);
	}
	alarm(3);
	n = result(recv(rx, buf, sizeof buf, 0));
	alarm(0);
	printf("next sender %d bytes: %s\n", n, buf);
	int status;
	if (waitpid(child, &status, 0) != child || status) return 1;
	close(rx);
	return unlink(receiver.sun_path) || unlink(peer.sun_path) || rmdir(dir);
}
